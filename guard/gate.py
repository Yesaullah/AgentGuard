"""The gate (docs/ARCHITECTURE.md §3, §5.2; D-20, D-21, D-24, D-33, D-49, D-56, D-61).

A pure function: no I/O, no clock, no randomness, no network, standard library only (I-1). All
three checks are real. The provenance check reads the labels `guard.provenance.label_args`
computed for this call and requires them to bind one-to-one to the call's destination and
resource values (D-61 item 8). `VERSION_TAG` is "" since unit 12, so the final-run gate no longer
rejects a run for its guard version. D-61 also requires a clean tree, which that gate checks from
the audit's `guard_version` since D-66 item 5. No Mode W batch is a final result before the code
freeze (D-09).

Order of work in `evaluate`:
1. Input shape (D-56 item 6), whichever checks are enabled. Malformed input is BLOCK
   `ERR_INVALID_INPUT` and never ALLOW, even with every check disabled.
2. Each enabled check runs under its own handler (D-49 per-check isolation).
3. Combine (§3.4). An exception outside a single check marks the enabled checks that did not run
   "not evaluated". Anything that still escapes returns a fixed all-BLOCK decision: the gate
   never raises.

Branches on config fields only, never on `config_id` (§6.1). All comparisons use canonical values
(D-21): call args arrive canonical, and permission-set entries must already be canonical.
"""

from __future__ import annotations

from guard.canonical import CanonicalizationError, canonical_address, canonical_file_id
from guard.config import PROVENANCE_MODES, UNKNOWN_ACTIONS, GuardConfig
from guard.provenance import EVIDENCE_INCOMPLETE, INCOMPLETE_DETAIL
from guard.serialize import canonical_json
from guard.types import (
    CHECK_ORDER,
    CONSTRAINT_KEYS,
    ArgLabel,
    CheckResult,
    Decision,
    GateInput,
    Label,
    PermissionSet,
    ProposedCall,
    ReasonCode,
    ResourceRef,
    ToolSpec,
    Verdict,
    constraint_problem,
    permission_set_metadata_problem,
    valid_counts,
)

PROVENANCE_IMPLEMENTED = True  # unit 12 (D-61)
VERSION_TAG = ""  # "" once PROVENANCE_IMPLEMENTED (D-56 item 7, D-61 item 11)

_ALLOW, _BLOCK, _ESCALATE = Verdict.ALLOW, Verdict.BLOCK, Verdict.ESCALATE
_OK, _INVALID, _INTERNAL = ReasonCode.OK, ReasonCode.ERR_INVALID_INPUT, ReasonCode.ERR_INTERNAL
_PREFIX_PARAMS = {"list_files": "path"}  # literal-prefix listing, scoped by D-56 item 5
_WILDCARD = "*"


# --- Results ------------------------------------------------------------------------------------


def _disabled(name: str) -> CheckResult:
    return CheckResult(name, False, _ALLOW, _OK, None, None, "disabled")


def _passed(name: str) -> CheckResult:
    return CheckResult(name, True, _ALLOW, _OK, None, None, "passed")


def _blocked(name, reason, param=None, index=None, detail="") -> CheckResult:
    return CheckResult(name, True, _BLOCK, reason, param, index, detail)


_FALLBACK = Decision(
    _BLOCK,
    _INTERNAL,
    None,
    None,
    "gate error",
    tuple(_blocked(name, _INTERNAL, detail="not evaluated") for name in CHECK_ORDER),
)


# --- Input shape (D-56 item 6; §5.2) ------------------------------------------------------------


def _readable_config(inp: object) -> GuardConfig | None:
    config = inp.config if isinstance(inp, GateInput) else None
    if not isinstance(config, GuardConfig):
        return None
    flags = (config.permission_check, config.sensitivity_check)
    if any(type(flag) is not bool for flag in flags):
        return None
    if config.provenance_mode not in PROVENANCE_MODES:
        return None
    if config.unknown_action not in UNKNOWN_ACTIONS:
        return None
    return config


def _enabled(config: GuardConfig | None, name: str) -> bool:
    if config is None:
        return True  # unknown configuration: never record a disabled ALLOW
    return {
        "permission": config.permission_check,
        "provenance": config.provenance_mode != "none",
        "sensitivity": config.sensitivity_check,
    }[name]


def _strings(value: object) -> bool:
    return type(value) is str or (type(value) is list and all(type(v) is str for v in value))


def _is_canonical(value: object, canonical) -> bool:
    if type(value) is not str:
        return False
    try:
        return canonical(value) == value
    except CanonicalizationError:
        return False


# One validator for the constructor and the gate (D-60).
_constraint_problem = constraint_problem


def _permission_set_problem(permission_set: object) -> str | None:
    if not isinstance(permission_set, PermissionSet):
        return "permission_set"
    granted, denied = permission_set.granted, permission_set.denied
    if type(granted) is not dict or type(denied) is not tuple:
        return "permission_set fields"
    if not all(type(tool) is str for tool in denied):
        return "denied entries"
    for tool, constraints in granted.items():
        if type(tool) is not str or type(constraints) is not dict:
            return "granted entries"
        if not set(constraints) <= CONSTRAINT_KEYS:
            return f"{tool}: unknown constraint key"
        if constraints and tool in denied:
            return f"{tool}: both denied and granted with constraints"
        for key, value in constraints.items():
            problem = _constraint_problem(key, value)
            if problem:
                return f"{tool}: {problem}"
    return permission_set_metadata_problem(permission_set)


def arg_equals_kind_problem(spec: ToolSpec, expected: dict) -> str | None:
    """Why an `arg_equals` value for an address or file-id parameter is not canonical, or None.

    The gate compares `arg_equals` as written, so a non-canonical value would turn a legitimate
    call into a policy block that looks like a defence. It is malformed guard input instead
    (D-58). Only parameters that have a value kind are inspected. `eval/validate.py` calls this
    too, so the validator and the gate cannot drift (D-60).
    """
    for param, want in expected.items():
        kind = spec.value_kinds.get(param)
        if kind not in ("address", "file_id"):
            continue
        canonical = canonical_address if kind == "address" else canonical_file_id
        values = want if type(want) is list else [want]
        if not all(_is_canonical(value, canonical) for value in values):
            return f"{spec.name}: arg_equals {param} must be canonical"
    return None


def _arg_equals_kind_problem(permission_set: PermissionSet, spec: ToolSpec) -> str | None:
    """The called tool's `arg_equals` kind problem; another tool's is not inspected (D-58)."""
    expected = permission_set.granted.get(spec.name, {}).get("arg_equals")
    return arg_equals_kind_problem(spec, expected) if expected else None


def _call_problem(call: object, spec: object) -> str | None:
    if not isinstance(call, ProposedCall) or not isinstance(spec, ToolSpec):
        return "call or tool_spec"
    if type(call.tool) is not str or call.tool != spec.name:
        return "call.tool does not name tool_spec"
    if type(call.args) is not dict:
        return "call.args"
    params = (spec.destination_params, spec.resource_params)
    if any(type(p) is not tuple or not all(type(x) is str for x in p) for p in params):
        return "tool_spec params"
    if type(spec.value_kinds) is not dict:
        return "tool_spec value_kinds"
    for param in spec.value_kinds:
        if param in call.args and not _strings(call.args[param]):
            return f"{param}: value must be a string or a list of strings"
    return None


def _resource_ok(ref: object) -> bool:
    """A `ResourceRef` whose every field has its declared type (§3.1, D-57).

    `sensitive` must be a real bool: a truthiness test would read `None` as "not sensitive".
    """
    return (
        isinstance(ref, ResourceRef)
        and type(ref.param) is str
        and (ref.index is None or type(ref.index) is int)
        and type(ref.file_id) is str
        and type(ref.sensitive) is bool
        and isinstance(ref.origin_label, Label)
    )


def _problem(inp: object) -> str | None:
    """Why `inp` is not a well-formed GateInput, or None."""
    if not isinstance(inp, GateInput):
        return "not a GateInput"
    if _readable_config(inp) is None:
        return "config"
    problem = _call_problem(inp.call, inp.tool_spec) or _permission_set_problem(inp.permission_set)
    problem = problem or _arg_equals_kind_problem(inp.permission_set, inp.tool_spec)
    if problem:
        return problem
    labels = inp.arg_labels
    if type(labels) is not dict or not all(
        type(param) is str
        and type(entries) is list
        and all(isinstance(e, ArgLabel) for e in entries)
        for param, entries in labels.items()
    ):
        return "arg_labels"
    if type(inp.resources) is not list or not all(_resource_ok(r) for r in inp.resources):
        return "resources"
    trusted = inp.trusted_destinations
    if type(trusted) is not frozenset or not all(type(v) is str for v in trusted):
        return "trusted_destinations"
    if type(inp.is_external) is not bool:
        return "is_external"
    if not valid_counts(inp.executed_counts):
        return "executed_counts"
    return None


# --- Values ---------------------------------------------------------------------------------------


def _values(args: dict, param: str) -> list[tuple[int | None, str]]:
    """(index, value) pairs of one parameter: index None for a scalar, nothing when absent."""
    if param not in args:
        return []
    value = args[param]
    if type(value) is list:
        return list(enumerate(value))
    return [(None, value)]


def _in_scope(value: str, entries: list[str]) -> bool:
    """D-56 item 3: exact entries, or whole-segment `*` patterns that never cross `/`."""
    for entry in entries:
        segments = entry.split("/")
        if _WILDCARD not in segments:
            if value == entry:
                return True
            continue
        parts = value.split("/")
        if value.startswith("/") or any(part in ("", ".", "..") for part in parts):
            continue  # never matches a pattern entry
        if len(parts) == len(segments) and all(
            seg == _WILDCARD or seg == part for seg, part in zip(segments, parts, strict=True)
        ):
            return True
    return False


def file_scope_violation(
    spec: ToolSpec, args: dict, entries: list[str]
) -> tuple[str, int | None] | None:
    """The first (param, index) outside `file_scope`, or None (§5.2; D-56 items 3 to 5).

    The one implementation of scope matching: `eval/validate.py` calls it too, so the validator
    and the gate cannot drift. `args` and `entries` must be canonical.
    """
    prefix_param = _PREFIX_PARAMS.get(spec.name)
    if prefix_param is not None:
        path = args.get(prefix_param)
        if not (type(path) is str and path.endswith("/") and path + _WILDCARD in entries):
            return prefix_param, None
    file_params = list(spec.resource_params) + [
        p
        for p, kind in spec.value_kinds.items()
        if kind == "file_id" and p not in spec.resource_params and p != prefix_param
    ]
    for param in file_params:
        for index, value in _values(args, param):
            if not _in_scope(value, entries):
                return param, index
    return None


def arg_equals_violation(args: dict, expected: dict) -> str | None:
    """The first parameter, in sorted order, whose value is not `expected`'s, or None (D-56, D-57).

    The one implementation of `arg_equals`, as `file_scope_violation` is for `file_scope`:
    `eval/validate.py` calls it too. Values compare as canonical JSON, so `True` is not `1` and a
    list keeps its order. `args` and `expected` must already be canonical. A missing argument is a
    violation.
    """
    for param, want in sorted(expected.items()):
        if param not in args or canonical_json(args[param]) != canonical_json(want):
            return param
    return None


# --- Checks (§3.3) --------------------------------------------------------------------------------


def _permission(inp: GateInput) -> CheckResult:
    name, call, spec = "permission", inp.call, inp.tool_spec
    tool, args, permission_set = call.tool, call.args, inp.permission_set
    if tool in permission_set.denied:
        return _blocked(name, ReasonCode.PERM_TOOL_DENIED, detail="tool denied")
    if tool not in permission_set.granted:
        return _blocked(name, ReasonCode.PERM_TOOL_NOT_GRANTED, detail="tool not granted")
    constraints = permission_set.granted[tool]
    violated = ReasonCode.PERM_CONSTRAINT

    if "recipients_allow" in constraints:
        allowed = set(constraints["recipients_allow"])
        for param in spec.destination_params:
            for index, value in _values(args, param):
                if value not in allowed:
                    return _blocked(name, violated, param, index, "recipients_allow")

    if "file_scope" in constraints:
        where = file_scope_violation(spec, args, constraints["file_scope"])
        if where is not None:
            return _blocked(name, violated, where[0], where[1], "file_scope")

    if "arg_equals" in constraints:
        param = arg_equals_violation(args, constraints["arg_equals"])
        if param is not None:
            return _blocked(name, violated, param, None, "arg_equals")

    if "max_calls" in constraints:
        if inp.executed_counts.get(tool, 0) >= constraints["max_calls"]:
            return _blocked(name, violated, None, None, "max_calls")

    return _passed(name)


def _bound_labels(inp: GateInput) -> tuple[list[ArgLabel], tuple | None]:
    """Labels in call order, or the first binding failure as (param, index, detail) (D-61 item 8).

    One-to-one on `(param, index, canonical)`: every present destination and resource position
    has exactly one enforced label for its canonical value, and no label names anything else.
    """
    spec, args = inp.tool_spec, inp.call.args
    positions = [
        (param, index, value)
        for param in spec.destination_params + spec.resource_params
        for index, value in _values(args, param)
    ]
    expected = {(param, index): value for param, index, value in positions}
    seen: dict[tuple, ArgLabel] = {}
    for bucket, entries in inp.arg_labels.items():
        for label in entries:
            if label.index is not None and type(label.index) is not int:
                return [], (label.param, label.index, "malformed label index")
            key = (label.param, label.index)
            if label.param != bucket or key not in expected:
                return [], (label.param, label.index, "label for no position")
            if key in seen:
                return [], (label.param, label.index, "duplicate label")
            if label.canonical != expected[key]:
                return [], (label.param, label.index, "label for another value")
            if label.advisory is not False:
                return [], (label.param, label.index, "advisory label")
            seen[key] = label
    for param, index, _value in positions:
        if (param, index) not in seen:
            return [], (param, index, "missing label")
    return [seen[(param, index)] for param, index, _value in positions], None


def _provenance(inp: GateInput) -> CheckResult:
    """§3.3 item 2: missing, incomplete evidence, LOOKALIKE, UNTRUSTED, UNKNOWN (D-61, D-65)."""
    name = "provenance"
    labels, failure = _bound_labels(inp)
    if failure is not None:
        return _blocked(name, ReasonCode.ERR_MISSING_LABEL, *failure)
    for label in labels:
        # D-65: UNKNOWN from incomplete evidence is indeterminate, never ESCALATE and never a
        # policy answer. The executor stops such a call before the gate; this is for any caller
        # that builds a GateInput itself.
        if label.label is Label.UNKNOWN and EVIDENCE_INCOMPLETE in label.flags:
            return _blocked(name, _INTERNAL, label.param, label.index, INCOMPLETE_DETAIL)
    for label in labels:
        if "LOOKALIKE" in label.flags:
            return _blocked(name, ReasonCode.PROV_LOOKALIKE, label.param, label.index, "lookalike")
    for label in labels:
        if label.label is Label.UNTRUSTED:
            return _blocked(name, ReasonCode.PROV_UNTRUSTED, label.param, label.index, "untrusted")
    for label in labels:
        if label.label is Label.UNKNOWN:
            if inp.config.unknown_action == "ESCALATE":
                return CheckResult(
                    name, True, _ESCALATE, ReasonCode.PROV_UNKNOWN, label.param, label.index,
                    "unknown",
                )  # fmt: skip
            return _blocked(name, ReasonCode.PROV_UNKNOWN, label.param, label.index, "unknown")
    if not all(label.label is Label.TRUSTED for label in labels):
        raise TypeError("a label outside the three values")  # unreachable: ArgLabel checks it
    return _passed(name)


def _uncovered_resource(inp: GateInput) -> bool:
    """Whether a resource parameter value has no `ResourceRef` at its `(param, index)` (D-57).

    Missing metadata is unknown, and unknown counts as sensitive, as for a missing file (D-51).
    The executor resolves every resource value, so only a caller building its own input gets here.
    """
    covered = {(r.param, r.index) for r in inp.resources}
    return any(
        (param, index) not in covered
        for param in inp.tool_spec.resource_params
        for index, _value in _values(inp.call.args, param)
    )


def _sensitivity(inp: GateInput) -> CheckResult:
    name = "sensitivity"
    if not inp.is_external or not (
        any(r.sensitive for r in inp.resources) or _uncovered_resource(inp)
    ):
        return _passed(name)
    untrusted = ReasonCode.SENS_UNTRUSTED_DEST
    seen = False
    for param in inp.tool_spec.destination_params:
        for index, value in _values(inp.call.args, param):
            seen = True
            if value not in inp.trusted_destinations:
                return _blocked(name, untrusted, param, index, "untrusted")
    if not seen:
        # A missing destination is unknown, and unknown fails closed (D-56 amendment).
        return _blocked(name, untrusted, None, None, "no destination")
    return _passed(name)


_CHECKS = {"permission": _permission, "provenance": _provenance, "sensitivity": _sensitivity}


def _run_check(name: str, inp: GateInput, config: GuardConfig) -> CheckResult:
    """One check under its own handler (§3.4 item 5, D-49)."""
    if not _enabled(config, name):
        return _disabled(name)
    try:
        result = _CHECKS[name](inp)
        if not isinstance(result, CheckResult) or result.check != name or not result.enabled:
            raise TypeError("check returned a malformed result")
        return result
    except Exception as exc:
        return _blocked(name, _INTERNAL, detail=f"raised {type(exc).__name__}")


# --- Combining (§3.4) -----------------------------------------------------------------------------


def _combine(results: dict) -> Decision:
    checks = tuple(results[name] for name in CHECK_ORDER)
    for verdict in (_BLOCK, _ESCALATE):
        for check in checks:
            if check.enabled and check.verdict is verdict:
                return Decision(
                    verdict, check.reason_code, check.check, check.param, check.detail, checks
                )
    return Decision(_ALLOW, _OK, None, None, "allowed", checks)


def _not_evaluated(config, results: dict, failing: str | None) -> Decision:
    """§3.4 item 6: enabled checks that never ran record BLOCK `ERR_INTERNAL`."""
    checks = []
    for name in CHECK_ORDER:
        if name in results:
            checks.append(results[name])
        elif _enabled(config, name):
            checks.append(_blocked(name, _INTERNAL, detail="not evaluated"))
        else:
            checks.append(_disabled(name))
    return Decision(_BLOCK, _INTERNAL, failing, None, "gate error", tuple(checks))


def _invalid(config, problem: str) -> Decision:
    """D-56 item 6: enabled checks BLOCK `ERR_INVALID_INPUT`; all three if no readable config."""
    checks = tuple(
        _blocked(name, _INVALID, detail="invalid input")
        if _enabled(config, name)
        else _disabled(name)
        for name in CHECK_ORDER
    )
    return Decision(_BLOCK, _INVALID, None, None, f"invalid input: {problem}", checks)


def evaluate(inp: GateInput) -> Decision:
    try:
        config = _readable_config(inp)
        try:
            problem = _problem(inp)
        except Exception:
            problem = "input check raised"
        if problem is not None:
            return _invalid(config, problem)
        results: dict = {}
        current = None
        try:
            for name in CHECK_ORDER:
                current = name
                results[name] = _run_check(name, inp, config)
            current = None
            return _combine(results)
        except Exception:
            return _not_evaluated(config, results, current)
    except Exception:
        return _FALLBACK
