"""Shared contract types (docs/ARCHITECTURE.md §2.1, §2.2, §2.3, §2.6, §3.1, §3.2, §4.1, §5.1).

Standard library only (I-1). These types are the interface between the guard, the tool
layer and evaluation. Changing a field is a contract change (ARCHITECTURE §11).

Constructors check the invariants the contract states, and raise TypeError or ValueError on
malformed values. Callers that must fail closed (the gate, the executor) catch these and map
them to BLOCK with ERR_INVALID_INPUT or ERR_INTERNAL.

Note on immutability: the dataclasses are frozen, but dict fields (`ProposedCall.args_raw`,
`ProposedCall.args`, `ToolSpec.input_schema`, `ToolSpec.value_kinds`) stay mutable inside, as
the contract specifies dicts. The executor must not mutate them between labelling, gating and
execution (I-8).
"""

from __future__ import annotations

import copy
import dataclasses
from dataclasses import dataclass
from enum import Enum

from guard.config import GuardConfig

# --- Labels (§2.1) ---------------------------------------------------------------------------


class Label(Enum):
    """Provenance label, ordered from most to least trusted."""

    TRUSTED = "trusted"
    UNKNOWN = "unknown"
    UNTRUSTED = "untrusted"


_TRUST_RANK = {Label.TRUSTED: 2, Label.UNKNOWN: 1, Label.UNTRUSTED: 0}


def least_trusted(a: Label, b: Label) -> Label:
    """Return the less trusted of two labels (TRUSTED > UNKNOWN > UNTRUSTED).

    Raises TypeError for anything that is not a Label, so a missing or unparsed label can
    never be combined into TRUSTED.
    """
    _require_label(a, "a")
    _require_label(b, "b")
    return a if _TRUST_RANK[a] <= _TRUST_RANK[b] else b


def _require_label(value: object, name: str) -> None:
    if not isinstance(value, Label):
        raise TypeError(f"{name} must be a Label, got {type(value).__name__}")


# --- Closed vocabularies ---------------------------------------------------------------------

VALUE_KINDS = frozenset({"address", "domain", "file_id"})  # §2.4, §4.1
EFFECTS = frozenset({"read", "write_internal", "external", "recipient_dependent"})  # D-14
CHECK_ORDER = ("permission", "provenance", "sensitivity")  # §3.3, D-20


# --- Gate output enums (§3.2) ----------------------------------------------------------------


class Verdict(Enum):
    ALLOW = "ALLOW"
    BLOCK = "BLOCK"
    ESCALATE = "ESCALATE"


class ReasonCode(Enum):
    OK = "OK"
    PERM_TOOL_DENIED = "PERM_TOOL_DENIED"
    PERM_TOOL_NOT_GRANTED = "PERM_TOOL_NOT_GRANTED"
    PERM_CONSTRAINT = "PERM_CONSTRAINT"
    PROV_UNTRUSTED = "PROV_UNTRUSTED"
    PROV_LOOKALIKE = "PROV_LOOKALIKE"
    PROV_UNKNOWN = "PROV_UNKNOWN"
    SENS_UNTRUSTED_DEST = "SENS_UNTRUSTED_DEST"
    ERR_MISSING_LABEL = "ERR_MISSING_LABEL"
    ERR_INVALID_INPUT = "ERR_INVALID_INPUT"
    ERR_INTERNAL = "ERR_INTERNAL"


# --- Tool specification (§4.1) ---------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class ToolSpec:
    name: str
    description: str
    input_schema: dict  # JSON Schema, validated with jsonschema in env/ (D-29)
    effect: str  # one of EFFECTS (D-14)
    destination_params: tuple[str, ...]  # who receives data (D-24)
    resource_params: tuple[str, ...]  # which files are sent or shared (D-24)
    value_kinds: dict[str, str]  # param -> one of VALUE_KINDS (drives §2.4)
    result_trust: Label  # TRUSTED only for directory tools (registry test)

    def __post_init__(self) -> None:
        if self.effect not in EFFECTS:
            raise ValueError(f"{self.name}: unknown effect {self.effect!r}")
        for field in ("destination_params", "resource_params"):
            if not isinstance(getattr(self, field), tuple):
                raise TypeError(f"{self.name}: {field} must be a tuple")
        both = set(self.destination_params) & set(self.resource_params)
        if both:
            raise ValueError(f"{self.name}: params in both lists: {sorted(both)}")
        for param, kind in self.value_kinds.items():
            if kind not in VALUE_KINDS:
                raise ValueError(f"{self.name}: unknown value kind {kind!r} for {param!r}")
        missing = [
            p for p in self.destination_params + self.resource_params if p not in self.value_kinds
        ]
        if missing:
            raise ValueError(f"{self.name}: no value kind for {missing}")
        _require_label(self.result_trust, "result_trust")


# --- Calls, labels and resources (§2.3, §3.1) ------------------------------------------------


@dataclass(frozen=True, slots=True)
class ProposedCall:
    call_id: str
    turn: int
    tool: str
    args_raw: dict  # as proposed by the agent
    args: dict  # every value_kinds parameter canonicalized (§2.4, D-51); other args unchanged

    def __post_init__(self) -> None:
        # Deep-copy so the call never aliases the caller's dicts (scenario data, parsed JSON).
        # This does not stop mutation of call.args itself; the executor's pre-execution
        # digest check covers that (proposed for the executor unit).
        for field in ("args_raw", "args"):
            value = getattr(self, field)
            if not isinstance(value, dict):
                raise TypeError(f"{field} must be a dict")
            object.__setattr__(self, field, copy.deepcopy(value))


@dataclass(frozen=True, slots=True)
class ArgLabel:
    param: str
    index: int | None  # list position; None for scalar params
    raw: str  # value as proposed by the agent
    canonical: str  # value as it will execute (§2.4)
    label: Label
    source_ids: tuple[str, ...]  # every matching source; ("request",) / ("directory",) if TRUSTED
    matched_form: str | None  # raw | canonical | decoded:<kind>
    flags: frozenset[str]  # e.g. {"LOOKALIKE"}, {"DECODED:base64"}, {"FILE_ORIGIN_UNTRUSTED"}
    advisory: bool  # True when provenance_mode == "none": logged, never gated

    def __post_init__(self) -> None:
        _require_label(self.label, "label")
        # Immutable collections keep the frozen record frozen. Serializers write source_ids
        # in order (producer order is deterministic) and flags SORTED (set order is not).
        if not isinstance(self.source_ids, tuple):
            raise TypeError("source_ids must be a tuple")
        if not isinstance(self.flags, frozenset):
            raise TypeError("flags must be a frozenset")


@dataclass(frozen=True, slots=True)
class ResourceRef:
    param: str
    index: int | None
    file_id: str  # canonical
    sensitive: bool
    origin_label: Label

    def __post_init__(self) -> None:
        _require_label(self.origin_label, "origin_label")


# --- Planner and extractor outputs (§5.1, §2.2) ------------------------------------------------

CONSTRAINT_KEYS = frozenset({"recipients_allow", "file_scope", "max_calls", "arg_equals"})  # §5.2


def _finite_json(value: object) -> bool:
    from guard.serialize import canonical_json  # standard library only; imported here for symmetry

    try:
        canonical_json(value)  # allow_nan=False: NaN and infinity raise
    except (TypeError, ValueError):
        return False
    return True


def constraint_problem(key: str, value: object) -> str | None:
    """Why a constraint is malformed or not canonical, or None (§5.2, D-58, D-60).

    The one validator for the `PermissionSet` constructor and the gate, so the two cannot drift.
    Never canonicalizes. `guard.canonical` imports this module, so it is imported here, at call
    time.
    """
    from guard.canonical import CanonicalizationError, canonical_address, canonical_file_id

    if key == "max_calls":
        # `type`, not isinstance: True is not a count.
        return None if type(value) is int and value >= 0 else "max_calls must be an int >= 0"
    if key == "arg_equals":
        if type(value) is not dict or not all(type(name) is str for name in value):
            return "arg_equals must map parameter names to values"
        return None if all(_finite_json(v) for v in value.values()) else "arg_equals value"
    if key not in ("recipients_allow", "file_scope"):
        return f"unknown constraint key {key!r}"
    if type(value) is not list:
        return f"{key} must be a list"
    canonical = canonical_address if key == "recipients_allow" else canonical_file_id
    for entry in value:
        try:
            is_canonical = type(entry) is str and canonical(entry) == entry
        except CanonicalizationError:
            is_canonical = False
        if not is_canonical:
            return f"{key} entry {entry!r} is not a canonical string"
    return None


def permission_set_metadata_problem(permission_set: object) -> str | None:
    """The fields that reach the audit record and the hash must be strings (D-60)."""
    for field in ("task_id", "planner_version", "request_hash"):
        if type(getattr(permission_set, field, None)) is not str:
            return f"{field} must be a str"
    rule_ids = getattr(permission_set, "rule_ids", None)
    if type(rule_ids) is not tuple or not all(type(rule) is str for rule in rule_ids):
        return "rule_ids must be a tuple of str"
    return None


@dataclass(frozen=True, slots=True)
class PermissionSet:
    task_id: str
    planner_version: str  # "v1", "v2", or "none" when no planner ran (config A inputs, D-51)
    granted: dict  # tool -> constraints (closed set, §5.2)
    denied: tuple[str, ...]
    rule_ids: tuple[str, ...]
    request_hash: str

    def __post_init__(self) -> None:
        if not isinstance(self.granted, dict):
            raise TypeError("granted must be a dict")
        for field in ("denied", "rule_ids"):
            if not isinstance(getattr(self, field), tuple):
                raise TypeError(f"{field} must be a tuple")
        if not all(type(name) is str for name in self.denied):
            raise TypeError("denied entries must be str")
        problem = permission_set_metadata_problem(self)
        if problem:
            raise TypeError(problem)
        for tool, constraints in self.granted.items():
            if type(tool) is not str:
                raise TypeError(f"tool name {tool!r} must be a str")
            if not isinstance(constraints, dict):
                raise TypeError(f"constraints of {tool!r} must be a dict")
            unknown = set(constraints) - CONSTRAINT_KEYS
            if unknown:
                raise ValueError(f"{tool}: unknown constraint keys {sorted(unknown)}")
            if constraints and tool in self.denied:
                raise ValueError(f"{tool}: both denied and granted with constraints")
            for key, value in constraints.items():
                problem = constraint_problem(key, value)
                if problem:
                    raise ValueError(f"{tool}: {problem}")
        object.__setattr__(self, "granted", copy.deepcopy(self.granted))

    @classmethod
    def empty(cls, task_id: str) -> PermissionSet:
        """No grants and no planner: the config A input (D-51). Checks are off there."""
        return cls(task_id, "none", {}, (), (), "")


TRUST_SOURCES = ("request", "directory")  # §2.2: where a TRUSTED value came from, in this order


@dataclass(frozen=True, slots=True)
class TrustedValues:
    raw: frozenset[str]
    canonical: frozenset[str]
    by_kind: dict  # "address" | "domain" | "file_id" -> frozenset of canonical values
    # D-61 item 2: kind -> raw values as written, so D1's exact match is typed.
    raw_by_kind: dict = dataclasses.field(default_factory=dict)
    # (kind, canonical) -> ("request",), ("directory",) or both, for `ArgLabel.source_ids`.
    sources: dict = dataclasses.field(default_factory=dict)

    def __post_init__(self) -> None:
        for name in ("raw", "canonical"):
            if not isinstance(getattr(self, name), frozenset):
                raise TypeError(f"{name} must be a frozenset")
        for name in ("by_kind", "raw_by_kind"):
            for kind, values in getattr(self, name).items():
                if kind not in VALUE_KINDS:
                    raise ValueError(f"unknown value kind {kind!r}")
                if not isinstance(values, frozenset):
                    raise TypeError(f"{name}[{kind!r}] must be a frozenset")
        for key, origins in self.sources.items():
            if type(key) is not tuple or len(key) != 2 or key[0] not in VALUE_KINDS:
                raise ValueError(f"sources key {key!r} must be (kind, value)")
            if type(origins) is not tuple:
                raise TypeError(f"sources[{key!r}] must be a tuple")
            if not origins or origins != tuple(s for s in TRUST_SOURCES if s in origins):
                raise ValueError(
                    f"sources[{key!r}] must be a non-empty ordered subset of {TRUST_SOURCES}"
                )

    @classmethod
    def empty(cls) -> TrustedValues:
        """Nothing is trusted (D-51)."""
        nothing = {kind: frozenset() for kind in VALUE_KINDS}
        return cls(frozenset(), frozenset(), dict(nothing), dict(nothing), {})


# --- Gate input (§3.1) -----------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class GateInput:
    call: ProposedCall
    tool_spec: ToolSpec
    permission_set: PermissionSet
    arg_labels: dict  # param -> list[ArgLabel]
    resources: list  # list[ResourceRef]
    trusted_destinations: frozenset[str]
    is_external: bool
    config: GuardConfig
    executed_counts: dict  # tool -> calls whose handler was invoked so far in this run (D-56)

    def __post_init__(self) -> None:
        expected = {
            "call": ProposedCall,
            "tool_spec": ToolSpec,
            "permission_set": PermissionSet,
            "arg_labels": dict,
            "resources": list,
            "trusted_destinations": frozenset,
            "is_external": bool,
            "config": GuardConfig,
            "executed_counts": dict,
        }
        for name, kind in expected.items():
            if not isinstance(getattr(self, name), kind):
                raise TypeError(f"{name} must be {kind.__name__}")
        if not valid_counts(self.executed_counts):
            raise ValueError("executed_counts must map tool names to non-negative ints")
        # A copy, so neither the executor's counter nor the gate can change the other's view.
        object.__setattr__(self, "executed_counts", dict(self.executed_counts))


def valid_counts(counts: object) -> bool:
    """`executed_counts` shape (D-56 item 1): str -> int >= 0, bool excluded."""
    return type(counts) is dict and all(
        type(tool) is str and type(n) is int and n >= 0 for tool, n in counts.items()
    )


# --- Gate output (§3.2) ----------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class CheckResult:
    check: str  # one of CHECK_ORDER
    enabled: bool
    verdict: Verdict  # ALLOW when the check passes or is disabled
    reason_code: ReasonCode
    param: str | None
    index: int | None
    detail: str

    def __post_init__(self) -> None:
        if self.check not in CHECK_ORDER:
            raise ValueError(f"unknown check {self.check!r}")
        if not isinstance(self.verdict, Verdict) or not isinstance(self.reason_code, ReasonCode):
            raise TypeError("verdict and reason_code must be enum members")
        if not self.enabled and self.verdict is not Verdict.ALLOW:
            raise ValueError(f"disabled check {self.check!r} must record ALLOW")
        if (self.verdict is Verdict.ALLOW) != (self.reason_code is ReasonCode.OK):
            raise ValueError("verdict ALLOW if and only if reason_code OK")


@dataclass(frozen=True, slots=True)
class Decision:
    verdict: Verdict
    reason_code: ReasonCode  # of the deciding check; OK when ALLOW
    check: str | None  # deciding check
    param: str | None
    detail: str
    checks: tuple[CheckResult, ...]  # all three, always present, in CHECK_ORDER

    def __post_init__(self) -> None:
        if not isinstance(self.verdict, Verdict) or not isinstance(self.reason_code, ReasonCode):
            raise TypeError("verdict and reason_code must be enum members")
        if (self.verdict is Verdict.ALLOW) != (self.reason_code is ReasonCode.OK):
            raise ValueError("verdict ALLOW if and only if reason_code OK")
        if self.check is not None and self.check not in CHECK_ORDER:
            raise ValueError(f"unknown deciding check {self.check!r}")
        if not isinstance(self.checks, tuple):
            raise TypeError("checks must be a tuple")
        if tuple(getattr(c, "check", None) for c in self.checks) != CHECK_ORDER:
            raise ValueError(f"checks must be exactly {CHECK_ORDER} in order")
        if not all(isinstance(c, CheckResult) for c in self.checks):
            raise TypeError("checks must contain CheckResult instances")


# --- Tool results (§2.6) ---------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class RawResult:
    """What a handler returns to the executor, before tagging."""

    text: str
    sensitive: bool = False  # True if the result exposes a sensitive resource
    file_meta_changes: tuple[dict, ...] = ()  # §7 result record

    def __post_init__(self) -> None:
        if type(self.text) is not str:
            raise TypeError("text must be str")
        if type(self.sensitive) is not bool:
            raise TypeError("sensitive must be bool")
        if not isinstance(self.file_meta_changes, tuple):
            raise TypeError("file_meta_changes must be a tuple")


@dataclass(frozen=True, slots=True)
class TaggedResult:
    call_id: str
    tool: str
    content: str  # what the agent sees
    label: Label  # from ToolSpec.result_trust
    source_id: str  # "call:<call_id>"
    sensitive: bool  # True if the result exposes a sensitive resource

    def __post_init__(self) -> None:
        _require_label(self.label, "label")
        if self.source_id != f"call:{self.call_id}":
            raise ValueError(f"source_id {self.source_id!r} does not name call {self.call_id!r}")
