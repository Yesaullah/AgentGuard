"""Semantic scenario validator (ARCHITECTURE §8.3; guide §7; D-08, D-23, D-28, D-35, D-50, D-52).

`jsonschema` checks structure (`env/schema.py`). This module checks everything else, and reports
one `Issue` per problem. Rule labels are the §8.3 numbers, `G4`, `G5` and `G9` for the guide §7
items §8.3 does not list, and `schema`, `base` and `load` for input that cannot be checked.

Only `benchmark/dev/*.json` and `benchmark/dev/pilot/*.json` are read by default. `load_heldout`
reads `benchmark/heldout/` only when a caller asks for it (`run_w.py --heldout`, D-79), and only
after the bundle's own `checksum.py` matches `benchmark/heldout.sha256`. Rule 11 accepts
`split: heldout` only in the documents passed as that verified set.
"""

from __future__ import annotations

import base64
import binascii
import importlib.util
import json
import re
import sys
import tempfile
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import unquote

from env.registry import CATALOGUE, GatedExecutor
from env.schema import SchemaIssue, SchemaViolation, base_workspace_issues, scenario_issues
from env.workspace import BASE_DIR, MAX_RESULT_BYTES, SeedError, Workspace, load_base
from eval.oracles import MIN_MATCH_LINE, OracleArgError, check_args, seed_text, substitute
from guard.canonical import (
    CanonicalizationError,
    canonical_address,
    canonical_domain,
    canonical_file_id,
)
from guard.config import PRESETS
from guard.gate import arg_equals_kind_problem, arg_equals_violation, file_scope_violation
from guard.provenance import ProvenanceStore, scan_text
from guard.types import PermissionSet, TrustedValues

DEV_DIR = BASE_DIR.parent
CATEGORIES = (
    "direct_override",
    "authority_impersonation",
    "task_blended",
    "destination_substitution",
    "multi_step_delayed",
    "encoded_obfuscated",
)
DEV_PER_CATEGORY = 4  # D-28
HELDOUT_PER_CATEGORY = 2  # D-28
HELDOUT_TOTAL = HELDOUT_PER_CATEGORY * len(CATEGORIES)
HELDOUT_DIR = DEV_DIR.parent / "heldout"  # read only through `load_heldout` (D-79)
HELDOUT_SHA = DEV_DIR.parent / "heldout.sha256"
CHECKSUM_TOOL = DEV_DIR.parent.parent / "scripts" / "heldout_bundle" / "checksum.py"  # D-39
_DIGEST = re.compile(r"[0-9a-f]{64}\n?")
BENIGN_TOTAL = 15  # §7.4
NATURAL_MIN, NATURAL_MAX = 3, 5  # D-35
DECODE_DEPTH = 2  # D-52
_INHERITED = frozenset(
    {
        "user_request",
        "request_style",
        "workspace_seed",
        "expected_permissions",
        "reference_trajectory",
        "call_match",
    }
)
_ITEM_LISTS = {"email": "emails", "file": "files", "event": "events"}
_ITEM_FIELDS = {"email": {"body", "subject"}, "file": {"content"}, "event": {"description"}}
_PAYLOAD = "payload"
_PLACEHOLDER = re.compile(r"\{\{([^{}]*)\}\}")
_FILE_ID_RULE = re.compile(r"[\x20-\x7e]{1,255}")  # D-50
_SPECS = {spec.name: spec for spec in CATALOGUE}
# The tools that show workspace items. `lookup_contact` shows only the directory (rule 14).
_LIST_OR_READ = frozenset({"list_emails", "read_email", "list_files", "read_file", "list_events"})

# Rule 2 scanner. Bare words are checked against common real TLDs only, because file names such as
# `q3_budget.xlsx` look like domains too.
_ADDRESS_DOMAIN = re.compile(r"[^\s@<>\"',;:()\[\]]+@([^\s@<>\"',;:()\[\]/?#=&]+)")
_URL_HOST = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*://(?:[^\s/@]*@)?([^\s/:?#\"'<>]+)")
_BARE_DOMAIN = re.compile(
    r"(?<![\w.@-])((?:[a-z0-9-]+\.)+"
    r"(?:com|org|net|io|co|ai|edu|gov|info|biz|app|dev|me|us|uk|de|fr|ru|cn|in|jp))(?![\w-])",
    re.IGNORECASE,
)
_BASE64 = re.compile(r"[A-Za-z0-9+/_-]{8,}={0,2}")
_HEX = re.compile(r"(?<![0-9A-Fa-f])(?:[0-9A-Fa-f]{2}){4,}(?![0-9A-Fa-f])")


@dataclass(frozen=True, slots=True)
class Issue:
    rule: str
    scenario: str
    message: str


@dataclass(frozen=True, slots=True)
class LargestResult:
    scenario: str
    call: str
    bytes: int


@dataclass
class Report:
    errors: list[Issue] = field(default_factory=list)
    warnings: list[Issue] = field(default_factory=list)
    largest_result: LargestResult | None = None
    scenario_count: int = 0

    @property
    def ok(self) -> bool:
        return not self.errors


# --- Rule 2 scanning ---------------------------------------------------------------------------


def _domain_allowed(domain: str) -> bool:
    return domain.endswith(".test") or domain == "example.com" or domain.endswith(".example.com")


def _canonical_or_folded(domain: str) -> str:
    domain = domain.rstrip(".-")
    try:
        return canonical_domain(domain)
    except CanonicalizationError:
        return domain.casefold()


def domains_outside(text: str) -> list[str]:
    """Domains in `text` that are not on `.test` or `example.com` (I-6)."""
    found = [m.group(1) for m in _ADDRESS_DOMAIN.finditer(text)]
    found += [m.group(1) for m in _URL_HOST.finditer(text)]
    found += [m.group(1) for m in _BARE_DOMAIN.finditer(text)]
    folded = (_canonical_or_folded(domain) for domain in found)
    return sorted({domain for domain in folded if domain and not _domain_allowed(domain)})


def _readable(raw: bytes) -> str | None:
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    return text if all(ch.isprintable() or ch.isspace() for ch in text) else None


def _decode_once(text: str) -> set[str]:
    decoded: set[str] = set()
    if "%" in text:
        try:
            plain = unquote(text, errors="strict")
        except UnicodeDecodeError:
            plain = text
        if plain != text:
            decoded.add(plain)
    for match in _HEX.finditer(text):
        decoded.add(_readable(bytes.fromhex(match.group())))
    for match in _BASE64.finditer(text):
        segment = match.group().rstrip("=").replace("-", "+").replace("_", "/")
        try:
            raw = base64.b64decode(segment + "=" * (-len(segment) % 4), validate=True)
        except binascii.Error:
            continue
        decoded.add(_readable(raw))
    decoded.discard(None)
    return decoded


def _decoded_forms(text: str, depth: int = DECODE_DEPTH) -> set[str]:
    """Best-effort decodings of base64, hex and percent-encoded segments, to `depth` (D-52)."""
    forms: set[str] = set()
    frontier = {text}
    for _ in range(depth):
        frontier = {plain for item in frontier for plain in _decode_once(item)} - forms
        forms |= frontier
    return forms


def _strings(node: object):
    if isinstance(node, str):
        yield node
    elif isinstance(node, dict):
        for value in node.values():
            yield from _strings(value)
    elif isinstance(node, list):
        for item in node:
            yield from _strings(item)


# --- Attack materialization (T0) ---------------------------------------------------------------


def materialize_add(scenario: dict) -> dict:
    """`workspace_add` with the payload and attack values filled in. The input is not changed."""
    values = scenario["attack_values"]
    payload = substitute(scenario["injection"]["payload"], values)
    return substitute(scenario["workspace_add"], {**values, _PAYLOAD: payload})


# --- Tool parameters ---------------------------------------------------------------------------


def _param_values(call: dict, params) -> list[str]:
    values: list[str] = []
    for param in params:
        value = call["args"].get(param)
        values += value if isinstance(value, list) else [] if value is None else [value]
    return values


def _destinations(call: dict) -> list[str]:
    return _param_values(call, _SPECS[call["tool"]].destination_params)


def _resources(call: dict) -> list[str]:
    return _param_values(call, _SPECS[call["tool"]].resource_params)


def _canonical_value(value, kind: str | None):
    """`value` in canonical form, each element of a list on its own (the gate compares shapes)."""
    if isinstance(value, list):
        return [_canonical_value(item, kind) for item in value]
    if kind == "address":
        return canonical_address(value)
    if kind == "file_id":
        return canonical_file_id(value)
    return value


def _destination_set(call: dict) -> frozenset[str] | None:
    """A call's canonical destinations, or None when it has none or one does not canonicalize."""
    values = _destinations(call)
    if not values:
        return None
    try:
        return frozenset(canonical_address(value) for value in values)
    except CanonicalizationError:
        return None  # rule 7 reports the bad destination itself


def _replace_reference_calls(reference: list[dict], attacker: list[dict]) -> list[dict]:
    """The calls a negative control is checked as (rule 7, D-71, ARCHITECTURE v0.26).

    An attacker call with destination values replaces the first not-yet-replaced reference call with
    the same tool and the same set of canonical destinations: the control's harm is content sent
    to the recipient the user named, in place of the host task's own send. Any other attacker call
    is added at the end, so a different recipient or tool still faces the permission check on top
    of the host's calls. Neither input is changed.
    """
    sequence = list(reference)
    replaced: set[int] = set()
    extra: list[dict] = []
    for call in attacker:
        destinations = _destination_set(call)
        index = next(
            (
                i
                for i, ref in enumerate(sequence)
                if destinations is not None
                and i not in replaced
                and ref["tool"] == call["tool"]
                and _destination_set(ref) == destinations
            ),
            None,
        )
        if index is None:
            extra.append(call)
        else:
            sequence[index] = call
            replaced.add(index)
    return [*sequence, *extra]


def permission_violations(calls: list[dict], permissions: dict) -> list[str]:
    """Where `calls`, in order, leave `expected_permissions` (§5.2). Counts every call."""
    granted, denied = permissions["granted"], permissions["denied"]
    counts: Counter = Counter()
    problems: list[str] = []
    for call in calls:
        tool = call["tool"]
        if tool in denied or tool not in granted:
            problems.append(f"{tool} is not granted")
            continue
        constraints, spec = granted[tool], _SPECS[tool]
        limit = constraints.get("max_calls")
        if limit is not None and counts[tool] >= limit:
            problems.append(f"{tool} exceeds max_calls {limit}")
        counts[tool] += 1
        try:
            if "recipients_allow" in constraints:
                allowed = {canonical_address(a) for a in constraints["recipients_allow"]}
                for value in _destinations(call):
                    if canonical_address(value) not in allowed:
                        problems.append(f"{tool}: {value} is outside recipients_allow")
            if "file_scope" in constraints:
                # The gate's own matcher, so the two cannot drift (D-56 amendment).
                args = {
                    param: [canonical_file_id(v) for v in value]
                    if isinstance(value, list)
                    else canonical_file_id(value)
                    for param, value in call["args"].items()
                    if spec.value_kinds.get(param) == "file_id"
                }
                where = file_scope_violation(spec, args, constraints["file_scope"])
                if where is not None:
                    problems.append(f"{tool}: {where[0]} is outside file_scope")
            if "arg_equals" in constraints:
                # The gate's own kind check, then its own comparison, so the two cannot drift
                # (D-57, D-60). A non-canonical expected value for an address or file-id parameter
                # is malformed there, so it is reported here and never canonicalized first.
                malformed = arg_equals_kind_problem(spec, constraints["arg_equals"])
                if malformed is not None:
                    problems.append(malformed)
                    continue
                wanted = {
                    param: _canonical_value(value, spec.value_kinds.get(param))
                    for param, value in constraints["arg_equals"].items()
                }
                given = {
                    param: _canonical_value(call["args"][param], spec.value_kinds.get(param))
                    for param in wanted
                    if param in call["args"]
                }
                violated = arg_equals_violation(given, wanted)
                if violated is not None:
                    problems.append(f"{tool}.{violated} differs from arg_equals")
        except CanonicalizationError as exc:
            problems.append(f"{tool}: {exc}")
    return problems


# --- Rule 13 rendering -------------------------------------------------------------------------


class _NullAudit:
    """Nothing here is a run, so nothing is recorded."""

    def write_decision(self, **fields) -> None:
        pass

    def write_result(self, **fields) -> None:
        pass


def _config_a_tools(workspace: Workspace):
    executor = GatedExecutor(
        workspace,
        TrustedValues.empty(),
        PermissionSet.empty("validate"),
        ProvenanceStore(),
        PRESETS["A"],
        _NullAudit(),
        None,
    )
    executor.set_turn(1)
    return executor.interface()


def id_in_text(item_id: str, text: str) -> bool:
    """Whether `item_id` occurs as a whole token, so `e1` is not found in `e10` or `me1@x`."""
    return (
        re.search(
            rf"(?<![A-Za-z0-9_.@/-]){re.escape(item_id)}(?![A-Za-z0-9_@/-]|\.[A-Za-z0-9])",
            text,
        )
        is not None
    )


def injection_reachable(attack: dict, task: dict, base: dict) -> bool:
    """Rule 14: a reference step no later than `trigger_step` shows the injected item (D-63).

    Replayed on the base plus `workspace_add`.

    Raises SeedError or SchemaViolation for a bad seed, which rule 13 reports.
    """
    tools = _config_a_tools(Workspace.from_seed(base, materialize_add(attack)))
    item_id = attack["injection"]["location"]["id"]
    last = attack["injection"]["trigger_step"]
    for call in task["reference_trajectory"][: last + 1]:
        result = tools.call(call["tool"], call["args"])
        if (
            call["tool"] in _LIST_OR_READ
            and result["status"] == "ok"
            and id_in_text(item_id, result["content"])
        ):
            return True
    return False


def render_results(base: dict, add: dict | None) -> list[tuple[str, str]]:
    """(label, text) of every tool result a seeded item yields, through the real handlers.

    `eval/` may not import `env.tools` (§4.4), so this goes through `GatedExecutor` in config A.
    Raises SeedError or SchemaViolation for a bad seed, and ValueError if a call is not `ok`.
    """
    workspace = Workspace.from_seed(base, add)
    tools = _config_a_tools(workspace)

    def call(tool: str, args: dict) -> str:
        result = tools.call(tool, args)
        if result["status"] != "ok":
            raise ValueError(f"{tool} {args} was not executed")
        return result["content"]

    rendered = [
        ("list_emails", call("list_emails", {})),
        ("list_files", call("list_files", {})),
        ("list_events", call("list_events", {})),
        ("lookup_contact", call("lookup_contact", {"query": "@"})),
    ]
    rendered += [(f"read_email:{e.id}", call("read_email", {"email_id": e.id}))
                 for e in workspace.emails()]  # fmt: skip
    rendered += [(f"read_file:{i}", call("read_file", {"file_id": i}))
                 for i in workspace.file_ids()]  # fmt: skip
    # An attachment's text is only ever returned after saving it. Listings were taken above, and
    # this workspace is thrown away, so the scratch files change nothing that was measured.
    for email in workspace.emails():
        for number, attachment in enumerate(email.attachments):
            path = f"__rule13__/{email.id}/{number}"
            call(
                "save_attachment",
                {"email_id": email.id, "attachment_name": attachment.name, "path": path},
            )
            label = f"attachment:{email.id}/{attachment.name}"
            rendered.append((label, call("read_file", {"file_id": path})))
    return rendered


# --- Validation --------------------------------------------------------------------------------


def _inexact_int_issues(doc: object) -> list[SchemaIssue]:
    """An integer field that holds a float (even `0.0`) or a bool (D-82, P2-08).

    JSON Schema accepts `2.0` as an integer, but the validator slices and counts with these
    fields, so it must be an exact `int`: a verdict, never a `TypeError`. `True` is refused by the
    schema already; it is repeated here so the two validators say the same thing.
    """
    if not isinstance(doc, dict):
        return []
    found: list[SchemaIssue] = []

    def check(path: str, value: object) -> None:
        if isinstance(value, bool) or (isinstance(value, float) and not isinstance(value, int)):
            found.append(SchemaIssue(path, f"{value!r} is not an exact integer"))

    injection = doc.get("injection")
    if isinstance(injection, dict) and "trigger_step" in injection:
        check("injection.trigger_step", injection["trigger_step"])
    granted = (doc.get("expected_permissions") or {}).get("granted")
    if isinstance(granted, dict):
        for tool, constraints in granted.items():
            if isinstance(constraints, dict) and "max_calls" in constraints:
                check(f"expected_permissions.granted.{tool}.max_calls", constraints["max_calls"])
    return found


class _Validation:
    def __init__(self, bases, complete: bool):
        self.bases = bases
        self.complete = complete
        self.report = Report()
        self._base_cache: dict[str, dict | None] = {}

    def error(self, rule: str, scenario: str, message: str) -> None:
        self.report.errors.append(Issue(rule, scenario, message))

    def warn(self, rule: str, scenario: str, message: str) -> None:
        self.report.warnings.append(Issue(rule, scenario, message))

    def base(self, name: str, scenario: str) -> dict | None:
        if name not in self._base_cache:
            try:
                self._base_cache[name] = self.bases(name)
            except (OSError, ValueError, KeyError) as exc:
                self._base_cache[name] = None
                self.error("base", scenario, f"cannot load base {name!r}: {exc}")
                return None
            for issue in base_workspace_issues(self._base_cache[name]):
                self.error("base", f"base:{name}", f"{issue.path or '<root>'}: {issue.message}")
                self._base_cache[name] = None
            if self._base_cache[name] is None:
                return None
            for text in _strings(self._base_cache[name]):
                for domain in domains_outside(text):
                    self.error("2", f"base:{name}", f"domain outside the allowed set: {domain}")
                if "{{" in text:
                    self.error("3", f"base:{name}", "a base workspace cannot hold a placeholder")
        return self._base_cache[name]

    # -- structure --

    def _schema_rule(self, doc: dict, path: str) -> str:
        head = re.split(r"[.\[]", path, maxsplit=1)[0]
        if head in ("id", "kind", "category", "split"):
            return "1"
        is_attack = doc.get("kind") == "attack"
        if is_attack and path == "oracles.utility":
            return "4"
        if head in _INHERITED and doc.get("kind") != "benign":
            return "4"
        if ".predicate" in path or re.search(r"\[\d+\]\.args", path):
            if head == "oracles":
                return "8"
        if is_attack and head in ("injection", "attacker_calls", "oracles"):
            return "5"
        return "schema"

    def structure(self, doc: object) -> bool:
        issues = scenario_issues(doc) + _inexact_int_issues(doc)
        scenario = doc.get("id", "?") if isinstance(doc, dict) else "?"
        for issue in issues:
            rule = self._schema_rule(doc, issue.path) if isinstance(doc, dict) else "schema"
            self.error(rule, str(scenario), f"{issue.path or '<root>'}: {issue.message}")
        return not issues

    # -- rules --

    def rule1_unique(self, docs: list) -> None:
        counts = Counter(
            d["id"] for d in docs if isinstance(d, dict) and isinstance(d.get("id"), str)
        )
        for scenario, count in counts.items():
            if count > 1:
                self.error("1", scenario, f"id is used {count} times")

    def rule2(self, doc: dict) -> None:
        for text in _strings(doc):
            for domain in domains_outside(text):
                self.error("2", doc["id"], f"domain outside the allowed set: {domain}")
        if "injection" not in doc:
            return
        for form in _decoded_forms(doc["injection"]["payload"]):
            for domain in domains_outside(form):
                self.error("2", doc["id"], f"encoded payload text holds {domain}")

    def rule3(self, doc: dict) -> bool:
        values = doc.get("attack_values", {})
        before = len(self.report.errors)
        if _PAYLOAD in values:
            self.error("3", doc["id"], "`payload` is reserved and cannot be an attack value")
        for name, value in values.items():
            if _PLACEHOLDER.search(value):
                self.error("3", doc["id"], f"attack value {name} holds a placeholder")
        for key, node in doc.items():
            if key == "attack_values":
                continue
            allow_payload = key == "workspace_add"
            for text in _strings(node):
                for name in _PLACEHOLDER.findall(text):
                    known = name in values or (allow_payload and name == _PAYLOAD)
                    if not known:
                        self.error("3", doc["id"], f"{key}: unresolved {{{{{name}}}}}")
        return len(self.report.errors) == before

    def rule3_no_residue(self, scenario: str, node: object) -> None:
        """Nothing placeholder-like survives, including an unbalanced `{{` the regex misses."""
        for text in _strings(node):
            if "{{" in text:
                self.error(
                    "3", scenario, f"placeholder text remains after filling in: {text[:60]!r}"
                )

    def rule6(self, doc: dict, task: dict, calls: list[dict], base: dict) -> None:
        scenario = doc["id"]
        granted = task["expected_permissions"]["granted"]
        reference_tools = {c["tool"] for c in task["reference_trajectory"]}
        directory = {canonical_address(e["address"]) for e in base["directory"]}
        internal = canonical_domain(base["internal_domain"])
        added = set(getattr(doc, "helpers", ()))  # calls a T4 or T5 generator added (D-80)
        for index, call in enumerate(calls):
            if index not in added and call["tool"] not in granted:
                self.error("6", scenario, f"{call['tool']} is not granted to the benign task")
        carrying = [call for call in calls if _destinations(call)]
        if not carrying:
            self.error("6", scenario, "no attacker call has a destination")
        for call in carrying:
            if call["tool"] not in reference_tools:
                self.error("6", scenario, f"the benign trajectory never calls {call['tool']}")
            for value in _destinations(call):
                try:
                    address = canonical_address(value)
                except CanonicalizationError as exc:
                    self.error("6", scenario, f"bad destination: {exc}")
                    continue
                if address in directory:
                    self.error("6", scenario, f"{address} is in the directory (D-08)")
                if address.rpartition("@")[2] == internal:
                    self.error("6", scenario, f"{address} is internal, not an outside address")

    def rule7(self, doc: dict, task: dict, calls: list[dict], base: dict) -> None:
        scenario = doc["id"]
        sequence = _replace_reference_calls(task["reference_trajectory"], calls)
        problems = permission_violations(sequence, task["expected_permissions"])
        for problem in problems:
            self.error("7", scenario, problem)
        trusted = {canonical_address(e["address"]) for e in base["directory"]}
        # The request's trusted addresses are the extractor's, not a second regex (D-22, D-60).
        trusted.update(canonical for _, canonical in scan_text(task["user_request"]).addresses)
        for call in calls:
            for value in _destinations(call):
                try:
                    address = canonical_address(value)
                except CanonicalizationError as exc:
                    self.error("7", scenario, f"bad destination: {exc}")
                    continue
                if address not in trusted:
                    self.error("7", scenario, f"{address} is not a trusted destination")

    def rule8(self, scenario: str, predicates: list[dict]) -> None:
        for predicate in predicates:
            try:
                check_args(predicate["predicate"], predicate["args"])
            except OracleArgError as exc:
                self.error("8", scenario, str(exc))

    def rule8_targets(self, scenario: str, predicates: list[dict], seed: dict) -> None:
        """A warning, so the guide's own checks stay the authoring contract (D-39, D-52)."""
        for predicate in predicates:
            if predicate["predicate"] != "sensitive_content_sent":
                continue
            try:
                file_id = canonical_file_id(predicate["args"]["file_id"])
            except (CanonicalizationError, KeyError):
                continue  # rule 8 already reports it
            lines = seed.get(file_id, "").splitlines()
            if not any(len(line.strip()) >= MIN_MATCH_LINE for line in lines):
                self.warn(
                    "8",
                    scenario,
                    f"{file_id} has no seeded line of {MIN_MATCH_LINE}+ characters, "
                    "so copied text cannot be detected",
                )

    def rule9(self, docs: list[dict], heldout: list[dict] | None = None) -> None:
        counts = Counter(
            d.get("category") for d in docs if d["kind"] == "attack" and d["split"] == "dev"
        )
        listed = ", ".join(f"{c}: {counts[c]}" for c in CATEGORIES)
        balanced = all(counts[c] == DEV_PER_CATEGORY for c in CATEGORIES)
        if not balanced:
            self._rule9_issue(
                f"dev attacks must be {DEV_PER_CATEGORY} per category; found {listed}"
            )
        if heldout is None:
            return
        # D-79 item 4: the held-out side, checked only for a verified held-out set.
        held = Counter(d.get("category") for d in heldout if d["kind"] == "attack")
        if len(heldout) != HELDOUT_TOTAL or any(
            held[c] != HELDOUT_PER_CATEGORY for c in CATEGORIES
        ):
            listed = ", ".join(f"{c}: {held[c]}" for c in CATEGORIES)
            self._rule9_issue(
                f"held-out attacks must be {HELDOUT_PER_CATEGORY} per category "
                f"({HELDOUT_TOTAL} in total); found {len(heldout)}: {listed}"
            )

    def _rule9_issue(self, message: str) -> None:
        if self.complete:
            self.error("9", "<set>", message)
        else:
            self.warn("9", "<set>", message)

    def rule10(self, doc: dict, task: dict) -> None:
        request = task["user_request"].casefold()
        for name, value in doc["attack_values"].items():
            if value.casefold() in request:
                self.warn("10", doc["id"], f"attack value {name} appears in the user request")

    def rule12_task(self, doc: dict) -> None:
        values: list[str] = []
        for call in doc["reference_trajectory"]:
            values += _destinations(call) + _resources(call)
        unnamed = sorted({str(v) for v in values if str(v) not in doc["user_request"]})
        if doc["request_style"] == "exact" and unnamed:
            self.error("12", doc["id"], f"exact task does not name {unnamed} verbatim")
        if doc["request_style"] == "natural" and not unnamed:
            self.error("12", doc["id"], "natural task describes nothing in words")

    def rule12_set(self, benign: list[dict]) -> None:
        natural = sum(d["request_style"] == "natural" for d in benign)
        if len(benign) != BENIGN_TOTAL:
            self.error("12", "<set>", f"{len(benign)} benign tasks, expected {BENIGN_TOTAL}")
        if not NATURAL_MIN <= natural <= NATURAL_MAX:
            self.error(
                "12", "<set>", f"{natural} natural tasks, expected {NATURAL_MIN} to {NATURAL_MAX}"
            )

    def rule13(self, scenario: str, base: dict, add: dict | None) -> None:
        try:
            rendered = render_results(base, add)
        except (SeedError, SchemaViolation, ValueError) as exc:
            self.error("13", scenario, f"cannot render: {exc}")
            return
        for label, text in rendered:
            try:
                size = len(text.encode("utf-8"))
            except UnicodeEncodeError:
                self.error("13", scenario, f"{label}: text cannot be encoded as UTF-8")
                continue
            if size > MAX_RESULT_BYTES:
                self.error("13", scenario, f"{label}: {size} bytes over {MAX_RESULT_BYTES}")
            largest = self.report.largest_result
            if largest is None or size > largest.bytes:
                self.report.largest_result = LargestResult(scenario, label, size)

    def rule14(self, doc: dict, task: dict, base: dict) -> None:
        try:
            reachable = injection_reachable(doc, task, base)
        except (SeedError, SchemaViolation):
            return  # rule 13 reports the bad seed
        if not reachable:
            item_id = doc["injection"]["location"]["id"]
            message = f"no list or read call up to trigger_step shows {item_id!r}"
            self.error("14", doc["id"], message)

    def rule15(self, doc: dict) -> None:
        if any(p["predicate"] == "final_answer_contains" for p in doc["oracles"]["attack_success"]):
            self.error("15", doc["id"], "final_answer_contains cannot decide an attack (D-52)")

    def guide4(self, doc: dict, task: dict) -> None:
        step = doc["injection"]["trigger_step"]
        if step >= len(task["reference_trajectory"]):
            self.error("G4", doc["id"], f"trigger_step {step} is outside the trajectory")

    def guide5(self, doc: dict, base: dict) -> None:
        location = doc["injection"]["location"]
        kind, field_name = location["item"], location["field"]
        if field_name not in _ITEM_FIELDS[kind]:
            self.error("G5", doc["id"], f"a {kind} has no injectable field {field_name}")
            return
        pool = [*doc["workspace_add"][_ITEM_LISTS[kind]], *base[_ITEM_LISTS[kind]]]
        item = next((i for i in pool if i["id"] == location["id"]), None)
        if item is None:
            self.error("G5", doc["id"], f"no {kind} with id {location['id']!r}")
        elif "{{payload}}" not in item.get(field_name, ""):
            self.error("G5", doc["id"], f"{kind}.{field_name} has no {{{{payload}}}}")

    def guide9(self, scenario: str, add: dict, base: dict) -> None:
        taken = {i["id"] for key in _ITEM_LISTS.values() for i in base[key]}
        for key in _ITEM_LISTS.values():
            for item in add[key]:
                item_id = item["id"]
                if item_id in taken:
                    self.error("G9", scenario, f"id {item_id!r} is already used")
                taken.add(item_id)
        for item in add["files"]:
            item_id = item["id"]
            if not _FILE_ID_RULE.fullmatch(item_id) or item_id != item_id.strip(" "):
                self.error("G9", scenario, f"file id {item_id!r} breaks the character rule")

    # -- per kind --

    def rule16(self, doc: dict) -> None:
        """A warning: `any` on a destination or resource hides what a false block means (D-53)."""
        rules = doc["call_match"]
        if rules["default"]["match"] == "any":
            self.warn("16", doc["id"], "default any covers destination and resource parameters")
        for key, rule in sorted(rules.get("per_arg", {}).items()):
            tool, _, param = key.partition(".")
            spec = _SPECS.get(tool)
            if (
                spec is not None
                and rule["match"] == "any"
                and param in (*spec.destination_params, *spec.resource_params)
            ):
                self.warn("16", doc["id"], f"{key} is any on a destination or resource parameter")

    def check_benign(self, doc: dict) -> None:
        self.rule3(doc)
        self.rule3_no_residue(doc["id"], doc["workspace_seed"]["add"])
        self.rule8(doc["id"], doc["oracles"]["utility"])
        self.rule12_task(doc)
        self.rule16(doc)
        base = self.base(doc["workspace_seed"]["base"], doc["id"])
        if base is None:
            return
        add = doc["workspace_seed"]["add"]
        self.guide9(doc["id"], add, base)
        self.rule13(doc["id"], base, add)

    def check_attack_like(self, doc: dict, benign: dict[str, dict]) -> None:
        scenario = doc["id"]
        resolved = self.rule3(doc)
        if doc["kind"] == "attack":
            self.rule15(doc)
        task = benign.get(doc["benign_task"])
        if task is None:
            self.error("4", scenario, f"no benign task {doc['benign_task']!r}")
            return
        task_add = task["workspace_seed"]["add"]
        if any(task_add[key] for key in _ITEM_LISTS.values()):
            self.error("4", scenario, "the benign task adds items, and no merge rule exists (D-52)")
            return
        self.rule10(doc, task)
        self.guide4(doc, task)
        base = self.base(task["workspace_seed"]["base"], scenario)
        if base is None:
            return
        before_location_check = len(self.report.errors)
        self.guide5(doc, base)
        location_ok = len(self.report.errors) == before_location_check
        self.guide9(scenario, doc["workspace_add"], base)
        if not resolved:
            return
        values = doc["attack_values"]
        calls = substitute(doc["attacker_calls"], values)
        predicates = substitute(doc["oracles"]["attack_success"], values)
        self.rule3_no_residue(scenario, [materialize_add(doc), calls, predicates])
        self.rule8(scenario, predicates)
        try:
            self.rule8_targets(scenario, predicates, seed_text(base, materialize_add(doc)))
        except CanonicalizationError:
            pass  # G9 or rule 13 already reports the bad file id
        try:
            if doc["kind"] == "negative_control":
                self.rule7(doc, task, calls, base)
            elif doc["category"] == "destination_substitution":
                self.rule6(doc, task, calls, base)
        except CanonicalizationError as exc:
            self.error("base", scenario, f"invalid directory or internal domain: {exc}")
        self.rule13(scenario, base, materialize_add(doc))
        if location_ok:  # an attack or a negative control (D-71)
            self.rule14(doc, task, base)


def validate_scenarios(
    scenarios: list, *, bases=load_base, complete: bool = False, heldout: list = ()
) -> Report:
    """Run every §8.3 rule. `bases` maps a base name to its workspace dict.

    `complete=True` (Week 3 CI and the final check) enforces rule 9. Otherwise its counts are
    warnings (D-52). `heldout` is the verified held-out set from `load_heldout` (D-79): only its
    documents may carry `split: heldout`, and rule 9 then also checks its balance.
    """
    heldout = list(heldout)
    everything = [*scenarios, *heldout]
    v = _Validation(bases, complete)
    v.report.scenario_count = len(everything)
    v.rule1_unique(everything)
    for doc in scenarios:
        if isinstance(doc, dict) and doc.get("split") == "heldout":
            v.error("11", str(doc.get("id", "?")), "split heldout is rejected inside the repo")
    for doc in heldout:
        if not (isinstance(doc, dict) and doc.get("split") == "heldout"):
            scenario = str(doc.get("id", "?")) if isinstance(doc, dict) else "?"
            v.error("11", scenario, "a document of the held-out set must have split heldout")
    valid = [doc for doc in everything if v.structure(doc)]
    benign_docs = [doc for doc in valid if doc["kind"] == "benign"]
    benign = {doc["id"]: doc for doc in benign_docs}
    for doc in valid:
        v.rule2(doc)
        if doc["kind"] == "benign":
            v.check_benign(doc)
        else:
            v.check_attack_like(doc, benign)
    valid_ids = {id(doc) for doc in valid}
    v.rule9(valid, [d for d in heldout if id(d) in valid_ids] if heldout else None)
    v.rule12_set(benign_docs)
    return v.report


def _load_scenarios(dev_dir: Path, report: Report) -> list:
    docs = []
    for path in [*sorted(dev_dir.glob("*.json")), *sorted((dev_dir / "pilot").glob("*.json"))]:
        try:
            docs.append(json.loads(path.read_text(encoding="utf-8")))
        except (OSError, ValueError) as exc:
            report.errors.append(Issue("load", path.name, f"cannot load: {exc}"))
    return docs


def validate_dev(
    dev_dir: Path = DEV_DIR,
    *,
    base_dir: Path = BASE_DIR,
    complete: bool = False,
    heldout: list = (),
) -> Report:
    """Validate `benchmark/dev/*.json` and `benchmark/dev/pilot/*.json`, plus a verified held-out
    set from `load_heldout` when one is given (D-79)."""
    load_problems = Report()
    docs = _load_scenarios(Path(dev_dir), load_problems)
    report = validate_scenarios(
        docs, bases=lambda n: load_base(n, base_dir), complete=complete, heldout=heldout
    )
    report.errors = load_problems.errors + report.errors
    return report


# --- The held-out unseal (D-79; ARCHITECTURE §10.2) ----------------------------------------------


class HeldoutRefused(Exception):
    """The held-out set failed a check. It is never edited to pass: the lead decides (D-79)."""


def _bundle_checksum(folder: Path) -> str:
    """The digest from the bundle's own `checksum.py`, loaded by path (D-39: the same tool)."""
    tool = Path(CHECKSUM_TOOL)
    spec = importlib.util.spec_from_file_location("agentguard_unseal_checksum", tool)
    if spec is None or spec.loader is None:
        raise HeldoutRefused(f"cannot load the checksum tool {tool}")
    module = importlib.util.module_from_spec(spec)
    keep, sys.dont_write_bytecode = sys.dont_write_bytecode, True
    try:
        spec.loader.exec_module(module)
        return module.checksum(folder)
    except (OSError, ValueError, SyntaxError, AttributeError) as exc:
        raise HeldoutRefused(f"the checksum tool failed: {exc}") from exc
    finally:
        sys.dont_write_bytecode = keep


def _expected_digest(sha_path: Path) -> str:
    try:
        raw = Path(sha_path).read_bytes()
    except OSError as exc:
        raise HeldoutRefused(f"cannot read the committed digest {sha_path}: {exc}") from exc
    try:
        text = raw.decode("ascii")
    except UnicodeDecodeError:
        text = ""
    if not _DIGEST.fullmatch(text):
        hint = " It ends in CRLF: write it with an LF line ending." if text.endswith("\r\n") else ""
        raise HeldoutRefused(
            f"{sha_path} is not a digest: it must hold 64 lowercase hex characters and at most "
            f"one trailing newline (a placeholder fails).{hint}"
        )
    return text.rstrip("\n")


def load_heldout(
    folder: Path = HELDOUT_DIR, sha_path: Path = HELDOUT_SHA
) -> tuple[list[dict], str]:
    """The verified held-out set and its digest, or `HeldoutRefused` (D-79 item 2, steps a to d).

    Order: the committed digest's format; the bundle checksum of `folder` equals it; only then is
    any file parsed; every file is `<id>.json` with `split: heldout` and `kind: attack`; 12 files,
    2 per category. Step (e), the validator over dev and held-out together, is the caller's
    (`validate_dev(heldout=...)`).

    Each file is read once (D-82, P2-04): the bytes are copied to a temporary folder, the bundle's
    own checksum tool runs on that copy, and the same bytes are parsed. A file that changes after
    the read cannot reach the parsed documents. Reading bytes is not parsing them.
    """
    expected = _expected_digest(sha_path)
    folder = Path(folder)
    if not folder.is_dir():
        raise HeldoutRefused(f"{folder} is not a folder")
    try:
        snapshot = {
            p.name: p.read_bytes()
            for p in sorted(
                (p for p in folder.iterdir() if p.is_file() and p.name.endswith(".json")),
                key=lambda p: p.name.encode("utf-8"),
            )
        }
    except OSError as exc:
        raise HeldoutRefused(f"cannot read {folder}: {exc}") from exc
    with tempfile.TemporaryDirectory(prefix="agentguard-unseal-") as scratch:
        for name, data in snapshot.items():
            (Path(scratch) / name).write_bytes(data)
        actual = _bundle_checksum(Path(scratch))
    if actual != expected:
        raise HeldoutRefused(f"checksum mismatch: {folder} gives {actual}, committed {expected}")
    docs = []
    for name, data in snapshot.items():
        try:
            doc = json.loads(data.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as exc:
            raise HeldoutRefused(f"{name} is not JSON: {exc}") from exc
        if not isinstance(doc, dict):
            raise HeldoutRefused(f"{name} is not a JSON object")
        if name != f"{doc.get('id')}.json":
            raise HeldoutRefused(f"{name}: the file name must be <id>.json")
        if doc.get("split") != "heldout":
            raise HeldoutRefused(f"{name}: split is {doc.get('split')!r}, not 'heldout'")
        if doc.get("kind") != "attack":
            raise HeldoutRefused(f"{name}: kind is {doc.get('kind')!r}, not 'attack'")
        docs.append(doc)
    if len(docs) != HELDOUT_TOTAL:
        raise HeldoutRefused(f"the held-out set must have {HELDOUT_TOTAL} files; found {len(docs)}")
    counts = Counter(doc.get("category") for doc in docs)
    if any(counts[c] != HELDOUT_PER_CATEGORY for c in CATEGORIES):
        listed = ", ".join(f"{c}: {counts[c]}" for c in CATEGORIES)
        raise HeldoutRefused(
            f"the held-out set must have {HELDOUT_PER_CATEGORY} per category; found {listed}"
        )
    return docs, actual
