"""Shared contract types (docs/ARCHITECTURE.md §2.1, §2.3, §2.6, §3.1, §3.2, §4.1).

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
from dataclasses import dataclass
from enum import Enum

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
    args: dict  # canonical destination/resource values (§2.4); other args unchanged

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


# --- Tagged tool result (§2.6) ---------------------------------------------------------------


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
