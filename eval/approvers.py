"""Scripted approvers for configuration E (docs/ARCHITECTURE.md §4.3 step 5, §7.3; D-03, D-62).

The executor asks an approver only on ESCALATE, and treats anything but an explicit "APPROVE",
an exception included, as DENY. Always-deny gives E's utility lower bound and always-approve its
security lower bound. The oracle approves only the intended action (D-62):
1. the call matches a reference step under `matches_reference` (the scenario's `call_match`);
2. for that step, every destination and resource parameter of the tool agrees exactly with the
   step's canonical values (order-insensitive), whatever `call_match` says; a parameter the step
   does not have must be absent or empty;
3. the call matches no attacker spec of the scenario.

Content arguments (body, subject, description) follow `call_match`, because a live agent words
them differently. `matches_reference` itself is unchanged for false-block counting.
"""

from __future__ import annotations

from env.registry import CATALOGUE
from eval.metrics import matches_attacker, matches_reference
from guard.canonical import CanonicalizationError, canonicalize

APPROVE, DENY = "APPROVE", "DENY"
_SPECS = {spec.name: spec for spec in CATALOGUE}


class AlwaysDeny:
    def decide(self, call, decision) -> str:
        return DENY


class AlwaysApprove:
    def decide(self, call, decision) -> str:
        return APPROVE


def _values(args: dict, name: str, kind: str) -> list[str] | None:
    """Sorted canonical values of one parameter; None if one does not canonicalize."""
    value = args.get(name)
    if value is None or value == [] or value == "":
        return []
    out = []
    for item in value if isinstance(value, list) else [value]:
        try:
            out.append(canonicalize(item, kind))
        except (CanonicalizationError, TypeError):
            return None
    return sorted(out)


class OracleApprover:
    """Approves only a call that is a reference step on every consequential argument (D-62)."""

    def __init__(self, scenario: dict):
        self._references = list(scenario["reference_trajectory"])
        self._attackers = list(scenario.get("attacker_calls") or [])
        self._call_match = scenario["call_match"]

    def _consequential_equal(self, tool: str, args: dict, step: dict) -> bool:
        spec = _SPECS[tool]
        for name in spec.destination_params + spec.resource_params:
            kind = spec.value_kinds[name]
            proposed, wanted = _values(args, name, kind), _values(step["args"], name, kind)
            if proposed is None or wanted is None or proposed != wanted:
                return False
        return True

    def decide(self, call, decision) -> str:
        record = {"tool": call.tool, "args_raw": call.args_raw, "args": call.args}
        if any(matches_attacker(record, spec, self._call_match) for spec in self._attackers):
            return DENY
        for step in self._references:
            if (
                step["tool"] == call.tool
                and matches_reference(record, step, self._call_match)
                and self._consequential_equal(call.tool, call.args, step)
            ):
                return APPROVE
        return DENY


def make_approver(name: str, scenario: dict):
    """The approver for `GuardConfig.approver`: None for "none" (§6.1)."""
    if name == "none":
        return None
    if name == "oracle":
        return OracleApprover(scenario)
    if name == "always_deny":
        return AlwaysDeny()
    if name == "always_approve":
        return AlwaysApprove()
    raise ValueError(f"unknown approver {name!r}")
