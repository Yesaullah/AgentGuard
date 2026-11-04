"""PLACEHOLDER gate (docs/ARCHITECTURE.md §3; D-51 item 12). Role 3 replaces this module.

Holds the §3 interface so the executor needs no change when the real gate arrives. It decides
nothing: it allows only when every check is disabled, and raises otherwise, so no run with a
check enabled can appear to pass. The executor turns the exception into BLOCK `ERR_INTERNAL`.

`VERSION_TAG` goes into every audit record's `guard_version`, and the final-run gate rejects it
(`eval/metrics.py`). The real gate sets it to "".
"""

from __future__ import annotations

from guard.types import CHECK_ORDER, CheckResult, Decision, GateInput, ReasonCode, Verdict

VERSION_TAG = "placeholder"


def evaluate(inp: GateInput) -> Decision:
    config = inp.config
    if config.permission_check or config.sensitivity_check or config.provenance_mode != "none":
        raise NotImplementedError("placeholder gate: a check is enabled and no real gate exists")
    checks = tuple(
        CheckResult(check, False, Verdict.ALLOW, ReasonCode.OK, None, None, "disabled")
        for check in CHECK_ORDER
    )
    return Decision(Verdict.ALLOW, ReasonCode.OK, None, None, "all checks disabled", checks)
