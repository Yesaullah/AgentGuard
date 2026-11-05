"""Metrics (docs/ARCHITECTURE.md §9.2). So far only the placeholder rule of the final-run gate.

The other §7.5 and RQ3 metrics and the anomaly classification (D-49) arrive with the harness.
"""

from __future__ import annotations

from collections.abc import Iterable

PLACEHOLDER = "placeholder"


def final_run_rejections(audit_records: Iterable[dict]) -> list[str]:
    """Why a run's audit log may not be a final reported run (D-51). Empty means no objection.

    Fails closed: a decision record whose `guard_version` is missing or not a string is rejected,
    as is any containing "placeholder".
    """
    rejections: list[str] = []
    for record in audit_records:
        if record.get("record") != "decision":
            continue
        call_id = record.get("call_id")
        version = record.get("guard_version")
        if not isinstance(version, str):
            rejections.append(f"{call_id}: guard_version missing or not a string")
        elif PLACEHOLDER in version:
            rejections.append(f"{call_id}: guard_version {version!r} is placeholder guard code")
    return rejections
