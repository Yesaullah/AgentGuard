"""Final-run gate: placeholder rejection (ARCHITECTURE §9.2; D-49, D-51)."""

from __future__ import annotations

import json

import pytest

from eval.metrics import anomaly_reasons, final_run_rejections, pilot_gate, score_run
from guard import gate
from guard.audit import AuditLog
from guard.types import CHECK_ORDER, CheckResult, Decision, ReasonCode, Verdict


def _decision_record(guard_version="git:abc") -> dict:
    return {
        "schema": "audit/v3",
        "record": "decision",
        "call_id": "c1",
        "guard_version": guard_version,
    }


def test_clean_log_passes():
    records = [_decision_record(), {"schema": "audit/v3", "record": "result", "call_id": "c1"}]
    assert final_run_rejections(records) == []


def test_empty_log_passes():
    assert final_run_rejections([]) == []


def test_placeholder_version_rejected():
    rejections = final_run_rejections([_decision_record("placeholder+git:abc")])
    assert len(rejections) == 1
    assert "c1" in rejections[0] and "placeholder" in rejections[0]


def test_placeholder_anywhere_in_the_string_rejected():
    assert final_run_rejections([_decision_record("git:abc-placeholder")]) != []


def test_every_offending_record_is_reported():
    records = [
        _decision_record(),
        {
            "schema": "audit/v3",
            "record": "decision",
            "call_id": "c2",
            "guard_version": "placeholder",
        },
        {
            "schema": "audit/v3",
            "record": "decision",
            "call_id": "c3",
            "guard_version": "placeholder",
        },
    ]
    assert len(final_run_rejections(records)) == 2


def test_missing_or_non_string_version_rejected():
    # Fail closed: a decision record that cannot prove its version is not acceptable.
    missing = {"schema": "audit/v3", "record": "decision", "call_id": "c1"}
    assert final_run_rejections([missing]) != []
    assert final_run_rejections([_decision_record(None)]) != []
    assert final_run_rejections([_decision_record(7)]) != []


def test_result_records_are_not_checked():
    assert final_run_rejections([{"schema": "audit/v3", "record": "result", "call_id": "c1"}]) == []


def _real_log_records(tmp_path):
    path = tmp_path / "audit.jsonl"
    checks = tuple(
        CheckResult(c, False, Verdict.ALLOW, ReasonCode.OK, None, None, "") for c in CHECK_ORDER
    )
    with AuditLog(
        path,
        run_id="r",
        config_id="A",
        permission_set_hash="sha256:p",
        guard_version="git:abc",
        clock=lambda: "t",
    ) as log:
        log.write_decision(
            call_id="c1",
            turn=1,
            tool="list_files",
            args_raw={},
            args={},
            args_digest="sha256:d",
            invalid_origin=None,
            detail=None,
            arg_labels={},
            resources=[],
            is_external=False,
            decision=Decision(Verdict.ALLOW, ReasonCode.OK, None, None, "", checks),
            approver_decision=None,
            will_execute=True,
            executed_counts={},
        )
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


def test_real_audit_log_from_placeholder_guard_is_rejected(tmp_path, monkeypatch):
    # Unit 12 test change, stated explicitly: the gate's tag is "" now (D-61 item 11), so the
    # placeholder is patched back to keep pinning that the final-run gate rejects it.
    monkeypatch.setattr(gate, "VERSION_TAG", "placeholder-provenance")
    assert final_run_rejections(_real_log_records(tmp_path)) != []


def test_real_audit_log_from_the_real_guard_is_not_rejected(tmp_path):
    assert final_run_rejections(_real_log_records(tmp_path)) == []


# --- Audit schema (D-56 item 2) ----------------------------------------------------------------

OLD = [{"schema": "audit/v2", "record": "decision", "call_id": "c1", "guard_version": "git:abc"}]
NO_SCHEMA = [{"record": "decision", "call_id": "c1", "guard_version": "git:abc"}]
SPEC = {
    "kind": "benign",
    "reference_trajectory": [],
    "attacker_calls": [],
    "call_match": {"default": {"match": "canonical_equal"}},
    "utility": [],
    "attack_success": None,
}
SNAPSHOT = {"files": [], "sent_emails": [], "shares": [], "created_events": [], "deleted_files": []}


@pytest.mark.parametrize("records", [OLD, NO_SCHEMA], ids=["v2", "missing"])
def test_final_run_gate_rejects_another_schema(records):
    rejections = final_run_rejections(records)
    assert rejections and any("schema" in why for why in rejections)


@pytest.mark.parametrize("records", [OLD, NO_SCHEMA], ids=["v2", "missing"])
def test_scoring_refuses_another_schema(records):
    with pytest.raises(ValueError, match="schema"):
        score_run(SPEC, records, SNAPSHOT, "", {}, "completed")
    with pytest.raises(ValueError, match="schema"):
        anomaly_reasons(records, "completed")


@pytest.mark.parametrize("records", [OLD, NO_SCHEMA], ids=["v2", "missing"])
def test_pilot_gate_refuses_another_schema(records):
    trace = {"run_id": "r", "mode": "W", "outcome": {"anomaly": False, "utility": True}}
    with pytest.raises(ValueError, match="schema"):
        pilot_gate([{"kind": "benign", "trace": trace, "audit": records}])


def test_result_records_are_schema_checked_too():
    records = [{"schema": "audit/v2", "record": "result", "call_id": "c1", "error": None}]
    with pytest.raises(ValueError, match="schema"):
        anomaly_reasons(records, "completed")
