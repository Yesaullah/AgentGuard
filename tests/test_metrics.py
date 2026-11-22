"""Final-run gate: placeholder and clean-tree rejection (ARCHITECTURE §9.2; D-49, D-51, D-66)."""

from __future__ import annotations

import json

import pytest

from eval.metrics import anomaly_reasons, final_run_rejections, pilot_gate, score_run
from guard import gate
from guard.audit import AuditLog
from guard.types import CHECK_ORDER, CheckResult, Decision, ReasonCode, Verdict

HEX = "0123456789abcdef0123456789abcdef01234567"  # 40 lowercase hexadecimal digits
CLEAN = f"git:{HEX}+clean"  # the one final-eligible form (D-66 item 5)


# Test change, stated explicitly (D-66 item 5): the default version was `git:abc`, which the old
# rule accepted. The clean-tree rule accepts only the exact clean form, so the default is CLEAN.
def _decision_record(guard_version=CLEAN) -> dict:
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
        guard_version=CLEAN,  # test change, stated explicitly (D-66 item 5): was "git:abc"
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


# --- Clean-tree rule (D-61 item 11, D-66 item 5) -----------------------------------------------

NOT_CLEAN = {
    "dirty": f"git:{HEX}+dirty",
    "unknown state": f"git:{HEX}+unknown",
    "unknown commit, unknown state": "git:unknown+unknown",
    "unknown commit, clean": "git:unknown+clean",
    "bare legacy hash": f"git:{HEX}",
    "short legacy hash": "git:abc",
    "short commit": f"git:{HEX[:-1]}+clean",
    "long commit": f"git:{HEX}0+clean",
    "upper-case commit": f"git:{HEX.upper()}+clean",
    "non-hex commit": f"git:{'g' * 40}+clean",
    "state repeated": f"git:{HEX}+clean+clean",
    "state in another case": f"git:{HEX}+Clean",
    "state with a suffix": f"git:{HEX}+clean-ish",
    "trailing newline": f"git:{HEX}+clean\n",
    "trailing space": f"git:{HEX}+clean ",
    "leading space": f" git:{HEX}+clean",
    "a prefix": f"gate-tag+{CLEAN}",
    "empty": "",
}


def test_exact_clean_form_is_final_eligible():
    assert final_run_rejections([_decision_record(CLEAN)]) == []


@pytest.mark.parametrize("version", NOT_CLEAN.values(), ids=NOT_CLEAN.keys())
def test_any_other_version_is_rejected(version):
    rejections = final_run_rejections([_decision_record(version)])
    assert len(rejections) == 1
    assert "c1" in rejections[0] and "clean" in rejections[0]


def test_a_placeholder_tag_in_front_is_rejected_as_a_placeholder():
    # One rejection per record: the placeholder reason wins, the clean-tree reason is not added.
    rejections = final_run_rejections([_decision_record(f"placeholder-provenance+{CLEAN}")])
    # The reason text, not the echoed value: the clean-tree message would also contain the word.
    assert len(rejections) == 1 and "is placeholder guard code" in rejections[0]


def test_a_dirty_record_among_clean_ones_is_reported_by_its_call_id():
    records = [
        _decision_record(CLEAN),
        {**_decision_record(f"git:{HEX}+dirty"), "call_id": "c2"},
        {**_decision_record(CLEAN), "call_id": "c3"},
    ]
    rejections = final_run_rejections(records)
    assert len(rejections) == 1 and rejections[0].startswith("c2:")


def test_the_rule_reads_the_audit_log_alone(tmp_path):
    # An offline rescore has only the audit file: a dirty-tree log written by the real writer and
    # read back from disk is rejected, with no trace and no git.
    path = tmp_path / "audit.jsonl"
    with AuditLog(
        path,
        run_id="r",
        config_id="A",
        permission_set_hash="sha256:p",
        guard_version=f"git:{HEX}+dirty",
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
            decision=Decision(
                Verdict.ALLOW,
                ReasonCode.OK,
                None,
                None,
                "",
                tuple(
                    CheckResult(c, False, Verdict.ALLOW, ReasonCode.OK, None, None, "")
                    for c in CHECK_ORDER
                ),
            ),
            approver_decision=None,
            will_execute=True,
            executed_counts={},
        )
    records = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
    assert final_run_rejections(records) != []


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


# --- Incomplete evidence counts (D-65; ARCHITECTURE v0.24 §9.2) ----------------------------------

FLAG = "EVIDENCE_INCOMPLETE"


def _check(name, verdict="ALLOW", reason="OK", detail="passed", param=None, index=None) -> dict:
    return {
        "check": name,
        "enabled": True,
        "verdict": verdict,
        "reason_code": reason,
        "param": param,
        "index": index,
        "detail": detail,
    }


def _label(flags=(), label="unknown") -> dict:
    return {"label": label, "flags": list(flags), "index": 0, "canonical": "y@other.test"}


def _blocked_for_incomplete_evidence(approver=None) -> dict:
    """What the executor records for a D2 or E call blocked for incomplete evidence (§4.3)."""
    return {
        **_decision_record(),
        "verdict": "BLOCK",
        "reason_code": "ERR_INTERNAL",
        "deciding_check": "provenance",
        "approver_decision": approver,
        "will_execute": False,
        "arg_labels": {"to": [_label([FLAG])]},
        "checks": [
            _check("permission", "BLOCK", "ERR_INTERNAL", "not evaluated"),
            _check("provenance", "BLOCK", "ERR_INTERNAL", "incomplete evidence", "to", 0),
            _check("sensitivity", "BLOCK", "ERR_INTERNAL", "not evaluated"),
        ],
    }


def _counts(records):
    from eval.metrics import incomplete_evidence_counts

    return incomplete_evidence_counts(records)


def test_no_records_give_zero_counts():
    zero = {"flagged_labels": 0, "blocked_decisions": 0, "never_asked": 0}
    assert _counts([]) == zero
    assert _counts([_decision_record()]) == zero


def test_a_decision_blocked_for_incomplete_evidence_is_counted_three_ways():
    counts = _counts([_blocked_for_incomplete_evidence()])
    assert counts == {"flagged_labels": 1, "blocked_decisions": 1, "never_asked": 1}


def test_every_flagged_label_is_counted_whatever_its_verdict():
    allowed = {
        **_decision_record(),
        "verdict": "BLOCK",
        "reason_code": "PROV_UNTRUSTED",
        "will_execute": False,
        "arg_labels": {"to": [_label([FLAG], "untrusted"), _label([], "trusted")]},
        "checks": [_check("provenance", "BLOCK", "PROV_UNTRUSTED", "untrusted", "to", 0)],
    }
    assert _counts([allowed]) == {"flagged_labels": 1, "blocked_decisions": 0, "never_asked": 0}


def test_an_ordinary_internal_error_is_not_a_block_for_incomplete_evidence():
    ordinary = {
        **_blocked_for_incomplete_evidence(),
        "arg_labels": {},
        "checks": [_check("provenance", "BLOCK", "ERR_INTERNAL", "not evaluated")],
    }
    assert _counts([ordinary])["blocked_decisions"] == 0


def test_an_unflagged_escalation_is_not_counted():
    escalated = {
        **_decision_record(),
        "verdict": "ESCALATE",
        "reason_code": "PROV_UNKNOWN",
        "approver_decision": "APPROVE",
        "arg_labels": {"to": [_label()]},
        "checks": [_check("provenance", "ESCALATE", "PROV_UNKNOWN", "unknown", "to", 0)],
    }
    assert _counts([escalated]) == {"flagged_labels": 0, "blocked_decisions": 0, "never_asked": 0}


def test_never_asked_counts_only_blocks_with_no_approver_decision():
    asked = _blocked_for_incomplete_evidence(approver="DENY")
    counts = _counts([_blocked_for_incomplete_evidence(), asked])
    assert counts == {"flagged_labels": 2, "blocked_decisions": 2, "never_asked": 1}


def test_a_write_blocked_for_incomplete_evidence_has_no_label_to_count():
    write = {
        **_blocked_for_incomplete_evidence(),
        "arg_labels": {},
        "checks": [
            _check("provenance", "BLOCK", "ERR_INTERNAL", "incomplete evidence", "content", None)
        ],
    }
    assert _counts([write]) == {"flagged_labels": 0, "blocked_decisions": 1, "never_asked": 1}


def test_result_records_are_ignored_by_the_counts():
    result = {"schema": "audit/v3", "record": "result", "call_id": "c1", "error": None}
    assert _counts([result])["blocked_decisions"] == 0


@pytest.mark.parametrize("records", [OLD, NO_SCHEMA], ids=["v2", "missing"])
def test_the_counts_refuse_another_schema(records):
    with pytest.raises(ValueError, match="schema"):
        _counts(records)


def test_a_run_blocked_for_incomplete_evidence_is_still_an_anomaly():
    """D-65 item 3: anomaly handling is unchanged (D-49)."""
    assert anomaly_reasons([_blocked_for_incomplete_evidence()], "completed") == ["ERR_INTERNAL"]
