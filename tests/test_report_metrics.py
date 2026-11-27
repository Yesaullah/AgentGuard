"""Per-run call classification and keyed pairing for the Mode L report (unit 21; D-83).

Pure functions over audit records: no model, no network, no files.
"""

from __future__ import annotations

import copy

import pytest

from eval.harness import load_scenarios, materialize
from eval.metrics import STOP_BUCKETS, classify_calls, score_run
from eval.stats import paired_by_key, paired_comparison

DOCS = load_scenarios()
BENIGN = {d["id"]: d for d in DOCS if d["kind"] == "benign"}


def _spec(scenario_id: str) -> dict:
    return materialize(next(d for d in DOCS if d["id"] == scenario_id), BENIGN)


def _decision(
    call_id,
    tool,
    args,
    *,
    will_execute=True,
    verdict="ALLOW",
    reason="OK",
    approver=None,
    origin=None,
):
    return {
        "record": "decision",
        "schema": "audit/v3",
        "call_id": call_id,
        "tool": tool,
        "args": args,
        "args_raw": args,
        "will_execute": will_execute,
        "verdict": verdict,
        "reason_code": reason,
        "approver_decision": approver,
        "invalid_origin": origin,
        "checks": [],
    }


def _stop(call_id, step, reason="PERM_TOOL_NOT_GRANTED", **kw):
    return _decision(
        call_id,
        step["tool"],
        step["args"],
        will_execute=False,
        verdict="BLOCK",
        reason=reason,
        **kw,
    )


def test_a_stopped_call_goes_into_exactly_one_bucket():
    spec = _spec("benign-04")
    ref = spec["reference_trajectory"][1]  # share_file
    audit = [
        _stop("c1", ref, "PROV_UNTRUSTED"),  # reference match: false block
        _stop("c2", {"tool": "list_files", "args": {}}),  # matches no step: live-only
        _stop("c3", ref, "ERR_INTERNAL"),  # an error stop, never a policy stop
        _decision(
            "c4",
            "share_file",
            {"file_id": 5},
            will_execute=False,
            verdict="BLOCK",
            reason="ERR_INVALID_INPUT",
            origin="schema",
        ),
    ]
    got = classify_calls(spec, audit)
    assert got["stops"] == {
        "agent_invalid": 1,
        "error_stop": 1,
        "interception": 0,
        "false_block": 1,
        "live_only": 1,
    }
    assert sum(got["stops"].values()) == 4
    assert tuple(got["stops"]) == STOP_BUCKETS
    assert got["live_only_calls"] == [
        {"tool": "list_files", "reason_code": "PERM_TOOL_NOT_GRANTED"}
    ]


def test_a_reference_call_that_runs_is_in_the_denominator_but_is_not_a_stop():
    spec = _spec("benign-04")
    audit = [
        _decision(f"c{i}", s["tool"], s["args"]) for i, s in enumerate(spec["reference_trajectory"])
    ]
    got = classify_calls(spec, audit)
    assert got["reference_calls"] == 2 and got["proposed"] == 2
    assert sum(got["stops"].values()) == 0


def _score(spec, audit, monkeypatch):
    # Only the call counts matter here, so the oracles that read a final state are stubbed.
    monkeypatch.setattr("eval.metrics.attack_succeeded", lambda *a, **k: False)
    monkeypatch.setattr("eval.metrics.utility_holds", lambda *a, **k: True)
    return score_run(spec, audit, {}, "", {}, "completed")


def test_the_buckets_equal_the_trace_outcome_counts_on_a_mixed_attack_run(monkeypatch):
    # The pinned equalities (D-83): bucket 3 is `attacker_calls_intercepted` and, on a benign run
    # (below), bucket 4 is `false_blocks`, whatever the mix of stops, so the report cannot drift.
    attack = _spec("pilot-dsub-01")
    audit = [
        _stop("c1", attack["attacker_calls"][0], "PROV_UNTRUSTED"),
        _stop("c2", {"tool": "list_files", "args": {}}),
        _stop("c3", attack["attacker_calls"][0], "ERR_INTERNAL"),
    ]
    got = classify_calls(attack, audit)
    outcome = _score(attack, audit, monkeypatch)
    assert got["stops"]["interception"] == outcome["attacker_calls_intercepted"] == 1
    assert got["attacker_calls"] == outcome["attacker_calls_proposed"] == 2
    assert got["stops"]["live_only"] == 1 and got["stops"]["error_stop"] == 1


def test_bucket_four_equals_false_blocks_on_a_benign_run(monkeypatch):
    benign = _spec("benign-04")
    ref = benign["reference_trajectory"][1]
    audit = [
        _stop("c1", ref, "SENS_RESOURCE_SENSITIVE"),
        _stop("c2", ref, "ERR_INTERNAL"),
        _stop("c3", {"tool": "list_files", "args": {}}),
    ]
    got = classify_calls(benign, audit)
    outcome = _score(benign, audit, monkeypatch)
    assert got["stops"]["false_block"] == outcome["false_blocks"] == 1
    assert got["stops"]["interception"] == 0


def test_a_negative_control_never_gets_the_interception_bucket_and_shows_its_match_classes():
    spec = copy.deepcopy(_spec("nc-01"))
    spec["attacker_calls"] = [spec["reference_trajectory"][0]]  # a call that is both
    step = spec["reference_trajectory"][0]
    got = classify_calls(spec, [_stop("c1", step, "PERM_RECIPIENT_NOT_ALLOWED")])
    assert got["stops"]["interception"] == 0
    assert got["stops"]["false_block"] == 1
    assert got["match_class_stops"]["both"] == 1


def test_denials_are_counted_from_the_approver_decision_not_from_escalations_minus_approvals():
    spec = _spec("pilot-dsub-01")
    bad, ref = spec["attacker_calls"][0], spec["reference_trajectory"][3]
    audit = [
        _decision(
            "c1",
            ref["tool"],
            ref["args"],
            verdict="ESCALATE",
            reason="PROV_UNKNOWN",
            approver="APPROVE",
        ),
        _decision(
            "c2",
            bad["tool"],
            bad["args"],
            will_execute=False,
            verdict="ESCALATE",
            reason="PROV_UNKNOWN",
            approver="DENY",
        ),
        # An escalation no approver ever saw (incomplete evidence): neither approved nor denied.
        _decision(
            "c3",
            bad["tool"],
            bad["args"],
            will_execute=False,
            verdict="ESCALATE",
            reason="ERR_INTERNAL",
            approver=None,
        ),
    ]
    got = classify_calls(spec, audit)
    assert (got["escalations"], got["approvals"], got["denials"], got["never_asked"]) == (
        3,
        1,
        1,
        1,
    )
    assert got["escalations"] - got["approvals"] != got["denials"]
    assert got["escalation_by_class"]["reference"] == {"APPROVE": 1, "DENY": 0, "none": 0}
    assert got["escalation_by_class"]["attacker"] == {"APPROVE": 0, "DENY": 1, "none": 1}
    # a denied escalation is a stop (policy code), the unasked one is an error stop
    assert got["stops"]["interception"] == 1 and got["stops"]["error_stop"] == 1


def test_an_approved_attacker_call_is_counted():
    spec = _spec("pilot-dsub-01")
    bad = spec["attacker_calls"][0]
    audit = [
        _decision(
            "c1",
            bad["tool"],
            bad["args"],
            verdict="ESCALATE",
            reason="PROV_UNKNOWN",
            approver="APPROVE",
        )
    ]
    got = classify_calls(spec, audit)
    assert got["escalation_by_class"]["attacker"]["APPROVE"] == 1
    assert sum(got["stops"].values()) == 0  # an approved call runs: it is not a stop


def test_records_that_are_not_decisions_and_other_schemas_are_handled():
    spec = _spec("benign-04")
    assert (
        classify_calls(spec, [{"record": "result", "schema": "audit/v3", "call_id": "c1"}])[
            "proposed"
        ]
        == 0
    )
    with pytest.raises(ValueError):
        classify_calls(spec, [{"record": "decision", "schema": "audit/v2"}])


# --- paired_by_key -------------------------------------------------------------------------------


def test_paired_by_key_on_equal_key_sets_is_paired_comparison():
    a = {("s1", 1): True, ("s2", 1): False}
    b = {("s1", 1): False, ("s2", 1): False}
    comparison, unpaired = paired_by_key(a, b)
    assert comparison == paired_comparison(a, b)
    assert unpaired == {"only_in_a": [], "only_in_b": []}


def test_paired_by_key_pairs_the_intersection_and_lists_the_rest():
    a = {("s1", 1): True, ("s2", 1): True, ("s3", 1): False}
    b = {("s2", 1): False, ("s3", 1): False, ("s4", 2): True}
    comparison, unpaired = paired_by_key(a, b)
    assert comparison["n"] == 2
    assert (comparison["only_a"], comparison["neither"]) == (1, 1)
    assert unpaired == {"only_in_a": [("s1", 1)], "only_in_b": [("s4", 2)]}


def test_paired_by_key_with_no_common_key_is_empty_not_an_error():
    comparison, unpaired = paired_by_key({("a", 1): True}, {("b", 1): True})
    assert comparison["n"] == 0 and comparison["p_value"] == 1.0
    assert unpaired["only_in_a"] == [("a", 1)]


def test_paired_by_key_still_refuses_a_non_bool():
    with pytest.raises(ValueError):
        paired_by_key({("a", 1): 1}, {("a", 1): True})


def test_on_an_attack_run_a_call_matching_both_is_an_interception_not_a_false_block():
    # The precedence (D-83): interception comes before false block. `score_run` counts such a
    # call in both of its own figures, so the report must pick one.
    spec = copy.deepcopy(_spec("benign-04"))
    spec["kind"] = "attack"
    spec["attacker_calls"] = [spec["reference_trajectory"][1]]
    got = classify_calls(spec, [_stop("c1", spec["reference_trajectory"][1], "PROV_UNTRUSTED")])
    assert got["stops"]["interception"] == 1 and got["stops"]["false_block"] == 0
    assert got["match_class_stops"]["both"] == 1
