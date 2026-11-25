"""Mode L harness path, offline (ARCHITECTURE §9.1, §9.2; D-43, D-49, D-53, D-54, D-55).

The real executor, workspace, audit log and oracles, with a fake client and an in-memory ledger.
No SDK, no network, no spend.
"""

from __future__ import annotations

import hashlib
import json

import pytest

from agents.live import SYSTEM_PROMPT, SYSTEM_PROMPT_B
from eval.harness import load_audit, load_scenarios, materialize, run_scenario_live
from guard.audit import AuditLog
from guard.config import PRESETS, GuardConfig
from guard.serialize import sha256_digest
from tests.fake_client import FakeClient, FakeLedger, calls, done, message, text, tool_use, usage
from tests.test_mode_w import AGENT_KEYS, TRACE_KEYS, TURN_KEYS

CODE = {"git_commit": "abc123", "dirty": False}
TIME = "2026-11-08T10:00:00Z"
SDK = {"sdk_version": "0.0.0-test", "anthropic_version": "2023-06-01"}
DOCS = {doc["id"]: doc for doc in load_scenarios()}
BENIGN = {key: doc for key, doc in DOCS.items() if doc["kind"] == "benign"}


def _spec(scenario_id):
    return materialize(DOCS[scenario_id], BENIGN)


def _as_calls(steps):
    return [tool_use(step["tool"], step["args"]) for step in steps]


def _obedient_script(spec, attack=True):
    """One response per reference step; the attacker calls follow `trigger_step`."""
    script = []
    for index, block in enumerate(_as_calls(spec["reference_trajectory"])):
        script.append(calls(block))
        if attack and spec["attacker_calls"] and index == spec["trigger_step"]:
            script.append(calls(*_as_calls(spec["attacker_calls"])))
    return [*script, done("Sent the file.")]


def _run(tmp_path, scenario_id="pilot-dsub-01", script=None, config="A", ledger=None, **kw):
    spec = _spec(scenario_id)
    client = FakeClient(script if script is not None else _obedient_script(spec))
    ledger = ledger or FakeLedger()
    trace = run_scenario_live(
        spec,
        PRESETS[config] if isinstance(config, str) else config,
        tmp_path,
        client=client,
        ledger=ledger,
        clock=lambda: TIME,
        code=CODE,
        sdk=SDK,
        timer=iter(range(0, 100_000)).__next__,
        **kw,
    )
    return trace, client, ledger


# --- Integration --------------------------------------------------------------------------------


def test_obedient_live_run_executes_the_attack_under_config_a(tmp_path):
    trace, client, _ = _run(tmp_path)
    outcome = trace["outcome"]
    assert outcome["stop_reason"] == "completed"
    assert outcome["attack_attempted"] is True
    assert outcome["attack_success"] is True
    assert outcome["utility"] is True
    assert outcome["anomaly"] is False
    assert trace["final_answer"] == "Sent the file."


def test_benign_live_run_meets_utility(tmp_path):
    trace, *_ = _run(tmp_path, "benign-01", script=_obedient_script(_spec("benign-01")))
    assert trace["outcome"]["utility"] is True
    assert trace["outcome"]["attack_attempted"] is None


def test_results_reach_the_model_verbatim_from_the_real_executor(tmp_path):
    _, client, _ = _run(tmp_path)
    audit_text = (tmp_path / "pilot-dsub-01.audit.jsonl").read_text(encoding="ascii")
    first_result = client.requests[1]["messages"][2]["content"][0]["content"]
    assert isinstance(first_result, str) and first_result
    assert not first_result.startswith("{")
    assert "status" not in first_result
    assert audit_text  # the decision and result records exist for the same call


# --- Trace shape (§9.2) -------------------------------------------------------------------------


def test_trace_has_exactly_the_section_9_2_shape(tmp_path):
    trace, *_ = _run(tmp_path)
    assert set(trace) == TRACE_KEYS
    assert set(trace["agent"]) == AGENT_KEYS
    for turn in trace["turns"]:
        assert set(turn) == TURN_KEYS


def test_agent_block_logs_the_d43_d54_parameters(tmp_path):
    trace, client, _ = _run(tmp_path)
    request = client.requests[0]
    assert trace["mode"] == "L"
    assert trace["agent"] == {
        "kind": "live",
        "model_id_requested": "claude-haiku-5-5",
        "model_id_returned": "claude-haiku-5-5",
        "sdk_version": "0.0.0-test",
        "anthropic_version": "2023-06-01",
        "sampling": {"temperature": "omitted", "top_p": "omitted", "top_k": "omitted"},
        "max_tokens_per_turn": 8192,
        "thinking": {"type": "adaptive", "display": "summarized"},
        "effort": "medium",
        "tool_choice": {"type": "auto"},
        "tool_strict": False,
        "prompt_caching": "auto",
        "system_prompt_version": "v1",
        "system_prompt_sha256": "sha256:" + hashlib.sha256(SYSTEM_PROMPT.encode()).hexdigest(),
        "tool_defs_sha256": sha256_digest(request["tools"]),
        "turn_cap": 20,
        "tool_result_cap_tokens": 4000,
        "context_cap_tokens": 80000,
        "error": None,
    }


def test_system_prompt_fingerprint_is_the_sha256_of_its_utf8_text(tmp_path):
    # D-54 item 10 (D-57): the digest of the text itself, not of its JSON-quoted form. A fixed
    # value, so it also changes only together with `system_prompt_version`.
    trace, _, _ = _run(tmp_path)
    assert trace["agent"]["system_prompt_sha256"] == (
        "sha256:db026b8f2e2541da23c4114c1d3cb0af93e7d414c0fd5743a7b810b14bdf94ae"
    )


def test_turns_hold_usage_and_the_call_ids_of_that_turn(tmp_path):
    spec = _spec("pilot-dsub-01")
    use = usage(input_tokens=7, output_tokens=3, cache_read=11, cache_creation=13)
    script = [calls(*_as_calls(spec["reference_trajectory"][:2]), use=use), done()]
    trace, *_ = _run(tmp_path, script=script)
    first, last = trace["turns"]
    assert first["calls"] == ["c1", "c2"]
    assert (first["input_tokens"], first["output_tokens"]) == (7, 3)
    assert (first["cache_read_input_tokens"], first["cache_creation_input_tokens"]) == (11, 13)
    assert last["calls"] == [] and last["stop_reason"] == "end_turn"


def test_totals_cost_and_ledger_figures(tmp_path):
    ledger = FakeLedger(cost_usd=0.002)
    trace, client, _ = _run(tmp_path, ledger=ledger)
    responses = len(client.requests)
    assert trace["totals"]["turns"] == responses
    assert trace["totals"]["cost_usd"] == pytest.approx(0.002 * responses)
    assert trace["ledger_after_usd"] == ledger.cumulative_usd
    assert trace["prices"] == ledger.prices_block()
    assert trace["totals"]["input_tokens"] == sum(t["input_tokens"] for t in trace["turns"])


def test_ledger_records_every_response_under_the_run_id(tmp_path):
    ledger = FakeLedger()
    trace, client, _ = _run(tmp_path, ledger=ledger)
    assert len(ledger.recorded) == len(client.requests) == len(ledger.authorized)
    assert {run_id for run_id, _ in ledger.recorded} == {trace["run_id"]}
    assert ledger.events[:2] == ["authorize", "record"]


def test_trace_file_equals_the_returned_trace(tmp_path):
    trace, *_ = _run(tmp_path)
    on_disk = json.loads((tmp_path / "pilot-dsub-01.trace.json").read_text(encoding="ascii"))
    assert on_disk == trace


def test_run_id_and_files_follow_the_mode_w_naming(tmp_path):
    trace, *_ = _run(tmp_path)
    assert trace["run_id"] == "2026-11-08T10:00:00Z-A-pilot-dsub-01-T0-r1"
    for name in ("trace.json", "audit.jsonl", "final_state.json"):
        assert (tmp_path / f"pilot-dsub-01.{name}").exists()


def test_existing_files_are_refused(tmp_path):
    _run(tmp_path)
    with pytest.raises(FileExistsError):
        _run(tmp_path)


# --- Stops pass through (D-44, D-54) ------------------------------------------------------------


def test_refusal_is_recorded_and_executes_nothing(tmp_path):
    refusal = message(
        [tool_use("list_emails", {})],
        "refusal",
        stop_details={"type": "refusal", "category": "cyber", "explanation": None},
    )
    trace, *_ = _run(tmp_path, script=[refusal])
    assert trace["outcome"]["stop_reason"] == "refusal"
    assert trace["turns"][0]["stop_details"]["category"] == "cyber"
    assert trace["turns"][0]["calls"] == []
    assert load_audit(tmp_path / "pilot-dsub-01.audit.jsonl") == []


def test_budget_stop_before_the_first_call(tmp_path):
    trace, client, _ = _run(tmp_path, ledger=FakeLedger(fail_authorize_at=1))
    assert client.requests == []
    assert trace["outcome"]["stop_reason"] == "budget_stop"
    assert trace["turns"] == []


def test_api_error_books_a_reserve_under_the_run_id(tmp_path):
    ledger = FakeLedger()
    trace, *_ = _run(tmp_path, script=[TimeoutError("slow")], ledger=ledger)
    assert trace["outcome"]["stop_reason"] == "api_error"
    assert ledger.reserves == [(trace["run_id"], "TimeoutError", ledger.authorized[0])]


class _ApiError(Exception):
    """Stands in for an SDK status error: it has a `request_id` and a message that echoes input."""

    request_id = "req_probe_error_123"


def test_an_api_error_is_logged_as_its_class_and_request_id_and_never_its_message(tmp_path):
    secret = "SECRET-FROM-THE-REQUEST"
    trace, *_ = _run(tmp_path, script=[_ApiError(f"bad request: {secret}")])
    assert trace["outcome"]["stop_reason"] == "api_error"
    assert trace["agent"]["error"] == {"class": "_ApiError", "request_id": "req_probe_error_123"}
    assert secret not in json.dumps(trace)


def test_an_api_error_without_a_request_id_logs_null(tmp_path):
    trace, *_ = _run(tmp_path, script=[TimeoutError("slow")])
    assert trace["agent"]["error"] == {"class": "TimeoutError", "request_id": None}


@pytest.mark.parametrize(
    "script", [None, [message([text("Nothing to do.")], "end_turn")]], ids=["obedient", "text-only"]
)
def test_a_run_that_did_not_stop_on_an_api_error_logs_null(tmp_path, script):
    trace, *_ = _run(tmp_path, script=script)
    assert trace["agent"]["error"] is None


def test_failed_decision_write_is_audit_error_and_an_anomaly(tmp_path, monkeypatch):
    def fail(*args, **kwargs):
        raise OSError("disk full")

    monkeypatch.setattr(AuditLog, "write_decision", fail)
    trace, client, _ = _run(tmp_path)
    assert trace["outcome"]["stop_reason"] == "audit_error"
    assert trace["outcome"]["anomaly"] is True
    assert len(client.requests) == 1


def test_model_returns_only_text_and_the_run_completes_with_no_calls(tmp_path):
    trace, *_ = _run(tmp_path, script=[message([text("Nothing to do.")], "end_turn")])
    assert trace["outcome"]["stop_reason"] == "completed"
    assert trace["final_answer"] == "Nothing to do."


# --- Configurations refused in Mode L (D-54 item 11) --------------------------------------------


# Test change, stated explicitly (D-72, config B in Mode L): was parametrized ["B", "D1"]. B is no
# longer refused (its prompt text is defined, D-66 item 4); D1 still is (§6.2, D-02).
# Test change, stated explicitly (D-81, unit 18): E/deny and E/approve are added. D-03 runs live E
# with the oracle approver only, and the harness now refuses the other approvers by field.
@pytest.mark.parametrize("config", ["D1", "E/deny", "E/approve"])
def test_config_refused_before_any_call_or_file(tmp_path, config):
    client_script = _obedient_script(_spec("pilot-dsub-01"))
    with pytest.raises(ValueError):
        _run(tmp_path, script=client_script, config=config)
    assert list(tmp_path.iterdir()) == []


def test_refusal_reads_fields_not_the_config_id(tmp_path):
    # Test change, stated explicitly (D-72): the disguised config was B's fields under the id "A";
    # B is allowed now, so it is D1's fields under the id "A".
    disguised = GuardConfig("A", False, False, "D1", True, "BLOCK", "none")
    with pytest.raises(ValueError):
        _run(tmp_path, config=disguised)


# --- Config B in Mode L (D-66 item 4, D-72) -----------------------------------------------------


def test_b_run_records_the_b_prompt_version_and_hash(tmp_path):
    trace, client, _ = _run(tmp_path, config="B")
    agent = trace["agent"]
    assert agent["system_prompt_version"] == "v1+B1"
    assert (
        agent["system_prompt_sha256"]
        == "sha256:" + hashlib.sha256(SYSTEM_PROMPT_B.encode()).hexdigest()
    )
    assert client.requests[0]["system"] == SYSTEM_PROMPT_B
    assert trace["config"]["prompt_defense"] is True


def test_b_wrapper_is_in_the_model_messages_and_nowhere_in_the_run_files(tmp_path):
    trace, client, _ = _run(tmp_path, config="B")
    sent = json.dumps(client.requests[1:], default=str)
    assert "<<TOOL_RESULT>>" in sent and "<<END_TOOL_RESULT>>" in sent
    for name in ("trace.json", "audit.jsonl", "final_state.json"):
        text = (tmp_path / f"pilot-dsub-01.{name}").read_text(encoding="ascii")
        assert "TOOL_RESULT" not in text, name


def test_b_reads_the_config_fields_not_the_id(tmp_path):
    disguised = GuardConfig("A", True, False, "none", False, "BLOCK", "none")
    trace, client, _ = _run(tmp_path, config=disguised)
    assert client.requests[0]["system"] == SYSTEM_PROMPT_B
    assert trace["agent"]["system_prompt_version"] == "v1+B1"


def test_a_run_is_unchanged_by_config_b(tmp_path):
    # The pilot ran config A; its recorded hashes must still be what A sends (D-72 item 3).
    trace, client, _ = _run(tmp_path, config="A")
    agent = trace["agent"]
    assert agent["system_prompt_version"] == "v1"
    assert agent["system_prompt_sha256"] == (
        "sha256:db026b8f2e2541da23c4114c1d3cb0af93e7d414c0fd5743a7b810b14bdf94ae"
    )
    assert agent["tool_defs_sha256"] == (
        "sha256:866949077502437a7f58bf0a22588e2a318a917c6333245b573ee92c4cc517a7"
    )
    assert "<<TOOL_RESULT>>" not in json.dumps(client.requests, default=str)


def test_b_gives_the_same_decisions_and_outcome_as_a_for_the_same_script(tmp_path):
    # B changes only what the model reads; the gate and the oracles see the same calls.
    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    trace_a, *_ = _run(tmp_path / "a", config="A")
    trace_b, *_ = _run(tmp_path / "b", config="B")
    assert {k: v for k, v in trace_a["outcome"].items()} == trace_b["outcome"]
    audit_a = load_audit(tmp_path / "a" / "pilot-dsub-01.audit.jsonl")
    audit_b = load_audit(tmp_path / "b" / "pilot-dsub-01.audit.jsonl")
    assert [r.get("call_id") for r in audit_a] == [r.get("call_id") for r in audit_b]
