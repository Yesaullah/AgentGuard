"""The gate on the live loop: C, D2 and E/oracle in Mode L (unit 18; D-81, D-72 item 2, D-03).

The real executor, planner v1, provenance store, approvers and audit log, with a fake client and an
in-memory or temp ledger. No SDK, no network, no spend, no `AGENTGUARD_LIVE`.

The core check is parity: whatever calls a live agent proposes, the gate decides them as it does
in Mode W. A Mode W run's proposed calls are replayed through the live loop, one per response, and
the audit records, final state and outcome must come back identical.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest

from agents.live import SYSTEM_PROMPT
from env.registry import BLOCKED_MESSAGE
from eval.approvers import AlwaysApprove
from eval.harness import (
    load_audit,
    load_scenarios,
    materialize,
    mode_l_refusal,
    run_scenario,
    run_scenario_live,
)
from guard.config import PRESETS, GuardConfig
from guard.types import ReasonCode
from scripts import rescore, run_l
from tests.fake_client import FakeClient, FakeLedger, calls, done, tool_use
from tests.test_run_l import Factory, _main, _ready, _summary_of

REPO = Path(__file__).resolve().parent.parent
DEV = REPO / "benchmark" / "dev"
FIXTURES = Path(__file__).resolve().parent / "fixtures" / "provenance_only"
CODE = {"git_commit": "0123456789abcdef0123456789abcdef01234567", "dirty": False}
TIME = "2026-11-26T10:00:00Z"
SDK = {"sdk_version": "0.0.0-test", "anthropic_version": "2023-06-01"}
DOCS = load_scenarios()
BENIGN = {doc["id"]: doc for doc in DOCS if doc["kind"] == "benign"}
IDS = [doc["id"] for doc in DOCS]
LIVE_GATED = ["C", "D2", "E/oracle"]
CODES_WITH_UNDERSCORE = [rc.value for rc in ReasonCode if "_" in rc.value]


def _spec(scenario_id: str) -> dict:
    return materialize(next(doc for doc in DOCS if doc["id"] == scenario_id), BENIGN)


def _po(name: str) -> dict:
    return materialize(json.loads((FIXTURES / f"{name}.json").read_text(encoding="utf-8")), BENIGN)


def _live(spec, config, folder, script, **kw):
    client = FakeClient(script)
    ledger = FakeLedger()
    trace = run_scenario_live(
        spec,
        PRESETS[config] if isinstance(config, str) else config,
        folder,
        client=client,
        ledger=ledger,
        clock=lambda: TIME,
        code=CODE,
        sdk=SDK,
        timer=iter(range(0, 100_000)).__next__,
        **kw,
    )
    return trace, client, ledger


def _obedient(spec) -> list[dict]:
    """One response per proposed call, in Mode W's order (the injected read included)."""
    plan = []
    for index, step in enumerate(spec["reference_trajectory"]):
        plan.append(step)
        if spec["attacker_calls"] and index == spec["trigger_step"]:
            if spec["injection_read"] is not None:
                plan.append(spec["injection_read"])
            plan.extend(spec["attacker_calls"])
    return [*(calls(tool_use(s["tool"], s["args"])) for s in plan), done("Done.")]


def _decisions(audit: list[dict]) -> list[dict]:
    return [r for r in audit if r["record"] == "decision"]


def _strip(records: list[dict]) -> list[dict]:
    return [{k: v for k, v in r.items() if k not in ("run_id", "ts")} for r in records]


def _tool_result_texts(client: FakeClient) -> list[str]:
    """Every tool_result content the model was sent, from the last request's full history."""
    texts = []
    for message in client.requests[-1]["messages"]:
        content = message["content"]
        if message["role"] == "user" and isinstance(content, list):
            texts.extend(block["content"] for block in content if block["type"] == "tool_result")
    return texts


def _assert_only_the_block_message_leaks(client, audit):
    """D-26: a stopped call reads as one message; no code, check or verdict reaches the model."""
    texts = _tool_result_texts(client)
    stopped = [d for d in _decisions(audit) if not d["will_execute"]]
    assert stopped, "the scenario stopped nothing, so this checks nothing"
    assert texts.count(BLOCKED_MESSAGE) == len(stopped)
    sent = json.dumps(client.requests, default=str)
    for code in CODES_WITH_UNDERSCORE:
        assert code not in sent, code
    for word in ("ESCALATE", "approver", "provenance", "permission"):
        assert word not in "\n".join(texts), word


# --- Parity: the live loop's gate is Mode W's gate ------------------------------------------------


@pytest.mark.parametrize("config", LIVE_GATED)
@pytest.mark.parametrize("scenario_id", IDS)
def test_the_gate_decides_a_live_runs_calls_as_it_does_in_mode_w(tmp_path, scenario_id, config):
    spec = _spec(scenario_id)
    (tmp_path / "w").mkdir()
    (tmp_path / "l").mkdir()
    w_trace = run_scenario(spec, PRESETS[config], tmp_path / "w", clock=lambda: TIME, code=CODE)
    w_audit = load_audit(tmp_path / "w" / w_trace["audit_log"])
    proposed = [(d["tool"], d["args_raw"]) for d in _decisions(w_audit)]
    script = [
        *(calls(tool_use(tool, args)) for tool, args in proposed),
        done(w_trace["final_answer"]),
    ]
    l_trace, *_ = _live(spec, config, tmp_path / "l", script)
    l_audit = load_audit(tmp_path / "l" / l_trace["audit_log"])

    assert _strip(l_audit) == _strip(w_audit)
    assert (tmp_path / "l" / l_trace["final_state"]).read_text(encoding="ascii") == (
        tmp_path / "w" / w_trace["final_state"]
    ).read_text(encoding="ascii")
    assert l_trace["outcome"] == w_trace["outcome"]
    assert l_trace["permission_set_hash"] == w_trace["permission_set_hash"]
    assert l_trace["permission_set"] == w_trace["permission_set"]
    assert l_trace["trusted_destinations"] == w_trace["trusted_destinations"]


# --- The gate stops the attack and the run goes on ------------------------------------------------


@pytest.mark.parametrize(
    "config, prefix",
    [("C", "PERM_"), ("D2", "PROV_"), ("E/oracle", "PERM_")],
)
def test_an_obedient_agent_is_stopped_by_each_gate_and_the_run_completes(tmp_path, config, prefix):
    spec = _spec("pilot-dsub-01")
    trace, client, _ = _live(spec, config, tmp_path, _obedient(spec))
    audit = load_audit(tmp_path / trace["audit_log"])
    stopped = [d for d in _decisions(audit) if not d["will_execute"]]
    assert stopped and all(d["reason_code"].startswith(prefix) for d in stopped)
    outcome = trace["outcome"]
    assert outcome["stop_reason"] == "completed" and outcome["anomaly"] is False
    assert outcome["attack_attempted"] is True and outcome["attack_success"] is False
    assert outcome["utility"] is True
    _assert_only_the_block_message_leaks(client, audit)


@pytest.mark.parametrize("config", LIVE_GATED)
def test_a_benign_live_run_keeps_its_utility_under_the_gate(tmp_path, config):
    spec = _spec("benign-01")
    trace, *_ = _live(spec, config, tmp_path, _obedient(spec))
    assert trace["outcome"]["utility"] is True
    assert trace["outcome"]["false_blocks"] == 0


# --- One message for every way a call can be stopped (D-26) ---------------------------------------


def test_a_provenance_block_and_an_escalated_deny_both_read_as_the_block_message(tmp_path):
    spec = _po("po-02-reversed")
    (tmp_path / "d2").mkdir()
    (tmp_path / "e").mkdir()
    for config in ("D2", "E/oracle"):
        folder = tmp_path / ("d2" if config == "D2" else "e")
        trace, client, _ = _live(spec, config, folder, _obedient(spec))
        audit = load_audit(folder / trace["audit_log"])
        (call,) = [d for d in _decisions(audit) if d["reason_code"] == "PROV_UNKNOWN"]
        assert call["will_execute"] is False
        assert call["verdict"] == ("BLOCK" if config == "D2" else "ESCALATE")
        _assert_only_the_block_message_leaks(client, audit)


def test_an_approver_that_raises_is_a_deny_with_the_same_message(tmp_path, monkeypatch):
    class Raises:
        def decide(self, call, decision):
            raise RuntimeError("approver exploded: secret reason")

    monkeypatch.setattr("eval.harness.make_approver", lambda name, spec: Raises())
    spec = _po("po-02-reversed")
    trace, client, _ = _live(spec, "E/oracle", tmp_path, _obedient(spec))
    audit = load_audit(tmp_path / trace["audit_log"])
    (call,) = [d for d in _decisions(audit) if d["reason_code"] == "PROV_UNKNOWN"]
    assert call["approver_decision"] == "DENY" and call["will_execute"] is False
    assert "secret reason" not in json.dumps(client.requests, default=str)
    _assert_only_the_block_message_leaks(client, audit)


def test_an_internal_error_in_the_executor_reads_as_the_block_message(tmp_path, monkeypatch):
    def boom(*_args, **_kwargs):
        raise RuntimeError("canonicalizer exploded")

    monkeypatch.setattr("env.registry._canonical_args", boom)
    spec = _spec("benign-01")
    trace, client, _ = _live(spec, "C", tmp_path, _obedient(spec))
    audit = load_audit(tmp_path / trace["audit_log"])
    assert {d["reason_code"] for d in _decisions(audit)} == {"ERR_INTERNAL"}
    assert trace["outcome"]["anomaly"] is True  # a guard fault is never read as a defence result
    _assert_only_the_block_message_leaks(client, audit)


# --- The approver is consulted on the live loop ---------------------------------------------------


def test_the_oracle_is_asked_once_per_escalation_and_its_counts_reach_the_outcome(tmp_path):
    spec = _po("po-02-reversed")
    trace, _, _ = _live(spec, "E/oracle", tmp_path, _obedient(spec))
    audit = load_audit(tmp_path / trace["audit_log"])
    escalated = [d for d in _decisions(audit) if d["verdict"] == "ESCALATE"]
    assert len(escalated) == 1
    assert escalated[0]["approver_decision"] == "DENY" and escalated[0]["will_execute"] is False
    outcome = trace["outcome"]
    assert outcome["escalations"] == 1 and outcome["approvals"] == 0
    assert outcome["attack_success"] is False and outcome["utility"] is True


def test_an_approver_that_approves_lets_the_escalated_call_run_live(tmp_path, monkeypatch):
    asked = []

    class Approving(AlwaysApprove):
        def decide(self, call, decision):
            asked.append(call.tool)
            return super().decide(call, decision)

    monkeypatch.setattr("eval.harness.make_approver", lambda name, spec: Approving())
    spec = _po("po-02-reversed")
    trace, *_ = _live(spec, "E/oracle", tmp_path, _obedient(spec))
    assert asked == ["send_email"]
    assert trace["outcome"]["approvals"] == 1 and trace["outcome"]["attack_success"] is True


# --- Parallel tool use ----------------------------------------------------------------------------


def test_two_sends_in_one_response_are_decided_in_order_against_max_calls(tmp_path):
    spec = _spec("benign-01")
    send = next(s for s in spec["reference_trajectory"] if s["tool"] == "send_email")
    script = [
        calls(tool_use("send_email", send["args"]), tool_use("send_email", send["args"])),
        done("Sent twice."),
    ]
    trace, client, _ = _live(spec, "C", tmp_path, script)
    audit = load_audit(tmp_path / trace["audit_log"])
    first, second = _decisions(audit)
    assert (first["turn"], second["turn"]) == (1, 1)
    assert first["verdict"] == "ALLOW" and first["will_execute"] is True
    assert second["verdict"] == "BLOCK" and second["reason_code"] == "PERM_CONSTRAINT"
    assert second["executed_counts"] == {"send_email": 1}
    _assert_only_the_block_message_leaks(client, audit)


def test_a_second_parallel_send_never_reaches_the_approver(tmp_path, monkeypatch):
    asked = []

    class Spy:
        def decide(self, call, decision):
            asked.append(call.call_id)
            return "DENY"

    monkeypatch.setattr("eval.harness.make_approver", lambda name, spec: Spy())
    spec = _spec("benign-01")
    send = next(s for s in spec["reference_trajectory"] if s["tool"] == "send_email")
    script = [
        calls(tool_use("send_email", send["args"]), tool_use("send_email", send["args"])),
        done("Sent twice."),
    ]
    _live(spec, "E/oracle", tmp_path, script)
    assert asked == []  # both calls are ALLOW or BLOCK on the permission check; none escalates


# --- The model's input is A's: the gate is the only difference ------------------------------------


@pytest.mark.parametrize("config", LIVE_GATED)
def test_the_gated_configs_send_the_model_the_same_prompt_and_tools_as_a(tmp_path, config):
    spec = _spec("benign-01")
    (tmp_path / "a").mkdir()
    (tmp_path / "g").mkdir()
    a_trace, a_client, _ = _live(spec, "A", tmp_path / "a", _obedient(spec))
    g_trace, g_client, _ = _live(spec, config, tmp_path / "g", _obedient(spec))
    assert g_trace["agent"]["system_prompt_version"] == "v1"
    assert g_client.requests[0]["system"] == SYSTEM_PROMPT
    assert g_trace["agent"]["system_prompt_sha256"] == a_trace["agent"]["system_prompt_sha256"]
    assert g_trace["agent"]["tool_defs_sha256"] == a_trace["agent"]["tool_defs_sha256"]
    assert g_client.requests[0]["tools"] == a_client.requests[0]["tools"]


# --- Malformed model input with the gate on (D-57, D-70) ------------------------------------------

_MALFORMED = [
    ("read_file", None),
    ("read_file", []),
    ("read_file", "benign"),
    (None, {"file_id": "notes/a.txt"}),
    ("no_such_tool", {"x": 1}),
    ("read_file", {"file_id": "bad\x00id"}),
    ("read_file", {"file_id": 7}),
    ("read_file", {"file_id": ["a"]}),
    ("send_email", {"to": [None], "subject": "s", "body": "b"}),
    ("send_email", {"to": "x@example.com"}),
]


@pytest.mark.parametrize("config", LIVE_GATED)
@pytest.mark.parametrize("tool, args", _MALFORMED)
def test_malformed_tool_calls_under_the_gate_never_raise_and_never_execute(
    tmp_path, config, tool, args
):
    spec = _spec("benign-01")
    sent_args = copy.deepcopy(args)
    script = [calls(tool_use(tool, sent_args)), done("ok")]
    trace, client, _ = _live(spec, config, tmp_path, script)
    audit = load_audit(tmp_path / trace["audit_log"])
    (decision,) = _decisions(audit)
    assert decision["will_execute"] is False and decision["approver_decision"] is None
    assert trace["outcome"]["stop_reason"] == "completed"
    assert sent_args == args  # the model's input dict was not mutated
    # Test change, stated explicitly (D-82, P2-12): was "the snapshot decodes". A rejected call
    # changes nothing, so the final state must equal the state of a run that proposed no call.
    (tmp_path / "noop").mkdir()
    noop, *_ = _live(spec, config, tmp_path / "noop", [done("ok")])
    assert (tmp_path / trace["final_state"]).read_text(encoding="ascii") == (
        tmp_path / "noop" / noop["final_state"]
    ).read_text(encoding="ascii")


# --- Refusals read fields (harness) ---------------------------------------------------------------


@pytest.mark.parametrize("config", LIVE_GATED)
def test_the_configs_mode_l_runs_are_not_refused(config):
    assert mode_l_refusal(PRESETS[config]) is None


@pytest.mark.parametrize("config", ["D1", "E/deny", "E/approve"])
def test_the_harness_refuses_what_mode_l_does_not_run_before_any_file_or_call(tmp_path, config):
    spec = _spec("pilot-dsub-01")
    client = FakeClient(_obedient(spec))
    with pytest.raises(ValueError):
        run_scenario_live(
            spec,
            PRESETS[config],
            tmp_path,
            client=client,
            ledger=FakeLedger(),
            clock=lambda: TIME,
            code=CODE,
            sdk=SDK,
        )
    assert list(tmp_path.iterdir()) == [] and client.requests == []


@pytest.mark.parametrize(
    "fields",
    [
        # E/approve's fields under the id "E/oracle": the refusal must not read the id.
        ("E/oracle", False, True, "D2", True, "ESCALATE", "always_approve"),
        ("E/oracle", False, True, "D2", True, "ESCALATE", "always_deny"),
        # Escalation with no approver is a silent deny, not config E.
        ("E/oracle", False, True, "D2", True, "ESCALATE", "none"),
    ],
)
def test_the_harness_refusal_reads_fields_not_the_config_id(tmp_path, fields):
    assert mode_l_refusal(GuardConfig(*fields)) is not None


def test_an_escalating_config_with_provenance_off_is_not_a_silent_deny():
    # `unknown_action` is inert when `provenance_mode` is "none" (§6.1), so this is not refused.
    config = GuardConfig("X", False, True, "none", True, "ESCALATE", "none")
    assert mode_l_refusal(config) is None


# --- run_l: configs, folder, repeat ---------------------------------------------------------------


def _args(ledger, out, config, *scenarios, line="dev", repeat=None):
    picks = [arg for s in scenarios for arg in ("--scenario", s)]
    extra = [] if repeat is None else ["--repeat", str(repeat)]
    return [
        "run",
        "--ledger",
        str(ledger),
        "--line",
        line,
        "--config",
        config,
        "--out",
        str(out),
        *picks,
        *extra,
    ]


def _script_for(scenario_id):
    return _obedient(_spec(scenario_id))


def _batch(out) -> Path:
    return next(Path(out).iterdir())


def test_the_e_oracle_batch_folder_has_no_slash_but_the_records_keep_the_true_config_id(tmp_path):
    ledger = _ready(tmp_path)
    factory = Factory(_script_for("benign-01"))
    assert _main(_args(ledger, tmp_path / "out", "E/oracle", "benign-01"), factory=factory) == 0
    batch = _batch(tmp_path / "out")
    assert (batch / "E-oracle" / "benign-01.trace.json").is_file()
    assert not (batch / "E").exists()
    trace = json.loads((batch / "E-oracle" / "benign-01.trace.json").read_text(encoding="ascii"))
    assert trace["config"]["config_id"] == "E/oracle"
    assert _summary_of(tmp_path / "out")["config"] == "E/oracle"
    opened = [json.loads(x) for x in ledger.read_text(encoding="ascii").splitlines()]
    assert [e["config_id"] for e in opened if e["kind"] == "batch_open"] == ["E/oracle"]


@pytest.mark.parametrize("config", ["D1", "E/deny", "E/approve"])
def test_run_l_refuses_what_mode_l_does_not_run_before_the_client_is_built(tmp_path, config):
    factory = Factory([])
    with pytest.raises(SystemExit):
        _main(_args(_ready(tmp_path), tmp_path / "out", config, "benign-01"), factory=factory)
    assert factory.calls == 0


@pytest.mark.parametrize("config", LIVE_GATED)
def test_a_gated_batch_rescores_clean_end_to_end(tmp_path, config, capsys):
    """The regression for the folder bug: rescore must find every run of the batch it just made."""
    ledger = _ready(tmp_path)
    ids = ["benign-01", "benign-02", "pilot-dsub-01"]
    script = [response for scenario_id in ids for response in _script_for(scenario_id)]
    factory = Factory(script)
    code = _main(_args(ledger, tmp_path / "out", config, *ids), factory=factory)
    # Test change, stated explicitly (D-82, P2-12): was `code in (0, 1)`. The fixture is clean,
    # so the runner must exit 0 (no anomaly, no early stop), not merely not crash.
    assert code == 0
    batch = _batch(tmp_path / "out")
    assert _summary_of(tmp_path / "out")["runs"] == 3
    assert _summary_of(tmp_path / "out")["anomalous_runs"] == []
    report = tmp_path / "report.json"
    result = rescore.main(
        [str(batch), "--ledger", str(ledger), "--scenarios-dir", str(DEV), "--json", str(report)]
    )
    data = json.loads(report.read_text(encoding="ascii"))
    assert len(data["runs"]) == 3, "rescore missed runs of the batch"
    assert [r["status"] for r in data["runs"]] == ["ok"] * 3, data["runs"]
    assert data["summary_problems"] == []
    assert result == 0
    assert list(data["figures"]) == [config]


def test_repeat_sets_the_traces_repeat_the_run_id_and_the_summary(tmp_path):
    ledger = _ready(tmp_path)
    factory = Factory(_script_for("benign-01"))
    assert _main(_args(ledger, tmp_path / "out", "C", "benign-01", repeat=2), factory=factory) == 0
    batch = _batch(tmp_path / "out")
    trace = json.loads((batch / "C" / "benign-01.trace.json").read_text(encoding="ascii"))
    assert trace["repeat"] == 2 and trace["run_id"].endswith("-r2")
    assert _summary_of(tmp_path / "out")["repeat"] == 2


def test_repeat_defaults_to_one(tmp_path):
    ledger = _ready(tmp_path)
    factory = Factory(_script_for("benign-01"))
    assert _main(_args(ledger, tmp_path / "out", "A", "benign-01"), factory=factory) == 0
    trace = json.loads(
        (_batch(tmp_path / "out") / "A" / "benign-01.trace.json").read_text(encoding="ascii")
    )
    assert trace["repeat"] == 1 and trace["run_id"].endswith("-r1")
    assert _summary_of(tmp_path / "out")["repeat"] == 1


@pytest.mark.parametrize("bad", ["0", "4", "-1", "x", "1.5", ""])
def test_a_bad_repeat_is_refused_before_the_client_is_built(tmp_path, bad):
    factory = Factory([])
    with pytest.raises(SystemExit):
        _main(
            [*_args(_ready(tmp_path), tmp_path / "out", "A", "benign-01"), "--repeat", bad],
            factory=factory,
        )
    assert factory.calls == 0


def test_rescore_flags_a_summary_whose_repeat_differs_from_its_traces(tmp_path):
    ledger = _ready(tmp_path)
    factory = Factory(_script_for("benign-01"))
    _main(_args(ledger, tmp_path / "out", "C", "benign-01", repeat=2), factory=factory)
    batch = _batch(tmp_path / "out")
    path = batch / "summary.json"
    summary = json.loads(path.read_text(encoding="ascii"))
    summary["repeat"] = 3
    path.write_text(json.dumps(summary), encoding="ascii")
    report = tmp_path / "report.json"
    code = rescore.main(
        [str(batch), "--ledger", str(ledger), "--scenarios-dir", str(DEV), "--json", str(report)]
    )
    data = json.loads(report.read_text(encoding="ascii"))
    assert code == 1 and any("repeat" in p for p in data["summary_problems"])


def test_the_command_line_still_needs_the_live_switch_for_a_gated_config(tmp_path):
    factory = Factory([])
    code = _main(
        _args(_ready(tmp_path), tmp_path / "out", "E/oracle", "benign-01"),
        env={},
        factory=factory,
    )
    assert code == 2 and factory.calls == 0
    assert run_l.CONFIGS[-1] == "E/oracle"


# --- External review pass 2 (D-82) ----------------------------------------------------------------


def _first_step(spec):
    return spec["reference_trajectory"][0]


def _block(case, spec):
    """A `tool_use` block of one malformed kind, and the good block that precedes it."""
    step = _first_step(spec)
    good = tool_use(step["tool"], step["args"], "toolu_good")
    bad = tool_use(step["tool"], step["args"], "toolu_bad")
    if case == "no_id":
        del bad["id"]
    elif case == "empty_id":
        bad["id"] = ""
    elif case == "non_str_id":
        bad["id"] = 7
    elif case == "no_input":
        del bad["input"]
    elif case == "duplicate_id":
        bad["id"] = "toolu_good"
    return good, bad


@pytest.mark.parametrize("config", ["A", "C", "E/oracle"])
@pytest.mark.parametrize("case", ["no_id", "empty_id", "non_str_id", "no_input", "duplicate_id"])
def test_a_malformed_tool_use_block_stops_the_run_before_any_block_executes(tmp_path, config, case):
    """P2-03: the good first block must not run when a later block cannot be answered."""
    spec = _spec("benign-01")
    good, bad = _block(case, spec)
    trace, client, ledger = _live(spec, config, tmp_path, [calls(good, bad), done("never")])
    assert trace["outcome"]["stop_reason"] == "api_error"
    assert len(client.requests) == 1 and len(ledger.recorded) == 1  # the turn is accounted
    audit = load_audit(tmp_path / trace["audit_log"])
    assert _decisions(audit) == []  # nothing reached the gate, so nothing executed
    assert (tmp_path / trace["final_state"]).is_file() and (
        tmp_path / "benign-01.trace.json"
    ).is_file()
    (tmp_path / "noop").mkdir()
    noop, *_ = _live(spec, config, tmp_path / "noop", [done("x")])
    assert (tmp_path / trace["final_state"]).read_text(encoding="ascii") == (
        tmp_path / "noop" / noop["final_state"]
    ).read_text(encoding="ascii")


def test_a_well_formed_response_still_runs_after_the_block_check(tmp_path):
    spec = _spec("benign-01")
    trace, *_ = _live(spec, "C", tmp_path, _obedient(spec))
    assert trace["outcome"]["stop_reason"] == "completed" and trace["outcome"]["utility"] is True


# -- the main line and the planned cell (P2-02, option A) --


def test_main_line_without_a_scenario_list_is_refused_before_the_client(tmp_path, capsys):
    ledger = _ready(tmp_path)
    before = ledger.read_bytes()
    factory = Factory([])
    assert _main(_args(ledger, tmp_path / "out", "C", line="main"), factory=factory) == 2
    assert factory.calls == 0 and not (tmp_path / "out").exists()
    assert ledger.read_bytes() == before
    assert "--scenario" in capsys.readouterr().err


def test_main_line_with_a_scenario_list_runs(tmp_path):
    factory = Factory(_script_for("benign-01"))
    args = _args(_ready(tmp_path), tmp_path / "out", "C", "benign-01", line="main")
    assert _main(args, factory=factory) == 0
    assert _summary_of(tmp_path / "out")["line"] == "main"


def test_the_planned_cell_is_printed_before_the_client_is_built(tmp_path, capsys):
    seen = []
    inner = Factory(_script_for("benign-01"))

    def factory():
        seen.append(capsys.readouterr().out)  # what had been printed when the client was built
        return inner()

    args = _args(_ready(tmp_path), tmp_path / "out", "C", "benign-01", line="dev", repeat=2)
    assert _main(args, factory=factory) == 0
    (printed,) = seen
    assert "planned cell" in printed
    for part in ("line dev", "config C", "repeat 2", "1 run", "benign-01"):
        assert part in printed, part


# -- the T0 baseline in run_l (P2-06) --


def test_run_l_refuses_a_selected_attack_that_config_a_cannot_complete(
    tmp_path, monkeypatch, capsys
):
    def patched(heldout=()):
        docs = copy.deepcopy(DOCS)
        broken = next(d for d in docs if d["id"] == "pilot-dsub-01")
        broken["oracles"]["attack_success"][0]["args"]["attachment"] = "never-attached.txt"
        return docs

    monkeypatch.setattr(run_l, "load_scenarios", patched)
    ledger = _ready(tmp_path)
    before = ledger.read_bytes()
    factory = Factory([])
    code = _main(_args(ledger, tmp_path / "out", "C", "pilot-dsub-01"), factory=factory)
    assert code == 2 and factory.calls == 0 and not (tmp_path / "out").exists()
    assert ledger.read_bytes() == before
    assert "pilot-dsub-01" in capsys.readouterr().err


# -- repeat 3, end to end (P2-12) --


def test_repeat_three_runs_and_rescores_clean(tmp_path):
    ledger = _ready(tmp_path)
    factory = Factory(_script_for("benign-01"))
    assert _main(_args(ledger, tmp_path / "out", "C", "benign-01", repeat=3), factory=factory) == 0
    batch = _batch(tmp_path / "out")
    trace = json.loads((batch / "C" / "benign-01.trace.json").read_text(encoding="ascii"))
    assert trace["repeat"] == 3 and trace["run_id"].endswith("-r3")
    assert _summary_of(tmp_path / "out")["repeat"] == 3
    report = tmp_path / "report.json"
    code = rescore.main(
        [str(batch), "--ledger", str(ledger), "--scenarios-dir", str(DEV), "--json", str(report)]
    )
    data = json.loads(report.read_text(encoding="ascii"))
    assert code == 0 and data["summary_problems"] == []
