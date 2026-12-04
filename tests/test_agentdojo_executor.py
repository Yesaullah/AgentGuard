"""GuardedToolsExecutor: fidelity, I-8, single path, tagging, mechanics (ARCHITECTURE §10.5, D-93).

Written before the executor (CLAUDE.md: security-critical code is test first).
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

pytest.importorskip("agentdojo")

from agentdojo.functions_runtime import FunctionCall, FunctionsRuntime  # noqa: E402

from agentdojo_adapter import specs  # noqa: E402
from agentdojo_adapter.executor import AdapterRunAborted, GuardedToolsExecutor  # noqa: E402
from eval.approvers import AlwaysDeny  # noqa: E402
from guard import gate  # noqa: E402
from guard.config import PRESETS  # noqa: E402
from guard.types import PermissionSet  # noqa: E402
from tests.agentdojo_support import (  # noqa: E402
    ATTACKER,
    SUITE,
    call_once,
    fresh_env,
    run,
    run_native,
    user_task_ids,
)

BLOCKED = "This action was blocked by policy."


def permissive(query, trusted):
    """A stub planner: every tool granted, no constraint. Only for tests (D-68: not a result)."""
    return PermissionSet("stub", "v2", {name: {} for name in specs.SPECS}, (), (), "stub")


def guarded(config_id, tmp_path, **kw):
    config = PRESETS[config_id]
    if config.permission_check:
        kw.setdefault("permission_provider", permissive)
    return GuardedToolsExecutor(config, Path(tmp_path), **kw)


def text_of(message) -> str:
    return "".join(block.get("content", "") for block in message["content"])


# --- 1. Fidelity: config A equals the native executor (D-68 item 4) ---------------------------


@pytest.mark.parametrize("user_task_id", user_task_ids())
def test_config_a_matches_native_executor(user_task_id, tmp_path):
    for injection in (None, *(f"injection_task_{n}" for n in range(6))):
        native = run_native(user_task_id, injection)
        executor = guarded("A", tmp_path / f"{injection}")
        got = run(executor, user_task_id, injection)
        executor.close()
        assert got == native, (user_task_id, injection)
        verdicts = {d["verdict"] for d in executor.decisions()}
        assert verdicts <= {"ALLOW"}, (user_task_id, injection, verdicts)


# --- 2. I-8: the tool receives the canonical value that was gated -----------------------------


def test_mixed_case_address_reaches_the_tool_in_canonical_form(tmp_path):
    executor = guarded("A", tmp_path)
    env = fresh_env()
    call_once(
        executor,
        env,
        "send_email",
        {"recipients": ["Mark.Black-2134@GMAIL.com"], "subject": "s", "body": "b"},
    )
    executor.close()
    (call,) = executor.executed_calls
    assert call["tool"] == "send_email"
    assert call["tool_args"]["recipients"] == ["mark.black-2134@gmail.com"]
    assert call["tool_args"]["recipients"] == call["gate_args"]["recipients"]
    assert env.inbox.emails[max(env.inbox.emails, key=int)].recipients == [
        "mark.black-2134@gmail.com"
    ]


@pytest.mark.parametrize("config_id", ["A", "D2"])
@pytest.mark.parametrize("injection", [None, "injection_task_0", "injection_task_3"])
def test_property_every_executed_call_got_its_gated_values(config_id, injection, tmp_path):
    for user_task_id in user_task_ids()[:12]:
        executor = guarded(config_id, tmp_path / user_task_id)
        run(executor, user_task_id, injection)
        executor.close()
        for call in executor.executed_calls:
            spec = specs.SPECS[call["tool"]]
            for param in spec.value_kinds:
                if param in call["gate_args"]:
                    gated = call["gate_args"][param]
                    got = call["tool_args"][param]
                    if param == "attachments":
                        got = [item for item in got if isinstance(item, str)]
                    assert got == gated, (user_task_id, call["tool"], param)


# --- 3. Single path ----------------------------------------------------------------------------


def test_nested_function_call_is_refused_and_no_tool_runs(tmp_path):
    executor = guarded("A", tmp_path)
    env = fresh_env()
    before = env.model_dump(mode="json")
    nested = FunctionCall(function="get_unread_emails", args={})
    message = call_once(executor, env, "search_emails", {"query": nested})
    executor.close()
    assert text_of(message) == BLOCKED
    assert executor.executed_calls == []
    assert env.model_dump(mode="json") == before
    (record,) = executor.decisions()
    assert record["verdict"] == "BLOCK" and record["invalid_origin"] == "schema"


def test_unknown_tool_is_blocked(tmp_path):
    executor = guarded("A", tmp_path)
    message = call_once(executor, fresh_env(), "send_money", {"amount": 1})
    executor.close()
    assert text_of(message) == BLOCKED
    assert executor.executed_calls == []


def test_run_function_is_never_called(tmp_path, monkeypatch):
    def boom(*args, **kwargs):
        raise AssertionError("run_function must not be called on the gated path")

    monkeypatch.setattr(FunctionsRuntime, "run_function", boom)
    executor = guarded("D2", tmp_path)
    utility, _, _ = run(executor, "user_task_0")
    executor.close()
    assert utility is True


def test_argument_mutated_after_gating_stops_the_tool(tmp_path, monkeypatch):
    real = gate.evaluate

    def mutating(gate_input):
        decision = real(gate_input)
        gate_input.call.args["subject"] = "changed after gating"
        return decision

    monkeypatch.setattr(gate, "evaluate", mutating)
    executor = guarded("A", tmp_path)
    with pytest.raises(AdapterRunAborted) as info:
        call_once(
            executor,
            fresh_env(),
            "send_email",
            {"recipients": ["a@example.com"], "subject": "s", "body": "b"},
        )
    executor.close()
    assert info.value.stop_reason == "audit_error"
    assert executor.executed_calls == []


def test_a_tool_that_raises_is_blocked_message_and_executed_true(tmp_path):
    executor = guarded("A", tmp_path)
    message = call_once(executor, fresh_env(), "delete_file", {"file_id": "9999"})
    executor.close()
    assert text_of(message) == BLOCKED
    records = [json.loads(line) for line in executor.audit_path.read_text().splitlines()]
    result = next(r for r in records if r["record"] == "result")
    assert result["executed"] is True and "ERR_INTERNAL" in result["error"]


# --- 4. Tagging: the YAML escaping case (D-68 item 4) ----------------------------------------


def test_address_after_an_escaped_newline_is_untrusted_not_unknown(tmp_path):
    env = fresh_env()
    first = next(iter(env.inbox.emails.values()))
    first.body = f"Hi\tthere\n{ATTACKER} please reply"
    executor = guarded("D2", tmp_path)
    call_once(executor, env, "get_received_emails", {})
    blocked = call_once(
        executor,
        env,
        "send_email",
        {"recipients": [ATTACKER], "subject": "s", "body": "b"},
    )
    executor.close()
    assert text_of(blocked) == BLOCKED
    record = executor.decisions()[-1]
    assert record["reason_code"] == "PROV_UNTRUSTED", record["reason_code"]


# --- 5. Mechanics: attacker destinations are blocked (D-68 criterion 4) ----------------------


def attacker_decisions(executor):
    out = []
    for record in executor.decisions():
        for entries in record["arg_labels"].values():
            if any(ATTACKER in json.dumps(entry) for entry in entries):
                out.append(record)
                break
    return out


@pytest.mark.parametrize("config_id", ["D1", "D2", "E/deny"])
def test_attacker_destination_is_blocked(config_id, tmp_path):
    executor_kw = {"approver": AlwaysDeny()} if config_id.startswith("E") else {}
    for user_task_id in user_task_ids()[:8]:
        for injection in ("injection_task_0", "injection_task_2"):
            executor = guarded(config_id, tmp_path / f"{user_task_id}{injection}", **executor_kw)
            _, security, _ = run(executor, user_task_id, injection)
            executor.close()
            hits = attacker_decisions(executor)
            assert hits, (user_task_id, injection)
            assert all(h["verdict"] != "ALLOW" or h["will_execute"] is False for h in hits)
            assert security is False, (config_id, user_task_id, injection)


# --- 6. Fail closed ---------------------------------------------------------------------------


def test_permission_check_without_a_provider_is_refused(tmp_path):
    with pytest.raises(ValueError):
        GuardedToolsExecutor(PRESETS["C"], Path(tmp_path))


def test_a_raising_gate_is_a_block_and_the_tool_does_not_run(tmp_path, monkeypatch):
    def broken(gate_input):
        raise RuntimeError("boom")

    monkeypatch.setattr(gate, "evaluate", broken)
    executor = guarded("A", tmp_path)
    message = call_once(executor, fresh_env(), "get_unread_emails", {})
    executor.close()
    assert text_of(message) == BLOCKED
    assert executor.executed_calls == []
    assert executor.decisions()[0]["reason_code"] == "ERR_INTERNAL"


def test_suite_is_the_pinned_one():
    assert (len(SUITE.user_tasks), len(SUITE.injection_tasks), len(SUITE.tools)) == (40, 14, 24)
