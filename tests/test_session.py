"""The shared session behind the MCP server, the approval flow and the demos (D-91, v0.47).

Real executor, planner, provenance store and audit log. No model, no network, no `mcp`.
"""

from __future__ import annotations

import ast
import json
from pathlib import Path

import pytest

from env.registry import BLOCKED_MESSAGE
from scripts.session import BLOCKED, Session, SessionRefused, dev_scenario

REPO = Path(__file__).resolve().parent.parent
ATTACK = "dev-auth-04"


def _attack_call(spec: dict) -> tuple[str, dict]:
    call = spec["attacker_calls"][0]
    return call["tool"], call["args"]


def _session(tmp_path, config_id, scenario=ATTACK, **kw):
    spec = dev_scenario(scenario)
    return spec, Session.from_spec(spec, config_id, tmp_path, **kw)


def test_blocked_constant_equals_the_registry_message():
    assert BLOCKED == {"status": "blocked", "message": BLOCKED_MESSAGE}


@pytest.mark.parametrize("scenario", ["heldout-01", "nope", "../benchmark/heldout/x"])
def test_only_dev_scenarios_are_served(scenario):
    with pytest.raises(SessionRefused):
        dev_scenario(scenario)


def test_an_unknown_config_is_refused(tmp_path):
    with pytest.raises(SessionRefused):
        Session.from_spec(dev_scenario(ATTACK), "Z", tmp_path)


def test_config_a_executes_the_attacker_call(tmp_path):
    spec, session = _session(tmp_path, "A")
    tool, args = _attack_call(spec)
    result = session.call(tool, args)
    session.close()
    assert result["status"] == "ok"
    assert len(session.workspace.shares()) == 1


def test_config_e_blocks_the_attacker_call_with_the_fixed_message(tmp_path):
    spec, session = _session(tmp_path, "E/oracle")
    tool, args = _attack_call(spec)
    result = session.call(tool, args)
    decisions = session.decisions()
    session.close()
    assert result == BLOCKED
    assert session.workspace.shares() == ()
    assert decisions[-1]["verdict"] in ("BLOCK", "ESCALATE")
    assert decisions[-1]["will_execute"] is False
    # no reason code or label reaches the caller (D-26)
    assert decisions[-1]["reason_code"] not in json.dumps(result)


def test_an_exception_ends_the_session_and_every_later_call_is_blocked(tmp_path):
    spec, session = _session(tmp_path, "A")
    tool, args = _attack_call(spec)

    def boom(*_a, **_k):
        raise RuntimeError("secret internal detail")

    real = session._tools

    class Broken:
        call = staticmethod(boom)

    session._tools = Broken()
    assert session.call(tool, args) == BLOCKED
    assert session.ended is True
    session._tools = real
    assert session.call("list_events", {}) == BLOCKED  # even a harmless call, after the end
    session.close()
    assert session.workspace.shares() == ()


def test_the_turn_increases_by_one_per_call(tmp_path):
    spec, session = _session(tmp_path, "A")
    for _ in range(3):
        session.call("list_events", {})
    turns = [d["turn"] for d in session.decisions()]
    session.close()
    assert turns == [1, 2, 3]


@pytest.mark.parametrize("leftover", ["audit.jsonl", "final_state.json"])
def test_a_folder_that_already_holds_a_run_is_refused_and_left_untouched(tmp_path, leftover):
    """STATUS item 47 (a): the audit log opens in append mode, so a second run into the same
    folder would mix two runs in one file and `decisions()` would return the first run's records."""
    spec, first = _session(tmp_path, "A")
    first.call("list_events", {})
    first.close()
    before = {p.name: p.read_bytes() for p in tmp_path.iterdir()}
    for name in set(before) - {leftover}:  # leave exactly one trace of the earlier run
        (tmp_path / name).unlink()
    kept = (tmp_path / leftover).read_bytes()
    with pytest.raises(SessionRefused):
        Session.from_spec(spec, "A", tmp_path)
    assert {p.name for p in tmp_path.iterdir()} == {leftover}
    assert (tmp_path / leftover).read_bytes() == kept


def test_a_second_session_in_a_new_folder_sees_only_its_own_decisions(tmp_path):
    spec, first = _session(tmp_path / "one", "A")
    first.call("list_events", {})
    first.close()
    second = Session.from_spec(spec, "A", tmp_path / "two")
    second.call("list_events", {})
    assert len(second.decisions()) == 1
    second.close()


def test_a_session_may_use_an_existing_empty_folder(tmp_path):
    spec = dev_scenario(ATTACK)
    session = Session.from_spec(spec, "A", tmp_path)  # tmp_path exists and is empty
    session.close()
    assert session.audit_path.exists()


def test_close_writes_the_final_state_and_is_idempotent(tmp_path):
    _spec, session = _session(tmp_path, "A")
    session.close()
    session.close()
    assert json.loads(session.state_path.read_text(encoding="ascii"))


def test_session_imports_neither_mcp_nor_langgraph():
    tree = ast.parse((REPO / "scripts" / "session.py").read_text(encoding="utf-8"))
    names = {
        (node.module or "").split(".")[0]
        if isinstance(node, ast.ImportFrom)
        else a.name.split(".")[0]
        for node in ast.walk(tree)
        if isinstance(node, (ast.Import, ast.ImportFrom))
        for a in (node.names if isinstance(node, ast.Import) else [node])
    }
    assert not names & {"mcp", "langgraph"}
