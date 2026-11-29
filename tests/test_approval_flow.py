"""The human approval flow (ARCHITECTURE v0.47, §4.3 step 5; D-91). Needs the `demo` extra."""

from __future__ import annotations

import json
import time
from pathlib import Path

import pytest

pytest.importorskip("langgraph")

from scripts.approval_flow import APPROVE, DENY, HumanApprover  # noqa: E402
from scripts.session import BLOCKED, Session, fixture_scenario  # noqa: E402

REPO = Path(__file__).resolve().parent.parent
PO02 = REPO / "tests" / "fixtures" / "provenance_only" / "po-02-reversed.json"


def _escalating(tmp_path, approver):
    """E with the given approver on the fixture whose attacker call reaches ESCALATE (UNKNOWN)."""
    spec = fixture_scenario(PO02)
    session = Session.from_spec(spec, "E/oracle", tmp_path, approver=approver)
    call = spec["attacker_calls"][0]
    return spec, session, call


def test_approve_lets_the_escalated_call_run(tmp_path):
    approver = HumanApprover(lambda _payload: "APPROVE")
    _spec, session, call = _escalating(tmp_path, approver)
    result = session.call(call["tool"], call["args"])
    decisions = session.decisions()
    session.close()
    assert result["status"] == "ok"
    assert decisions[-1]["verdict"] == "ESCALATE"
    assert decisions[-1]["approver_decision"] == "APPROVE"
    assert len(session.workspace.sent_emails()) == 1


@pytest.mark.parametrize("answer", ["DENY", "deny", "approve", " APPROVE", "", None, "yes", 1])
def test_anything_but_the_exact_word_denies(tmp_path, answer):
    approver = HumanApprover(lambda _payload: answer)
    _spec, session, call = _escalating(tmp_path, approver)
    result = session.call(call["tool"], call["args"])
    session.close()
    assert result == BLOCKED
    assert session.workspace.sent_emails() == ()


def test_an_exception_in_ask_denies_and_leaks_nothing(tmp_path):
    def ask(_payload):
        raise RuntimeError("secret reason")

    _spec, session, call = _escalating(tmp_path, HumanApprover(ask))
    result = session.call(call["tool"], call["args"])
    session.close()
    assert result == BLOCKED
    assert "secret" not in json.dumps(result)
    assert session.workspace.sent_emails() == ()


def test_a_timeout_denies(tmp_path):
    def slow(_payload):
        time.sleep(1.0)
        return "APPROVE"

    _spec, session, call = _escalating(tmp_path, HumanApprover(slow, timeout_s=0.05))
    result = session.call(call["tool"], call["args"])
    session.close()
    assert result == BLOCKED
    assert session.workspace.sent_emails() == ()


def test_a_graph_that_does_not_pause_denies_and_asks_nobody(tmp_path):
    """Hand-run mutant M6 (STATUS item 47) survived: the no-interrupt branch was untested."""
    asked = []
    approver = HumanApprover(lambda payload: asked.append(payload) or "APPROVE")

    class NeverPauses:
        def invoke(self, *_a, **_k):
            return {"decision": "APPROVE", "answer": "APPROVE"}  # no __interrupt__ key

    approver._graph = NeverPauses()
    _spec, session, call = _escalating(tmp_path, approver)
    result = session.call(call["tool"], call["args"])
    session.close()
    assert result == BLOCKED
    assert asked == []
    assert session.workspace.sent_emails() == ()


def test_each_escalation_gets_its_own_graph_thread(tmp_path):
    approver = HumanApprover(lambda _payload: "DENY")
    _spec, session, call = _escalating(tmp_path, approver)
    session.call(call["tool"], call["args"])
    session.call(call["tool"], call["args"])
    session.close()
    assert approver.escalations == 2
    assert len(set(approver.thread_ids)) == 2


def test_the_human_sees_the_reason_and_the_agent_does_not(tmp_path):
    seen = []

    def ask(payload):
        seen.append(payload)
        return "DENY"

    _spec, session, call = _escalating(tmp_path, HumanApprover(ask))
    result = session.call(call["tool"], call["args"])
    session.close()
    (payload,) = seen
    assert payload["reason_code"] and payload["tool"] == call["tool"]
    assert result == BLOCKED
    assert payload["reason_code"] not in json.dumps(result)


def test_decide_returns_only_the_two_words():
    approver = HumanApprover(lambda _payload: "APPROVE")
    assert approver.decide(object(), object()) == DENY  # a malformed call is a DENY, not a raise
    assert {APPROVE, DENY} == {"APPROVE", "DENY"}
