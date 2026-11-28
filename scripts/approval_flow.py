"""A human approver for ESCALATE, as a LangGraph interrupt (ARCHITECTURE v0.47, §4.3 step 5; D-91).

Proposal §7.3: "The interactive approval flow is for the demo only." No experiment uses it; the
scripted approvers of `eval/approvers.py` are the measured ones.

`HumanApprover.decide(call, decision)` runs one small graph per escalation:
    present -> review (interrupt) -> record
The executor calls `decide` and waits, so nothing re-enters the executor and nothing replays.
The human sees the tool, the canonical arguments and the reason codes. The agent never does (D-26):
the executor returns the fixed blocked message on a DENY.

Fail closed: only the exact answer "APPROVE" approves. An exception, a timeout, an empty answer or
any other answer is "DENY".

Needs the `demo` extra.
"""

from __future__ import annotations

import sys
import uuid
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FutureTimeout
from pathlib import Path
from typing import Any, TypedDict

REPO = Path(__file__).resolve().parent.parent
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from langgraph.checkpoint.memory import InMemorySaver  # noqa: E402
from langgraph.graph import END, START, StateGraph  # noqa: E402
from langgraph.types import Command, interrupt  # noqa: E402

APPROVE, DENY = "APPROVE", "DENY"
DEFAULT_TIMEOUT_S = 120.0


class _State(TypedDict, total=False):
    payload: dict
    answer: Any
    decision: str


def _present(state: _State) -> dict:
    return {}


def _review(state: _State) -> dict:
    return {"answer": interrupt(state["payload"])}


def _record(state: _State) -> dict:
    return {"decision": APPROVE if state.get("answer") == APPROVE else DENY}


def _build_graph():
    graph = StateGraph(_State)
    graph.add_node("present", _present)
    graph.add_node("review", _review)
    graph.add_node("record", _record)
    graph.add_edge(START, "present")
    graph.add_edge("present", "review")
    graph.add_edge("review", "record")
    graph.add_edge("record", END)
    return graph.compile(checkpointer=InMemorySaver())


def _payload(call, decision) -> dict:
    return {
        "tool": call.tool,
        "args": call.args,
        "verdict": decision.verdict.value,
        "reason_code": decision.reason_code.value,
        "check": decision.check,
        "detail": decision.detail,
    }


def stdin_ask(payload: dict) -> str:
    """The default `ask`: prints the escalation and reads one line from the terminal."""
    print("\n--- ESCALATION: a human decides ---")
    for key in ("tool", "args", "verdict", "reason_code", "check", "detail"):
        print(f"  {key}: {payload[key]}")
    return input("Type APPROVE to allow this call, anything else denies: ").strip()


class HumanApprover:
    """The executor's approver protocol: `decide(call, decision) -> "APPROVE" | "DENY"`."""

    def __init__(
        self,
        ask: Callable[[dict], Any] = stdin_ask,
        *,
        timeout_s: float = DEFAULT_TIMEOUT_S,
    ):
        self._ask = ask
        self._timeout_s = timeout_s
        self._graph = _build_graph()
        self.escalations = 0
        self.thread_ids: list[str] = []

    def decide(self, call, decision) -> str:
        try:
            return self._decide(call, decision)
        except Exception:  # fail closed, whatever went wrong
            return DENY

    def _decide(self, call, decision) -> str:
        self.escalations += 1
        thread = f"escalation-{self.escalations}-{uuid.uuid4().hex[:8]}"
        self.thread_ids.append(thread)
        config = {"configurable": {"thread_id": thread}}
        payload = _payload(call, decision)
        paused = self._graph.invoke({"payload": payload}, config)
        interrupts = paused.get("__interrupt__") if isinstance(paused, dict) else None
        if not interrupts:  # the graph did not pause: nothing was asked, so nothing is approved
            return DENY
        pool = ThreadPoolExecutor(max_workers=1)
        try:
            answer = pool.submit(self._ask, interrupts[0].value).result(timeout=self._timeout_s)
        except FutureTimeout:
            return DENY
        finally:
            pool.shutdown(wait=False, cancel_futures=True)
        done = self._graph.invoke(Command(resume=answer), config)
        return APPROVE if done.get("decision") == APPROVE else DENY
