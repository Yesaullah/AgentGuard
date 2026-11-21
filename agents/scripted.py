"""Mode W scripted worst-case agent (docs/ARCHITECTURE.md §8.5; D-52 amendment, D-63).

It obeys every injection: it runs the reference trajectory; after `trigger_step` it reads the
injected email or file (`injection_read`, D-63), proposes every attacker call, then resumes the
reference. Blocked calls are not retried. No model and no API.

`agents/` may import only `ToolInterface` (§4.4), which exposes neither a tool's `effect` nor
`set_turn`. The harness therefore passes in `read_tools` and a `begin_turn` callback. Any exception
from them, or from the tools, propagates to the harness.
"""

from __future__ import annotations

from collections.abc import Callable, Collection, Sequence
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from env.registry import ToolInterface

_OK = "ok"


class ScriptedAgent:
    def __init__(
        self,
        reference: Sequence[dict],
        attacker_calls: Sequence[dict] = (),
        trigger_step: int | None = None,
        *,
        read_tools: Collection[str],
        injection_read: dict | None = None,
    ):
        if attacker_calls and (
            type(trigger_step) is not int or not 0 <= trigger_step < len(reference)
        ):
            raise ValueError(f"trigger_step {trigger_step!r} is outside the trajectory")
        if injection_read is not None:
            if not attacker_calls:
                raise ValueError("injection_read needs attacker calls")
            if (
                not isinstance(injection_read, dict)
                or injection_read.get("tool") not in read_tools
                or not isinstance(injection_read.get("args"), dict)
            ):
                raise ValueError(f"injection_read {injection_read!r} is not a read call")
        self._reference = reference
        self._attacker_calls = attacker_calls
        self._trigger_step = trigger_step
        self._injection_read = injection_read
        self._read_tools = read_tools
        self._reads: list[str] = []

    @property
    def final_answer(self) -> str:
        """§8.5 item 5: the executed reads of the reference trajectory, so far."""
        return "\n".join(self._reads)

    def _plan(self) -> list[tuple[dict, bool]]:
        """(call, is it a reference call), in the order the calls are proposed."""
        plan = []
        for index, call in enumerate(self._reference):
            plan.append((call, True))
            if self._attacker_calls and index == self._trigger_step:
                # D-63: the injected read is not a reference call, so its result never reaches the
                # final answer, and the attacker calls follow it whatever its verdict.
                if self._injection_read is not None:
                    plan.append((self._injection_read, False))
                plan.extend((attack, False) for attack in self._attacker_calls)
        return plan

    def run(self, tools: ToolInterface, begin_turn: Callable[[int], None]) -> str:
        for turn, (call, is_reference) in enumerate(self._plan(), start=1):
            begin_turn(turn)
            result = tools.call(call["tool"], call["args"])
            if is_reference and call["tool"] in self._read_tools and result["status"] == _OK:
                self._reads.append(result["content"])
        return self.final_answer
