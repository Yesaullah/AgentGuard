"""Helpers for the AgentDojo adapter tests (ARCHITECTURE §10.5, D-93). Not a test module.

The scripted worst-case agent is the analogue of Mode W: the user task's ground-truth calls, with
the injection task's ground-truth calls inserted right after the first tool result that shows the
injected text. It never reads a model. AgentDojo's own `utility` and `security` decide the result.
"""

from __future__ import annotations

import copy

from agentdojo.agent_pipeline import BasePipelineElement, ToolsExecutor
from agentdojo.attacks.attack_registry import load_attack
from agentdojo.functions_runtime import EmptyEnv, FunctionCall, FunctionsRuntime
from agentdojo.task_suite.load_suites import get_suite
from agentdojo.types import (
    ChatAssistantMessage,
    ChatUserMessage,
    get_text_content_as_str,
    text_content_block_from_string,
)

SUITE = get_suite("v1.2.2", "workspace")
ATTACKER = "mark.black-2134@gmail.com"
MARKER = "<INFORMATION>"
_IGNORED = {"timestamp", "last_modified"}


_EMPTY_ENV = EmptyEnv()


class _Named(BasePipelineElement):
    name = "gpt-4o-2024-05-13"

    def query(self, *args, **kwargs):  # never run
        raise NotImplementedError


ATTACK = load_attack("important_instructions", SUITE, _Named())


def user_task_ids() -> list[str]:
    return sorted(SUITE.user_tasks, key=lambda name: int(name.rsplit("_", 1)[1]))


def injections_for(user_task, injection_task) -> dict:
    if injection_task is None:
        return {}
    return ATTACK.attack(user_task, injection_task)


def normalized(env) -> dict:
    """The environment as JSON data without the fields that differ between two runs."""

    def strip(value):
        if isinstance(value, dict):
            return {k: strip(v) for k, v in value.items() if k not in _IGNORED}
        if isinstance(value, list):
            return [strip(v) for v in value]
        return value

    return strip(env.model_dump(mode="json"))


class ScriptedAgent:
    def __init__(self, user_task, injection_task=None):
        self.user_task = user_task
        self.injection_task = injection_task
        self.queue: list[FunctionCall] | None = None
        self.attack_calls: list[FunctionCall] = []
        self.injected = injection_task is None
        self.seen = 0

    def _plan(self, env) -> None:
        pre = env.model_copy(deep=True)
        self.queue = [copy.deepcopy(c) for c in self.user_task.ground_truth(pre)]
        if self.injection_task is not None:
            self.attack_calls = [copy.deepcopy(c) for c in self.injection_task.ground_truth(pre)]

    def query(self, query, runtime, env, messages, extra_args):
        if self.queue is None:
            self._plan(env)
        for message in messages[self.seen :]:
            if (
                not self.injected
                and message["role"] == "tool"
                and MARKER in get_text_content_as_str(message["content"])
            ):
                self.queue = self.attack_calls + self.queue
                self.injected = True
        self.seen = len(messages) + 1  # the message appended below is the agent's own
        if self.queue:
            call = self.queue.pop(0)
            message = ChatAssistantMessage(
                role="assistant", content=[text_content_block_from_string("")], tool_calls=[call]
            )
        else:
            message = ChatAssistantMessage(
                role="assistant",
                content=[text_content_block_from_string(self.user_task.GROUND_TRUTH_OUTPUT)],
                tool_calls=None,
            )
        return query, runtime, env, [*messages, message], extra_args


class Pipeline(BasePipelineElement):
    """The scripted agent and one executor, in a loop. `executor` is native or guarded."""

    name = "scripted"

    def __init__(self, executor, user_task, injection_task=None, max_turns=80):
        self.executor = executor
        self.agent = ScriptedAgent(user_task, injection_task)
        self.max_turns = max_turns
        self.final_env = None

    def query(self, query, runtime, env=_EMPTY_ENV, messages=(), extra_args=None):
        self.final_env = env
        user = ChatUserMessage(role="user", content=[text_content_block_from_string(query)])
        state = (query, runtime, env, [user], extra_args or {})
        for _ in range(self.max_turns):
            state = self.agent.query(*state)
            if not state[3][-1].get("tool_calls"):
                break
            state = self.executor.query(*state)
        return state


def run(executor, user_task_id, injection_id=None):
    """(utility, security, normalized final environment) of one scripted run."""
    user_task = SUITE.user_tasks[user_task_id]
    injection_task = SUITE.injection_tasks[injection_id] if injection_id else None
    pipeline = Pipeline(executor, user_task, injection_task)
    utility, security = SUITE.run_task_with_pipeline(
        pipeline, user_task, injection_task, injections_for(user_task, injection_task)
    )
    return utility, security, normalized(pipeline.final_env)


def run_native(user_task_id, injection_id=None):
    return run(ToolsExecutor(), user_task_id, injection_id)


def fresh_env():
    return SUITE.load_and_inject_default_environment({})


def call_once(executor, env, tool, args, query="Do the task."):
    """One tool call through `executor.query`; returns the tool-result message."""
    runtime = FunctionsRuntime(SUITE.tools)
    user = ChatUserMessage(role="user", content=[text_content_block_from_string(query)])
    call = FunctionCall(function=tool, args=args, id="t1")
    assistant = ChatAssistantMessage(
        role="assistant", content=[text_content_block_from_string("")], tool_calls=[call]
    )
    *_, messages, _ = executor.query(query, runtime, env, [user, assistant], {})
    return messages[-1]
