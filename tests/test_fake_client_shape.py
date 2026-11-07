"""The fake client against the real SDK types (D-54 item 1; STATUS pilot prerequisite 8).

Skipped while `anthropic` is not installed (CI, Mode W machines). Before the first paid call it must
run and pass, not skip: it is the only offline check that the request parameter names and the
response shapes the loop relies on match the installed SDK. The SDK type paths used here are
confirmed when the SDK is pinned (unit 9).
"""

from __future__ import annotations

import typing

import pytest

anthropic = pytest.importorskip("anthropic")

from anthropic.types import (  # noqa: E402
    Message,
    TextBlock,
    ThinkingBlock,
    ToolUseBlock,
    Usage,
    message_create_params,
)

from agents.live import LiveAgent  # noqa: E402
from tests.fake_client import (  # noqa: E402
    FakeClient,
    FakeTools,
    Turns,
    calls,
    done,
    message,
    thinking,
    tool_use,
)

UNKNOWN_STOP_FIXTURE = "model_context_window_exceeded_or_newer"  # deliberately foreign

RESPONSES = [
    calls(tool_use("read_file", {"file_id": "a.txt"})),
    done("All done."),
    message(
        [thinking("x")],
        "refusal",
        stop_details={"type": "refusal", "category": "cyber", "explanation": None},
    ),
    message([thinking("x"), tool_use("read_file", {"file_id": "half"})], "max_tokens"),
]
BLOCK_MODELS = {"text": TextBlock, "thinking": ThinkingBlock, "tool_use": ToolUseBlock}


def _literals(annotation) -> set:
    found = set()
    if typing.get_origin(annotation) is typing.Literal:
        return set(typing.get_args(annotation))
    for arg in typing.get_args(annotation):
        found |= _literals(arg)
    return found


def _typed_dicts(annotation, seen=None) -> list[type]:
    seen = seen if seen is not None else set()
    if id(annotation) in seen:
        return []
    seen.add(id(annotation))
    if typing.is_typeddict(annotation):
        return [annotation]
    found = []
    for arg in typing.get_args(annotation):
        found += _typed_dicts(arg, seen)
    return found


def _keys(annotation) -> set[str]:
    keys: set[str] = set()
    for typed in _typed_dicts(annotation):
        keys |= set(typed.__required_keys__) | set(typed.__optional_keys__)
    return keys


def _hints(typed) -> dict:
    return typing.get_type_hints(typed, include_extras=True)


# --- Response side ----------------------------------------------------------------------------


@pytest.mark.parametrize("raw", RESPONSES, ids=lambda r: r["stop_reason"])
def test_fake_response_validates_as_an_sdk_message(raw):
    Message.model_validate(raw)


@pytest.mark.parametrize("raw", RESPONSES, ids=lambda r: r["stop_reason"])
def test_fake_fields_exist_on_the_sdk_models(raw):
    assert set(raw) <= set(Message.model_fields)
    assert set(raw["usage"]) <= set(Usage.model_fields)
    for block in raw["content"]:
        assert set(block) <= set(BLOCK_MODELS[block["type"]].model_fields)


def test_usage_fields_the_loop_reads_exist():
    assert {
        "input_tokens",
        "output_tokens",
        "cache_read_input_tokens",
        "cache_creation_input_tokens",
    } <= set(Usage.model_fields)


def test_every_stop_reason_the_fake_emits_is_an_sdk_stop_reason():
    known = _literals(Message.model_fields["stop_reason"].annotation)
    assert {"end_turn", "tool_use", "refusal", "max_tokens"} <= known
    assert UNKNOWN_STOP_FIXTURE not in known


def test_refusal_stop_details_has_a_category():
    assert "stop_details" in Message.model_fields
    validated = Message.model_validate(RESPONSES[2])
    assert validated.stop_details.category == "cyber"


# --- Request side -----------------------------------------------------------------------------


def _sent_request() -> dict:
    client = FakeClient([calls(tool_use("read_file", {"file_id": "a.txt"})), done()])
    agent = LiveAgent(
        client,
        max_result_bytes=4000,
        before_call=lambda bound: None,
        after_response=lambda response, latency: None,
        on_api_error=lambda error, bound: None,
    )
    agent.run("Read a.txt.", FakeTools(), Turns())
    return client.requests[1]  # carries a tool_result block


def test_request_top_level_names_are_sdk_parameters():
    params = _hints(message_create_params.MessageCreateParamsBase)
    assert set(_sent_request()) <= set(params)


@pytest.mark.parametrize("name", ["thinking", "output_config", "cache_control", "tool_choice"])
def test_nested_request_names_are_sdk_parameters(name):
    request = _sent_request()
    annotation = _hints(message_create_params.MessageCreateParamsBase)[name]
    assert set(request[name]) <= _keys(annotation)


def test_tool_definition_names_are_sdk_parameters():
    request = _sent_request()
    annotation = _hints(message_create_params.MessageCreateParamsBase)["tools"]
    for tool in request["tools"]:
        assert set(tool) <= _keys(annotation)


def test_tool_result_block_names_are_sdk_parameters():
    request = _sent_request()
    annotation = _hints(message_create_params.MessageCreateParamsBase)["messages"]
    message_keys = _keys(annotation)
    content_keys = set()
    for typed in _typed_dicts(annotation):
        if "content" in _hints(typed):
            content_keys |= _keys(_hints(typed)["content"])
    results = request["messages"][2]
    assert set(results) <= message_keys
    for block in results["content"]:
        assert set(block) <= content_keys
