"""The fake client against the real SDK types (D-54 item 1; STATUS pilot prerequisite 8).

Skipped while `anthropic` is not installed (CI, Mode W machines). Before the first paid call it must
run and pass, not skip: it is the only offline check that the request parameter names and the
response shapes the loop relies on match the installed SDK. Type paths confirmed against the
pinned `anthropic==2.6.0` (unit 9).

The SDK declares its request params with `typing_extensions.TypedDict`, which `typing.is_typeddict`
does not recognize, and under string annotations its `__required_keys__` are empty. The helpers
below therefore use `typing_extensions.is_typeddict` and read `Required[...]` from the type hints.
Each dict the loop sends must match one specific member of the SDK union: every key a field of that
member, every required field present, and every string value inside the member's `Literal` set.
"""

from __future__ import annotations

import typing

import pytest

anthropic = pytest.importorskip("anthropic")

import typing_extensions  # noqa: E402  (a dependency of `anthropic`, present whenever it is)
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
    if typing_extensions.is_typeddict(annotation):
        return [annotation]
    found = []
    for arg in typing.get_args(annotation):
        found += _typed_dicts(arg, seen)
    return found


def _hints(typed) -> dict:
    return typing.get_type_hints(typed, include_extras=True)


def _required(typed) -> set[str]:
    return {
        key
        for key, hint in _hints(typed).items()
        if typing.get_origin(hint) is typing.Required or key in typed.__required_keys__
    }


def _accepts(typed, value: dict) -> bool:
    hints = _hints(typed)
    if not set(value) <= set(hints) or not _required(typed) <= set(value):
        return False
    for key, item in value.items():
        allowed = _literals(hints[key])
        if allowed and item not in allowed:
            return False
    return True


def _members(annotation, value: dict) -> list[type]:
    """The TypedDict members of `annotation` that accept `value` (see the module docstring)."""
    return [typed for typed in _typed_dicts(annotation) if _accepts(typed, value)]


def test_accepts_checks_literal_fields_whatever_the_value_type():
    # B-07 (D-57): a non-string value for a Literal field used to pass unchecked.
    from anthropic.types import ThinkingConfigAdaptiveParam

    assert _accepts(ThinkingConfigAdaptiveParam, {"type": "adaptive", "display": "summarized"})
    assert not _accepts(ThinkingConfigAdaptiveParam, {"type": "adaptive", "display": 123})
    assert not _accepts(ThinkingConfigAdaptiveParam, {"type": None, "display": "summarized"})
    assert not _accepts(ThinkingConfigAdaptiveParam, {"type": "adaptive", "display": "summarised"})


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


def test_helpers_find_the_sdk_typeddicts():
    # Guards the helpers themselves: an empty member list would make every check below vacuous.
    hints = _hints(message_create_params.MessageCreateParamsBase)
    for name in ("thinking", "output_config", "cache_control", "tool_choice", "tools", "messages"):
        assert _typed_dicts(hints[name]), name
    assert "messages" in _required(message_create_params.MessageCreateParamsBase)


def test_request_top_level_names_are_sdk_parameters():
    base = message_create_params.MessageCreateParamsBase
    request = _sent_request()
    assert set(request) <= set(_hints(base))
    assert _required(base) <= set(request)


@pytest.mark.parametrize(
    "name, member",
    [
        ("thinking", "ThinkingConfigAdaptiveParam"),
        ("output_config", "OutputConfigParam"),
        ("cache_control", "CacheControlEphemeralParam"),
        ("tool_choice", "ToolChoiceAutoParam"),
    ],
)
def test_nested_request_names_and_values_are_sdk_parameters(name, member):
    annotation = _hints(message_create_params.MessageCreateParamsBase)[name]
    found = _members(annotation, _sent_request()[name])
    assert [typed.__name__ for typed in found] == [member]


def test_tool_definitions_are_sdk_tool_params():
    annotation = _hints(message_create_params.MessageCreateParamsBase)["tools"]
    tools = _sent_request()["tools"]
    assert tools
    for tool in tools:
        assert "ToolParam" in [typed.__name__ for typed in _members(annotation, tool)], tool["name"]


def test_tool_result_turn_is_an_sdk_user_message_with_tool_result_blocks():
    annotation = _hints(message_create_params.MessageCreateParamsBase)["messages"]
    results = _sent_request()["messages"][2]
    found = _members(annotation, results)
    assert [typed.__name__ for typed in found] == ["UserMessageParam"]
    content = _hints(found[0])["content"]
    assert results["content"]
    for block in results["content"]:
        names = [typed.__name__ for typed in _members(content, block)]
        assert names == ["ToolResultBlockParam"], block


def test_first_user_turn_is_an_sdk_user_message():
    annotation = _hints(message_create_params.MessageCreateParamsBase)["messages"]
    first = _sent_request()["messages"][0]
    assert isinstance(first["content"], str)
    assert [typed.__name__ for typed in _members(annotation, first)] == ["UserMessageParam"]
