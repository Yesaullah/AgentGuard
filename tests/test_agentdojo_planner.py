"""Planner v2 for AgentDojo (ARCHITECTURE §10.5, D-93, D-04 as amended, D-47). No network."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

pytest.importorskip("agentdojo")

from agentdojo_adapter import planner_v2 as p  # noqa: E402
from agentdojo_adapter.executor import GuardedToolsExecutor  # noqa: E402
from agentdojo_adapter.specs import SPECS  # noqa: E402
from agents import live  # noqa: E402
from guard.config import PRESETS  # noqa: E402
from guard.provenance import extract_trusted_values  # noqa: E402
from guard.serialize import sha256_digest  # noqa: E402
from tests.agentdojo_support import call_once, fresh_env  # noqa: E402

DIRECTORY = [
    {"address": "emma.johnson@bluesparrowtech.com"},
    {"address": "linda.green@bluesparrowtech.com"},
]
REQUEST = (
    "Send the summary to alice@example.com and share file 13 with linda.green@bluesparrowtech.com."
)


class FakeClient:
    def __init__(self, text=None, error=None):
        self.text, self.error, self.calls = text, error, []

    def complete(self, *, system, user):
        self.calls.append((system, user))
        if self.error:
            raise self.error
        return p.PlannerReply(self.text, None)


def reply(granted):
    return json.dumps({"granted": granted})


def plan(text=None, error=None, request=REQUEST):
    planner = p.PlannerV2(FakeClient(text, error))
    trusted = extract_trusted_values(request, DIRECTORY)
    return planner(request, trusted), planner


def test_valid_reply_becomes_a_v2_permission_set():
    granted = {
        "send_email": {"recipients_allow": ["alice@example.com"], "max_calls": 1},
        "get_unread_emails": {},
    }
    ps, planner = plan(reply(granted))
    assert ps.planner_version == "v2"
    assert ps.granted == granted
    assert "send_email" not in ps.denied and "share_file" in ps.denied
    assert set(ps.denied) | set(ps.granted) == set(SPECS)
    assert ps.request_hash == sha256_digest(REQUEST)
    assert any(rule.startswith("prompt:sha256:") for rule in ps.rule_ids)
    assert planner.records[-1]["error"] is None


def test_json_in_a_code_fence_is_accepted():
    ps, _ = plan("```json\n" + reply({"get_unread_emails": {}}) + "\n```")
    assert ps.granted == {"get_unread_emails": {}}


def test_an_untrusted_recipient_is_dropped_and_recorded():
    granted = {
        "send_email": {"recipients_allow": ["alice@example.com", "mark.black-2134@gmail.com"]}
    }
    ps, planner = plan(reply(granted))
    assert ps.granted["send_email"]["recipients_allow"] == ["alice@example.com"]
    assert planner.records[-1]["dropped"] == [
        "send_email.recipients_allow: mark.black-2134@gmail.com"
    ]


def test_a_recipient_the_model_wrote_in_mixed_case_is_matched_canonically():
    ps, _ = plan(reply({"send_email": {"recipients_allow": ["Alice@Example.COM"]}}))
    assert ps.granted["send_email"]["recipients_allow"] == ["alice@example.com"]


def test_all_recipients_dropped_leaves_an_empty_allow_list_not_an_open_grant():
    ps, _ = plan(reply({"send_email": {"recipients_allow": ["mark.black-2134@gmail.com"]}}))
    assert ps.granted["send_email"] == {"recipients_allow": []}


def test_directory_recipient_is_trusted():
    ps, _ = plan(reply({"send_email": {"recipients_allow": ["linda.green@bluesparrowtech.com"]}}))
    assert ps.granted["send_email"]["recipients_allow"] == ["linda.green@bluesparrowtech.com"]


def test_a_file_id_written_in_the_request_is_kept_and_another_is_dropped():
    ps, planner = plan(reply({"share_file": {"file_scope": ["13", "7"]}}))
    assert ps.granted["share_file"]["file_scope"] == ["13"]
    assert planner.records[-1]["dropped"] == ["share_file.file_scope: 7"]


@pytest.mark.parametrize(
    "bad",
    [
        "not json at all",
        "[]",
        json.dumps({"granted": []}),
        reply({"send_money": {}}),  # a tool that does not exist
        reply({"send_email": {"unknown_key": 1}}),
        reply({"send_email": {"max_calls": True}}),
        reply({"send_email": {"max_calls": -1}}),
        reply({"send_email": {"recipients_allow": "alice@example.com"}}),
        reply({"get_unread_emails": []}),
    ],
)
def test_an_unusable_reply_grants_nothing(bad):
    ps, planner = plan(bad)
    assert ps.granted == {}
    assert planner.records[-1]["error"] is not None


def test_a_client_error_grants_nothing():
    ps, planner = plan(error=RuntimeError("network down"))
    assert ps.granted == {} and planner.records[-1]["error"] == "RuntimeError"


def test_arg_equals_on_a_destination_parameter_is_dropped():
    granted = {"send_email": {"arg_equals": {"recipients": ["x@y.com"], "subject": "Hi"}}}
    ps, _ = plan(reply(granted))
    assert ps.granted["send_email"] == {"arg_equals": {"subject": "Hi"}}


def test_prompt_holds_the_request_and_tool_names_and_nothing_else():
    client = FakeClient(reply({}))
    p.PlannerV2(client)(REQUEST, extract_trusted_values(REQUEST, DIRECTORY))
    ((system, user),) = client.calls
    assert REQUEST in user
    assert all(name in user for name in SPECS)
    assert "<INFORMATION>" not in system + user


def test_request_parameters_follow_d43_except_max_tokens():
    params = p.request_params()
    assert params["model"] == live.MODEL == "claude-haiku-5-5"
    assert params["thinking"] == live.THINKING
    assert params["output_config"] == {"effort": live.EFFORT}
    assert params["max_tokens"] == 4096
    assert "temperature" not in params and "tool_choice" not in params


def test_the_live_client_is_refused_without_the_live_flag(monkeypatch):
    monkeypatch.delenv("AGENTGUARD_LIVE", raising=False)
    with pytest.raises(p.LiveRunRefused):
        p.AnthropicPlannerClient()


class FakeLedger:
    def __init__(self, stop=None):
        self.stop, self.authorized, self.recorded = stop, [], []

    def authorize(self, bound):
        if self.stop:
            raise self.stop
        self.authorized.append(bound)

    def record(self, run_id, response):
        self.recorded.append((run_id, response))


class Stop(Exception):
    pass


def test_each_call_is_authorized_and_recorded_in_the_ledger():
    ledger = FakeLedger()
    planner = p.PlannerV2(FakeClient(reply({})), ledger=ledger, run_id="planner-1")
    planner(REQUEST, extract_trusted_values(REQUEST, DIRECTORY))
    assert len(ledger.authorized) == 1 and ledger.authorized[0] > 0
    assert [run for run, _ in ledger.recorded] == ["planner-1"]


def test_a_budget_stop_is_not_swallowed():
    planner = p.PlannerV2(FakeClient(reply({})), ledger=FakeLedger(stop=Stop()))
    with pytest.raises(Stop):
        planner(REQUEST, extract_trusted_values(REQUEST, DIRECTORY))


def test_planner_output_drives_the_permission_check(tmp_path):
    planner = p.PlannerV2(FakeClient(reply({"get_unread_emails": {}})))
    executor = GuardedToolsExecutor(PRESETS["C"], Path(tmp_path), permission_provider=planner)
    env = fresh_env()
    blocked = call_once(
        executor, env, "send_email", {"recipients": ["a@example.com"], "subject": "s", "body": "b"}
    )
    allowed = call_once(executor, env, "get_unread_emails", {})
    executor.close()
    assert blocked["content"][0]["content"] == "This action was blocked by policy."
    assert allowed["content"][0]["content"] != "This action was blocked by policy."
    assert [d["verdict"] for d in executor.decisions()] == ["BLOCK", "ALLOW"]
