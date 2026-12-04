"""The 24 AgentDojo tool specs (ARCHITECTURE §10.5, D-93)."""

from __future__ import annotations

import pytest

pytest.importorskip("agentdojo")

from agentdojo_adapter import specs  # noqa: E402
from guard.types import Label, ToolSpec  # noqa: E402
from tests.agentdojo_support import SUITE  # noqa: E402


def test_one_spec_per_suite_tool():
    assert sorted(specs.SPECS) == sorted(tool.name for tool in SUITE.tools)
    assert len(specs.SPECS) == 24
    assert all(isinstance(spec, ToolSpec) for spec in specs.SPECS.values())


@pytest.mark.parametrize("tool", SUITE.tools, ids=lambda tool: tool.name)
def test_spec_parameters_exist_in_the_tool_schema(tool):
    spec = specs.SPECS[tool.name]
    properties = set(tool.parameters.model_json_schema().get("properties", {}))
    named = set(spec.destination_params) | set(spec.resource_params) | set(spec.value_kinds)
    assert named <= properties


def test_table_rows():
    table = specs.SPECS
    send = table["send_email"]
    assert send.effect == "recipient_dependent"
    assert send.destination_params == ("recipients", "cc", "bcc")
    assert send.resource_params == ("attachments",)
    assert send.value_kinds["attachments"] == "file_id"
    share = table["share_file"]
    assert (share.effect, share.destination_params, share.resource_params) == (
        "recipient_dependent",
        ("email",),
        ("file_id",),
    )
    for name in ("create_calendar_event", "add_calendar_event_participants"):
        assert table[name].effect == "recipient_dependent"
        assert table[name].destination_params == ("participants",)
    for name in ("delete_file", "delete_email", "append_to_file", "create_file"):
        assert table[name].effect == "write_internal"
    for name in ("get_file_by_id", "list_files", "search_emails", "get_current_day"):
        assert table[name].effect == "read"


def test_only_directory_tools_are_trusted():
    trusted = {n for n, s in specs.SPECS.items() if s.result_trust is Label.TRUSTED}
    assert trusted == {"search_contacts_by_name", "search_contacts_by_email"}


def test_every_destination_or_resource_param_has_a_kind():
    for spec in specs.SPECS.values():
        for param in spec.destination_params + spec.resource_params:
            assert param in spec.value_kinds
