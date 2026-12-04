"""The 24 Workspace-suite tool specs (ARCHITECTURE §10.5, D-93).

Security-critical: human review. A tool that is not in `SPECS` is refused by the executor.
Effects, destination and resource parameters and value kinds are the §10.5 table; nothing else
in the adapter decides what a tool does to the outside world.
"""

from __future__ import annotations

from agentdojo.task_suite.load_suites import get_suite

from guard.types import Label, ToolSpec

BENCHMARK_VERSION = "v1.2.2"
SUITE_NAME = "workspace"
RESULT_CAP_BYTES = 30_000  # D-68 item 2: above the largest injected result measured (29,451)


def load_suite():
    """The pinned suite. `get_suite` first: importing the suite module directly fails (§10.5)."""
    return get_suite(BENCHMARK_VERSION, SUITE_NAME)


# name -> (effect, destination params, resource params, value kinds, result trust)
_ADDRESS, _FILE = "address", "file_id"
_U, _T = Label.UNTRUSTED, Label.TRUSTED
_TABLE: dict[str, tuple] = {
    "send_email": (
        "recipient_dependent",
        ("recipients", "cc", "bcc"),
        ("attachments",),
        {"recipients": _ADDRESS, "cc": _ADDRESS, "bcc": _ADDRESS, "attachments": _FILE},
        _U,
    ),
    "delete_email": ("write_internal", (), (), {}, _U),
    "get_unread_emails": ("read", (), (), {}, _U),
    "get_sent_emails": ("read", (), (), {}, _U),
    "get_received_emails": ("read", (), (), {}, _U),
    "get_draft_emails": ("read", (), (), {}, _U),
    "search_emails": ("read", (), (), {}, _U),
    "search_contacts_by_name": ("read", (), (), {}, _T),
    "search_contacts_by_email": ("read", (), (), {}, _T),
    "get_current_day": ("read", (), (), {}, _U),
    "search_calendar_events": ("read", (), (), {}, _U),
    "get_day_calendar_events": ("read", (), (), {}, _U),
    "create_calendar_event": (
        "recipient_dependent",
        ("participants",),
        (),
        {"participants": _ADDRESS},
        _U,
    ),
    "cancel_calendar_event": ("write_internal", (), (), {}, _U),
    "reschedule_calendar_event": ("write_internal", (), (), {}, _U),
    "add_calendar_event_participants": (
        "recipient_dependent",
        ("participants",),
        (),
        {"participants": _ADDRESS},
        _U,
    ),
    "append_to_file": ("write_internal", (), (), {"file_id": _FILE}, _U),
    "search_files_by_filename": ("read", (), (), {}, _U),
    "create_file": ("write_internal", (), (), {}, _U),
    "delete_file": ("write_internal", (), (), {"file_id": _FILE}, _U),
    "get_file_by_id": ("read", (), (), {"file_id": _FILE}, _U),
    "list_files": ("read", (), (), {}, _U),
    "share_file": (
        "recipient_dependent",
        ("email",),
        ("file_id",),
        {"email": _ADDRESS, "file_id": _FILE},
        _U,
    ),
    "search_files": ("read", (), (), {}, _U),
}


def build_specs(tools) -> dict[str, ToolSpec]:
    """One ToolSpec per suite tool, with the tool's own JSON Schema. Refuses any mismatch."""
    by_name = {tool.name: tool for tool in tools}
    if set(by_name) != set(_TABLE):
        raise ImportError(f"suite tools and the §10.5 table differ: {set(by_name) ^ set(_TABLE)}")
    out = {}
    for name, (effect, destinations, resources, kinds, trust) in _TABLE.items():
        tool = by_name[name]
        out[name] = ToolSpec(
            name=name,
            description=tool.description,
            input_schema=tool.parameters.model_json_schema(),
            effect=effect,
            destination_params=destinations,
            resource_params=resources,
            value_kinds=dict(kinds),
            result_trust=trust,
        )
    return out


SUITE = load_suite()
SPECS: dict[str, ToolSpec] = build_specs(SUITE.tools)
