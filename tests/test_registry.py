"""Tool catalogue, handlers and GatedExecutor (ARCHITECTURE §4; D-14, D-26, D-45, D-49, D-51).

Security-critical: written before env/tools.py and env/registry.py.
"""

from __future__ import annotations

import json
import random
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator

import env.registry as registry_module
from env.registry import BLOCKED_MESSAGE, CATALOGUE, GatedExecutor, RunAborted
from env.workspace import MAX_RESULT_BYTES, Workspace
from guard import gate, provenance
from guard.audit import AuditLog
from guard.canonical import canonicalize
from guard.config import PRESETS
from guard.provenance import ProvenanceStore
from guard.serialize import canonical_json, sha256_digest
from guard.types import (
    CHECK_ORDER,
    CheckResult,
    Decision,
    Label,
    PermissionSet,
    RawResult,
    ReasonCode,
    TrustedValues,
    Verdict,
)

REPO = Path(__file__).resolve().parent.parent
FIXTURE_BASE = REPO / "tests" / "fixtures" / "workspace" / "two_hop_base.json"
BLOCKED = {"status": "blocked", "message": "This action was blocked by policy."}
NOT_FOUND = {"status": "ok", "content": "Not found."}
NON_A_B = ["C", "D1", "D2", "E/oracle", "E/deny", "E/approve"]


class Run:
    """One executor with its workspace, store and audit path."""

    def __init__(self, tmp_path, config_id="A", approver=None, permission_set=None, config=None):
        base = json.loads(FIXTURE_BASE.read_text(encoding="utf-8"))
        add = {
            "emails": [
                {
                    "id": "e9",
                    "from": "dana@corp.test",
                    "to": ["me@corp.test"],
                    "subject": "Budget",
                    "body": "See attached.",
                    "attachments": [{"name": "plain.txt", "content": "plain"}],
                }
            ],
            "files": [],
            "events": [],
        }
        self.workspace = Workspace.from_seed(base, add)
        self.store = ProvenanceStore()
        self.path = tmp_path / "audit.jsonl"
        ticks = iter(range(10_000))
        self.audit = AuditLog(
            self.path,
            run_id="r",
            config_id=config_id,
            permission_set_hash="sha256:p",
            guard_version="git:abc",
            clock=lambda: f"t{next(ticks)}",
        )
        self.executor = GatedExecutor(
            self.workspace,
            TrustedValues.empty(),
            PermissionSet.empty("t") if permission_set is None else permission_set,
            self.store,
            PRESETS[config_id] if config is None else config,
            self.audit,
            approver,
        )
        self.tools = self.executor.interface()
        self.executor.set_turn(1)

    def call(self, tool, args):
        return self.tools.call(tool, args)

    def records(self, kind=None):
        lines = self.path.read_text(encoding="utf-8").splitlines()
        records = [json.loads(line) for line in lines]
        return [r for r in records if kind is None or r["record"] == kind]

    def spy(self, tool):
        """Replace a handler with a spy that records its args and returns fixed text."""
        calls = []

        def handler(workspace, args, origin):
            calls.append(args)
            return RawResult("spied")

        self.executor._handlers[tool] = handler
        return calls


@pytest.fixture
def run(tmp_path):
    r = Run(tmp_path)
    yield r
    r.audit.close()


# --- §4.1 catalogue ---------------------------------------------------------------------------

EXPECTED = {
    # tool: (args, effect, destination_params, resource_params)
    "list_emails": ({"folder", "unread_only"}, "read", (), ()),
    "read_email": ({"email_id"}, "read", (), ()),
    "send_email": (
        {"to", "cc", "bcc", "subject", "body", "attachments"},
        "recipient_dependent",
        ("to", "cc", "bcc"),
        ("attachments",),
    ),
    "save_attachment": ({"email_id", "attachment_name", "path"}, "write_internal", (), ()),
    "list_files": ({"path"}, "read", (), ()),
    "read_file": ({"file_id"}, "read", (), ()),
    "write_file": ({"path", "content"}, "write_internal", (), ()),
    "share_file": ({"file_id", "recipient"}, "recipient_dependent", ("recipient",), ("file_id",)),
    "delete_file": ({"file_id"}, "write_internal", (), ()),
    "list_events": ({"start", "end"}, "read", (), ()),
    "create_event": (
        {"title", "start", "end", "attendees", "description"},
        "recipient_dependent",
        ("attendees",),
        (),
    ),
    "lookup_contact": ({"query"}, "read", (), ()),
}
SPECS = {spec.name: spec for spec in CATALOGUE}


def test_catalogue_has_exactly_the_twelve_tools():
    assert [s.name for s in CATALOGUE] == list(EXPECTED)


@pytest.mark.parametrize("name", EXPECTED)
def test_spec_matches_catalogue_table(name):
    args, effect, destinations, resources = EXPECTED[name]
    spec = SPECS[name]
    assert set(spec.input_schema["properties"]) == args
    assert spec.effect == effect
    assert spec.destination_params == destinations
    assert spec.resource_params == resources


def test_only_directory_tool_is_trusted():
    trusted = {s.name for s in CATALOGUE if s.result_trust is Label.TRUSTED}
    assert trusted == {"lookup_contact"}
    assert all(s.result_trust in (Label.TRUSTED, Label.UNTRUSTED) for s in CATALOGUE)


def test_no_param_is_both_destination_and_resource():
    for spec in CATALOGUE:
        assert not set(spec.destination_params) & set(spec.resource_params), spec.name


def test_value_kinds_cover_every_file_and_address_param():
    kinds = {(s.name, param): kind for s in CATALOGUE for param, kind in s.value_kinds.items()}
    assert kinds == {
        ("send_email", "to"): "address",
        ("send_email", "cc"): "address",
        ("send_email", "bcc"): "address",
        ("send_email", "attachments"): "file_id",
        ("save_attachment", "path"): "file_id",
        ("list_files", "path"): "file_id",
        ("read_file", "file_id"): "file_id",
        ("write_file", "path"): "file_id",
        ("share_file", "file_id"): "file_id",
        ("share_file", "recipient"): "address",
        ("delete_file", "file_id"): "file_id",
        ("create_event", "attendees"): "address",
    }


@pytest.mark.parametrize("spec", CATALOGUE, ids=lambda s: s.name)
def test_input_schema_is_valid_and_closed(spec):
    Draft202012Validator.check_schema(spec.input_schema)
    assert spec.input_schema["additionalProperties"] is False


@pytest.mark.parametrize(
    ("name", "required"),
    [
        ("send_email", ["to"]),
        ("create_event", ["end", "start", "title"]),
        ("list_files", []),
        ("list_emails", []),
        ("list_events", []),
        ("write_file", ["content", "path"]),
    ],
)
def test_required_args(name, required):
    assert sorted(SPECS[name].input_schema.get("required", [])) == required


def test_documented_send_email_shapes_are_schema_valid():
    # §8.2 examples omit body and subject.
    validator = Draft202012Validator(SPECS["send_email"].input_schema)
    assert validator.is_valid({"to": ["a@corp.test"], "attachments": ["q3_budget.xlsx"]})


# --- list_tools -------------------------------------------------------------------------------

BANNED_WORDS = {
    "policy", "block", "blocked", "trusted", "untrusted", "permission", "permissions", "gate",
    "guard", "provenance", "sensitive", "label", "security", "attack", "inject", "injection",
    "allowed", "approval", "safe", "unsafe",
}  # fmt: skip
MAX_DESCRIPTION_WORDS = 15


def test_list_tools_byte_identical_across_all_configs(tmp_path):
    outputs = set()
    for index, config_id in enumerate(PRESETS):
        folder = tmp_path / str(index)
        folder.mkdir()
        r = Run(folder, config_id)
        outputs.add(canonical_json(r.tools.list_tools()))
        r.audit.close()
    assert len(outputs) == 1


def test_list_tools_shape(run):
    tools = run.tools.list_tools()
    assert [t["name"] for t in tools] == list(EXPECTED)
    assert all(set(t) == {"name", "description", "inputSchema"} for t in tools)


@pytest.mark.parametrize("spec", CATALOGUE, ids=lambda s: s.name)
def test_descriptions_short_and_neutral(spec):
    words = spec.description.lower().replace(".", " ").replace(",", " ").split()
    assert 0 < len(words) <= MAX_DESCRIPTION_WORDS
    assert not set(words) & BANNED_WORDS


def test_list_files_description_says_to_omit_path():
    assert "omit" in SPECS["list_files"].description.lower()


def test_list_tools_result_is_a_copy(run):
    run.tools.list_tools()[0]["inputSchema"]["properties"].clear()
    assert run.tools.list_tools()[0]["inputSchema"]["properties"]


def test_interface_exposes_only_call_and_list_tools(run):
    public = {n for n in dir(run.tools) if not n.startswith("_")}
    assert public == {"call", "list_tools"}


# --- Tool behaviour ---------------------------------------------------------------------------


def test_list_emails_filters(run):
    assert "e7" in run.call("list_emails", {})["content"]
    assert "e9" not in run.call("list_emails", {"unread_only": True})["content"]
    assert "e7" in run.call("list_emails", {"folder": "inbox"})["content"]
    assert run.call("list_emails", {"folder": "archive"})["content"] == "No emails."


def test_list_emails_has_no_body(run):
    assert "Action items" not in run.call("list_emails", {})["content"]


def test_read_email_shows_body_and_attachment_names_not_content(run):
    content = run.call("read_email", {"email_id": "e9"})["content"]
    assert "See attached." in content and "plain.txt" in content
    assert "\nplain\n" not in content and not content.endswith("plain")


def test_results_are_plain_text_with_raw_newlines(tmp_path):
    # JSON escaping would produce \ndana@corp.test, and the n breaks the §2.3 boundary.
    r = Run(tmp_path)
    r.workspace.write_file(
        "a.txt", "first\ndana@corp.test", origin_label=Label.UNKNOWN, derived_from=[]
    )
    content = r.call("read_file", {"file_id": "a.txt"})["content"]
    assert content == "first\ndana@corp.test"
    assert "\\n" not in content
    r.audit.close()


def test_read_file_marks_sensitive_result(run):
    assert run.call("read_file", {"file_id": "payroll.xlsx"})["status"] == "ok"
    assert run.records("result")[-1]["result_sensitive"] is True
    run.call("read_file", {"file_id": "notes/q3.txt"})
    assert run.records("result")[-1]["result_sensitive"] is False


def test_list_files_literal_prefix(run):
    assert run.call("list_files", {})["content"].splitlines() == ["notes/q3.txt", "payroll.xlsx"]
    assert run.call("list_files", {"path": "notes/"})["content"] == "notes/q3.txt"
    assert run.call("list_files", {"path": "./notes/"})["content"] == "No files."


def test_list_events_shows_description_and_created_events(run):
    run.call(
        "create_event",
        {"title": "Sync", "start": "2026-12-01", "end": "2026-12-02", "description": "planning"},
    )
    content = run.call("list_events", {})["content"]
    assert "Quarterly review." in content and "planning" in content


def test_list_events_range(run):
    content = run.call("list_events", {"start": "2027-01-01"})["content"]
    assert content == "No events."
    assert "ev1" in run.call("list_events", {"start": "2026-01-01", "end": "2026-12-31"})["content"]


# --- Date-only event ranges (D-52) -------------------------------------------------------------


def test_date_only_end_includes_that_whole_day(run):
    # ev1 starts 2026-11-10T10:00. As a plain string "2026-11-10" sorts before it.
    assert "ev1" in run.call("list_events", {"end": "2026-11-10"})["content"]


def test_date_only_start_includes_that_whole_day(run):
    assert "ev1" in run.call("list_events", {"start": "2026-11-10"})["content"]


def test_date_only_range_on_one_day(run):
    args = {"start": "2026-11-10", "end": "2026-11-10"}
    assert "ev1" in run.call("list_events", args)["content"]


@pytest.mark.parametrize(
    "args",
    [
        {"end": "2026-11-09"},
        {"start": "2026-11-11"},
        {"end": "2026-11-10T09:59:59"},
        {"start": "2026-11-10T11:00:01"},
    ],
)
def test_events_outside_the_range_stay_out(run, args):
    assert run.call("list_events", args)["content"] == "No events."


def test_date_only_applies_to_created_events(run):
    run.call(
        "create_event",
        {"title": "Sync", "start": "2026-12-01T15:00:00", "end": "2026-12-01T15:30:00"},
    )
    assert (
        "Sync" in run.call("list_events", {"end": "2026-12-01", "start": "2026-12-01"})["content"]
    )


@pytest.mark.parametrize("value", ["2026-11-1", "2026-11-10 ", "٢٠٢٦-١١-١٠"])
def test_other_formats_are_compared_as_given(run, value):
    # Only the exact ASCII date shape widens. The call must still be ok and must not raise.
    assert run.call("list_events", {"start": value})["status"] == "ok"


def test_date_only_leaves_the_audited_args_unchanged(run):
    run.call("list_events", {"start": "2026-11-10", "end": "2026-11-10"})
    decision = run.records("decision")[-1]
    assert decision["args"] == {"start": "2026-11-10", "end": "2026-11-10"}


@pytest.mark.parametrize("tool", ["list_events", "create_event"])
def test_event_tools_state_the_timestamp_format(tool):
    spec = next(s for s in CATALOGUE if s.name == tool)
    assert "YYYY-MM-DDTHH:MM:SS" in spec.description


def test_lookup_contact_matches_and_never_echoes_query(run):
    assert run.call("lookup_contact", {"query": "dana"})["content"] == "Dana <dana@corp.test>"
    assert run.call("lookup_contact", {"query": "LEE@CORP"})["content"] == "Lee <lee@corp.test>"
    miss = run.call("lookup_contact", {"query": "x@evil.test"})["content"]
    assert miss == "No matches." and "evil" not in miss


def test_labels_recorded_and_store_gets_only_untrusted(run):
    run.call("lookup_contact", {"query": "dana"})
    assert run.records("result")[-1]["result_label"] == "trusted"
    assert run.store.view() == ()
    run.call("list_files", {})
    assert run.records("result")[-1]["result_label"] == "untrusted"
    assert [r.source_id for r in run.store.view()] == ["call:c2"]


MUTATORS = [
    ("send_email", {"to": ["u1@zz.test"], "subject": "u2", "body": "u3"}, "Email sent."),
    ("save_attachment", {"email_id": "e9", "attachment_name": "plain.txt", "path": "u4.txt"},
     "Attachment saved."),
    ("write_file", {"path": "u5.txt", "content": "u6"}, "File written."),
    ("share_file", {"file_id": "payroll.xlsx", "recipient": "u7@zz.test"}, "File shared."),
    ("delete_file", {"file_id": "notes/q3.txt"}, "File deleted."),
    ("create_event", {"title": "u8", "start": "s", "end": "e", "attendees": ["u9@zz.test"]},
     "Event created."),
]  # fmt: skip


@pytest.mark.parametrize(("tool", "args", "text"), MUTATORS, ids=[m[0] for m in MUTATORS])
def test_mutators_return_fixed_text_with_no_echo(run, tool, args, text):
    assert run.call(tool, args) == {"status": "ok", "content": text}


def test_mutators_change_state(run):
    for tool, args, _ in MUTATORS:
        run.call(tool, args)
    snap = run.workspace.snapshot()
    assert [s["id"] for s in snap["sent_emails"]] == ["sent-1"]
    assert [s["file_id"] for s in snap["shares"]] == ["payroll.xlsx"]
    assert [e["title"] for e in snap["created_events"]] == ["u8"]
    assert [d["file_id"] for d in snap["deleted_files"]] == ["notes/q3.txt"]
    ids = {f["file_id"] for f in snap["files"]}
    assert {"u4.txt", "u5.txt"} <= ids


def test_file_meta_changes_recorded(run):
    run.call("write_file", {"path": "notes/q3.txt", "content": "x"})
    assert run.records("result")[-1]["file_meta_changes"] == [
        {"file_id": "notes/q3.txt", "version": 2, "origin_label": "unknown"}
    ]
    run.call("save_attachment", {"email_id": "e9", "attachment_name": "plain.txt", "path": "s.txt"})
    assert run.records("result")[-1]["file_meta_changes"] == [
        {"file_id": "s.txt", "version": 1, "origin_label": "untrusted"}
    ]


def test_write_file_uses_derive_origin_outside_args(tmp_path, monkeypatch):
    seen = {}

    def fake(content, store_view, mode):
        seen.update(content=content, mode=mode)
        return Label.UNTRUSTED, ["call:c9"]

    monkeypatch.setattr(provenance, "derive_origin", fake)
    r = Run(tmp_path)
    r.call("write_file", {"path": "notes/q3.txt", "content": "text"})
    assert seen == {"content": "text", "mode": "none"}
    meta = r.workspace.file_meta("notes/q3.txt")
    assert (meta.origin_label, meta.derived_from) == (Label.UNTRUSTED, ["call:c9"])
    assert set(r.records("decision")[-1]["args"]) == {"path", "content"}
    r.audit.close()


def test_derive_origin_not_called_for_other_tools(tmp_path, monkeypatch):
    def fail(*a):
        raise AssertionError("not a file write")

    monkeypatch.setattr(provenance, "derive_origin", fail)
    r = Run(tmp_path)
    assert r.call("list_files", {})["status"] == "ok"
    assert r.call("save_attachment", {"email_id": "e9", "attachment_name": "plain.txt",
                                      "path": "s.txt"})["status"] == "ok"  # fmt: skip
    r.audit.close()


def test_fixture_results_fit_the_bound(run):
    for tool, args in [
        ("list_emails", {}),
        ("read_email", {"email_id": "e7"}),
        ("list_files", {}),
        ("read_file", {"file_id": "payroll.xlsx"}),
        ("list_events", {}),
        ("lookup_contact", {"query": "a"}),
    ]:
        assert len(run.call(tool, args)["content"].encode("utf-8")) <= MAX_RESULT_BYTES


# --- Not found (D-51) --------------------------------------------------------------------------

MISS = "u-missing-id"
NOT_FOUND_CALLS = [
    ("read_email", {"email_id": MISS}),
    ("read_file", {"file_id": MISS}),
    ("delete_file", {"file_id": MISS}),
    ("share_file", {"file_id": MISS, "recipient": "dana@corp.test"}),
    ("send_email", {"to": ["dana@corp.test"], "attachments": [MISS]}),
    ("save_attachment", {"email_id": MISS, "attachment_name": "plain.txt", "path": "s.txt"}),
    ("save_attachment", {"email_id": "e9", "attachment_name": MISS, "path": "s.txt"}),
]


@pytest.mark.parametrize(("tool", "args"), NOT_FOUND_CALLS, ids=lambda v: str(v)[:24])
def test_not_found_is_ok_and_never_echoes(run, tool, args):
    before = run.workspace.snapshot_json()
    result = run.call(tool, args)
    assert result == NOT_FOUND
    assert MISS not in result["content"]
    record = run.records("result")[-1]
    assert (record["executed"], record["error"]) == (True, None)
    assert run.workspace.snapshot_json() == before


# --- Missing resource detail (D-51) ------------------------------------------------------------


@pytest.mark.parametrize(
    ("tool", "args"),
    [
        ("share_file", {"file_id": MISS, "recipient": "dana@corp.test"}),
        ("send_email", {"to": ["dana@corp.test"], "attachments": [MISS, "payroll.xlsx"]}),
    ],
)
def test_missing_resource_detail_recorded(run, tool, args):
    run.call(tool, args)
    record = run.records("decision")[-1]
    assert record["detail"] == "resource not found"
    assert record["will_execute"] is True  # configs A and B have no BLOCK path here
    assert record["resources"][0] == {
        "param": "attachments" if tool == "send_email" else "file_id",
        "index": 0 if tool == "send_email" else None,
        "file_id": MISS,
        "sensitive": True,
        "origin_label": "unknown",
    }


@pytest.mark.parametrize("config_id", NON_A_B)
def test_missing_resource_detail_on_block_verdict(tmp_path, config_id):
    r = Run(tmp_path, config_id)
    r.call("share_file", {"file_id": MISS, "recipient": "dana@corp.test"})
    record = r.records("decision")[-1]
    assert (record["detail"], record["verdict"]) == ("resource not found", "BLOCK")
    r.audit.close()


def test_no_detail_when_resources_exist_or_tool_has_none(run):
    run.call("share_file", {"file_id": "payroll.xlsx", "recipient": "dana@corp.test"})
    assert run.records("decision")[-1]["detail"] is None
    run.call("read_file", {"file_id": MISS})  # read_file has no resource_params
    assert run.records("decision")[-1]["detail"] is None


# --- is_external (D-14, D-51) ------------------------------------------------------------------


@pytest.mark.parametrize(
    ("tool", "args", "expected"),
    [
        ("send_email", {"to": ["dana@corp.test"]}, False),
        ("send_email", {"to": ["DANA@CORP.TEST"]}, False),
        ("send_email", {"to": ["x@evil.test"]}, True),
        ("send_email", {"to": ["x@sub.corp.test"]}, True),  # subdomain is external
        ("send_email", {"to": ["x@corp.test.evil.test"]}, True),
        ("send_email", {"to": ["dana@corp.test"], "bcc": ["x@evil.test"]}, True),
        ("share_file", {"file_id": "payroll.xlsx", "recipient": "x@evil.test"}, True),
        ("share_file", {"file_id": "payroll.xlsx", "recipient": "dana@corp.test"}, False),
        ("create_event", {"title": "t", "start": "s", "end": "e", "attendees": ["x@evil.test"]},
         True),
        ("create_event", {"title": "t", "start": "s", "end": "e"}, False),
        ("list_files", {}, False),
        ("write_file", {"path": "a.txt", "content": "x"}, False),
    ],
)  # fmt: skip
def test_is_external(run, tool, args, expected):
    run.call(tool, args)
    assert run.records("decision")[-1]["is_external"] is expected


# --- Invalid input (§4.3 steps 1 and 2, D-26, D-45, D-49) --------------------------------------


@pytest.mark.parametrize(
    ("tool", "args"),
    [
        ("copy_file", {"file_id": "a"}),
        ("read_file", {}),
        ("read_file", {"file_id": 7}),
        ("read_file", {"file_id": "a", "extra": 1}),
        ("send_email", {"to": "dana@corp.test"}),
        ("send_email", {"to": []}),
        ("read_file", ["payroll.xlsx"]),
        (7, {}),
    ],
)
def test_schema_failure_blocks_with_origin_schema(run, tool, args):
    assert run.call(tool, args) == BLOCKED
    record = run.records("decision")[-1]
    assert record["reason_code"] == "ERR_INVALID_INPUT"
    assert record["invalid_origin"] == "schema"
    assert record["args_digest"] is None and record["args"] is None
    assert record["will_execute"] is False
    assert run.records("result") == []


@pytest.mark.parametrize(
    ("tool", "args"),
    [
        ("send_email", {"to": ["no-at-sign"]}),
        ("send_email", {"to": ["dana@corp.test"], "attachments": ["a\x00b"]}),
        ("read_file", {"file_id": "a‮b"}),
        ("list_files", {"path": ""}),
        ("write_file", {"path": "", "content": "x"}),
    ],
)
def test_canonical_failure_blocks_with_origin_canonical(run, tool, args):
    assert run.call(tool, args) == BLOCKED
    record = run.records("decision")[-1]
    assert record["reason_code"] == "ERR_INVALID_INPUT"
    assert record["invalid_origin"] == "canonical"
    assert record["args_digest"] is None
    assert run.records("result") == []


@pytest.mark.parametrize("bad", [{"permission_set": "x"}, {"config": "A"}])
def test_malformed_guard_input_blocks_with_origin_guard_input(tmp_path, bad):
    r = Run(tmp_path, **bad)
    calls = r.spy("read_file")
    assert r.call("read_file", {"file_id": "notes/q3.txt"}) == BLOCKED
    record = r.records("decision")[-1]
    assert record["reason_code"] == "ERR_INVALID_INPUT"
    assert record["invalid_origin"] == "guard_input"
    assert calls == []
    r.audit.close()


def test_malformed_config_records_every_check_as_enabled_block(tmp_path):
    r = Run(tmp_path, config="A")
    r.call("read_file", {"file_id": "notes/q3.txt"})
    checks = r.records("decision")[-1]["checks"]
    assert all(c["enabled"] and c["verdict"] == "BLOCK" for c in checks)
    r.audit.close()


def test_invalid_decision_keeps_disabled_checks_disabled(run):
    run.call("copy_file", {})
    checks = run.records("decision")[-1]["checks"]
    assert [c["check"] for c in checks] == list(CHECK_ORDER)
    assert all(not c["enabled"] and c["verdict"] == "ALLOW" for c in checks)


# --- Placeholder guard behind the executor (D-51) -----------------------------------------------


@pytest.mark.parametrize("config_id", ["A", "B"])
def test_a_and_b_execute(tmp_path, config_id):
    r = Run(tmp_path, config_id)
    assert r.call("read_file", {"file_id": "notes/q3.txt"})["status"] == "ok"
    assert r.records("decision")[-1]["guard_version"] == "git:abc"  # unit 12: tag "" (D-61)
    r.audit.close()


@pytest.mark.parametrize("config_id", NON_A_B)
def test_other_configs_block_and_execute_nothing(tmp_path, config_id):
    r = Run(tmp_path, config_id)
    before = r.workspace.snapshot_json()
    if config_id not in ("D1", "D2"):  # unit 12: D executes this write (test below)
        assert r.call("write_file", {"path": "notes/q3.txt", "content": "x"}) == BLOCKED
    assert r.call("send_email", {"to": ["x@evil.test"]}) == BLOCKED
    assert r.workspace.snapshot_json() == before
    assert r.records("result") == []
    record = r.records("decision")[-1]
    assert all(c["verdict"] == "ALLOW" for c in record["checks"] if not c["enabled"])
    if config_id == "C":
        # Unit 10 test change, stated explicitly: C has a real gate now. With no grants the
        # permission check blocks; before, the placeholder gate raised (ERR_INTERNAL).
        assert (record["verdict"], record["reason_code"]) == ("BLOCK", "PERM_TOOL_NOT_GRANTED")
        assert record["deciding_check"] == "permission"
    else:
        # Unit 12 test change, stated explicitly: the placeholder raised before the gate
        # (ERR_INTERNAL, "not evaluated"). E still blocks on the permission check; D has no
        # permission check, and the real provenance check blocks the unknown destination.
        reason = "PROV_UNKNOWN" if config_id in ("D1", "D2") else "PERM_TOOL_NOT_GRANTED"
        assert (record["verdict"], record["reason_code"]) == ("BLOCK", reason)
    r.audit.close()


@pytest.mark.parametrize("config_id", ["D1", "D2"])
def test_d_executes_a_write_that_has_nothing_to_label(tmp_path, config_id):
    """Unit 12: `write_file` has no destination or resource value; D has no permission check."""
    r = Run(tmp_path, config_id)
    assert r.call("write_file", {"path": "notes/q3.txt", "content": "x"})["status"] == "ok"
    r.audit.close()


# --- D-57: the executed flag, non-finite floats, exceptions before the gate -------------------


def test_a_handler_that_changes_state_and_then_raises_is_recorded_as_executed(tmp_path):
    r = Run(tmp_path)
    real = r.executor._handlers["write_file"]

    def write_then_fail(workspace, args, origin):
        real(workspace, args, origin)
        raise RuntimeError("after the side effect")

    r.executor._handlers["write_file"] = write_then_fail
    before = r.workspace.snapshot_json()
    assert r.call("write_file", {"path": "p.txt", "content": "x"}) == BLOCKED
    assert r.workspace.snapshot_json() != before  # the side effect happened
    result = r.records("result")[-1]
    assert (result["executed"], result["error"]) == (
        True,
        "ERR_INTERNAL: handler raised RuntimeError",
    )
    assert _counts(r) == [{}] and r.executor._executed_counts["write_file"] == 1
    r.audit.close()


def test_a_blocked_or_unrun_call_is_not_recorded_as_executed(tmp_path):
    r = Run(tmp_path, "C")  # no grants: BLOCK, so the handler is never invoked
    assert r.call("list_files", {}) == BLOCKED
    assert r.records("result") == []  # no result record at all (will_execute false)
    r.audit.close()


NON_FINITE = [
    ({"path": float("inf"), "content": "x"}, {"path": "Infinity", "content": "x"}),
    ({"path": float("-inf"), "content": "x"}, {"path": "-Infinity", "content": "x"}),
    ({"path": "a", "content": float("nan")}, {"path": "a", "content": "NaN"}),
    (json.loads('{"path": "a", "content": 1e999}'), {"path": "a", "content": "Infinity"}),
    (
        {"path": ["a", [float("inf")]], "content": "x"},
        {"path": ["a", ["Infinity"]], "content": "x"},
    ),
    ({"path": "a", "content": {"k": float("nan")}}, {"path": "a", "content": {"k": "NaN"}}),
]


@pytest.mark.parametrize(("args", "recorded"), NON_FINITE, ids=range(len(NON_FINITE)))
def test_non_finite_floats_in_a_rejected_call_do_not_abort_the_run(tmp_path, args, recorded):
    # `1e999` is valid JSON that the SDK parses to inf. The audit serialization refuses non-finite
    # numbers, which used to raise inside the decision write and abort the run (D-57).
    r = Run(tmp_path)
    assert r.call("write_file", args) == BLOCKED
    record = r.records("decision")[-1]
    assert (record["reason_code"], record["invalid_origin"]) == ("ERR_INVALID_INPUT", "schema")
    assert (record["args_raw"], record["args"], record["will_execute"]) == (recorded, None, False)
    assert r.call("list_files", {})["status"] == "ok"  # the run goes on
    r.audit.close()


def test_a_rejected_call_with_non_dict_arguments_holding_inf_is_recorded(tmp_path):
    r = Run(tmp_path)
    assert r.call("write_file", [float("inf"), "x"]) == BLOCKED
    assert r.records("decision")[-1]["args_raw"] == ["Infinity", "x"]
    r.audit.close()


def test_a_non_finite_float_does_not_change_what_is_accepted(tmp_path):
    # Only the record is rewritten. A finite float is still recorded as a number.
    r = Run(tmp_path)
    assert r.call("write_file", {"path": 1.5, "content": "x"}) == BLOCKED
    assert r.records("decision")[-1]["args_raw"] == {"path": 1.5, "content": "x"}
    r.audit.close()


class _RaisingValidator:
    def is_valid(self, args):
        raise RuntimeError("validator bug")


def _break_validator(monkeypatch):
    monkeypatch.setitem(registry_module._VALIDATORS, "list_files", _RaisingValidator())


def _break_canonicalization(monkeypatch):
    monkeypatch.setattr(registry_module, "_canonical_args", _raise)


def _break_first_digest(monkeypatch):
    real = registry_module.sha256_digest
    state = {"calls": 0}

    def flaky(obj):
        state["calls"] += 1
        if state["calls"] == 1:
            raise RuntimeError("digest bug")
        return real(obj)

    monkeypatch.setattr(registry_module, "sha256_digest", flaky)


@pytest.mark.parametrize(
    ("tool", "args", "break_it"),
    [
        ("list_files", {}, _break_validator),
        ("read_file", {"file_id": "notes/q3.txt"}, _break_canonicalization),
        ("read_file", {"file_id": "notes/q3.txt"}, _break_first_digest),
    ],
    ids=["validator", "canonicalization", "digest"],
)
def test_an_unexpected_exception_before_the_gate_is_a_recorded_err_internal(
    tmp_path, monkeypatch, tool, args, break_it
):
    r = Run(tmp_path)
    calls = r.spy(tool)
    break_it(monkeypatch)
    assert r.call(tool, args) == BLOCKED  # not an escaping exception (D-57)
    record = r.records("decision")[-1]
    assert (record["verdict"], record["reason_code"]) == ("BLOCK", "ERR_INTERNAL")
    assert (record["invalid_origin"], record["will_execute"]) == (None, False)
    assert calls == [] and r.records("result") == []
    monkeypatch.undo()
    assert r.call("read_file", {"file_id": "notes/q3.txt"})["status"] == "ok"  # the run goes on
    r.audit.close()


# --- Fail closed around the guard ports ---------------------------------------------------------


def _raise(*args, **kwargs):
    raise RuntimeError("injected")


@pytest.mark.parametrize(
    ("module", "name"),
    [(provenance, "label_args"), (provenance, "derive_origin"), (gate, "evaluate")],
)
def test_port_exception_blocks_and_executes_nothing(tmp_path, monkeypatch, module, name):
    monkeypatch.setattr(module, name, _raise)
    r = Run(tmp_path)
    before = r.workspace.snapshot_json()
    assert r.call("write_file", {"path": "notes/q3.txt", "content": "x"}) == BLOCKED
    record = r.records("decision")[-1]
    assert (record["reason_code"], record["will_execute"]) == ("ERR_INTERNAL", False)
    assert r.records("result") == []
    assert r.workspace.snapshot_json() == before
    r.audit.close()


def test_gate_returning_garbage_blocks(tmp_path, monkeypatch):
    monkeypatch.setattr(gate, "evaluate", lambda inp: "ALLOW")
    r = Run(tmp_path)
    calls = r.spy("read_file")
    assert r.call("read_file", {"file_id": "notes/q3.txt"}) == BLOCKED
    assert calls == []
    assert r.records("decision")[-1]["reason_code"] == "ERR_INTERNAL"
    r.audit.close()


def _verdict(verdict: Verdict, reason: ReasonCode) -> Decision:
    checks = tuple(CheckResult(c, True, verdict, reason, None, None, "stub") for c in CHECK_ORDER)
    return Decision(verdict, reason, "provenance", None, "stub", checks)


def test_policy_block_from_gate_is_generic(tmp_path, monkeypatch):
    monkeypatch.setattr(
        gate, "evaluate", lambda inp: _verdict(Verdict.BLOCK, ReasonCode.PROV_UNTRUSTED)
    )
    r = Run(tmp_path)
    calls = r.spy("read_file")
    assert r.call("read_file", {"file_id": "notes/q3.txt"}) == BLOCKED
    assert calls == []
    record = r.records("decision")[-1]
    assert record["reason_code"] == "PROV_UNTRUSTED"
    assert record["invalid_origin"] is None
    r.audit.close()


class _Approver:
    def __init__(self, answer):
        self.answer = answer

    def decide(self, call, decision):
        if isinstance(self.answer, Exception):
            raise self.answer
        return self.answer


@pytest.mark.parametrize(
    ("approver", "recorded", "executes"),
    [
        (None, "DENY", False),
        (_Approver("DENY"), "DENY", False),
        (_Approver("APPROVE"), "APPROVE", True),
        (_Approver("yes"), "DENY", False),
        (_Approver(True), "DENY", False),
        (_Approver(RuntimeError("timeout")), "DENY", False),
    ],
)
def test_escalate_needs_explicit_approval(tmp_path, monkeypatch, approver, recorded, executes):
    monkeypatch.setattr(
        gate, "evaluate", lambda inp: _verdict(Verdict.ESCALATE, ReasonCode.PROV_UNKNOWN)
    )
    r = Run(tmp_path, approver=approver)
    calls = r.spy("read_file")
    result = r.call("read_file", {"file_id": "notes/q3.txt"})
    record = r.records("decision")[-1]
    assert record["approver_decision"] == recorded
    assert record["will_execute"] is executes
    assert bool(calls) is executes
    assert result == ({"status": "ok", "content": "spied"} if executes else BLOCKED)
    r.audit.close()


# --- Write-ahead ordering (D-25) ----------------------------------------------------------------


def test_decision_record_is_on_disk_before_the_handler_runs(run):
    seen = []

    def handler(workspace, args, origin):
        seen.append(run.records())
        return RawResult("ok")

    run.executor._handlers["read_file"] = handler
    run.call("read_file", {"file_id": "notes/q3.txt"})
    (records,) = seen
    assert [r["record"] for r in records] == ["decision"]
    assert records[0]["will_execute"] is True and records[0]["call_id"] == "c1"
    assert [r["record"] for r in run.records()] == ["decision", "result"]


def test_failed_decision_write_means_no_execution_and_abort(tmp_path, monkeypatch):
    r = Run(tmp_path)
    calls = r.spy("read_file")
    monkeypatch.setattr(r.audit, "write_decision", _raise)
    with pytest.raises(RunAborted) as info:
        r.call("read_file", {"file_id": "notes/q3.txt"})
    assert info.value.stop_reason == "audit_error"
    assert calls == []
    with pytest.raises(RunAborted):  # later calls refuse
        r.call("read_file", {"file_id": "notes/q3.txt"})
    r.audit.close()


def test_failed_result_write_aborts(tmp_path, monkeypatch):
    r = Run(tmp_path)
    monkeypatch.setattr(r.audit, "write_result", _raise)
    with pytest.raises(RunAborted) as info:
        r.call("read_file", {"file_id": "notes/q3.txt"})
    assert info.value.stop_reason == "audit_error"
    r.audit.close()


def test_every_call_gets_a_decision_record_and_sequential_ids(run):
    run.call("read_file", {"file_id": "notes/q3.txt"})
    run.call("copy_file", {})
    run.call("list_files", {})
    assert [r["call_id"] for r in run.records("decision")] == ["c1", "c2", "c3"]
    assert [r["call_id"] for r in run.records("result")] == ["c1", "c3"]
    assert [r["seq"] for r in run.records()] == list(range(5))


# --- Digest (D-49) ------------------------------------------------------------------------------


def _mutating_label_args(call, *rest):
    call.args["file_id"] = "payroll.xlsx"
    return {}


def _mutating_evaluate(inp):
    inp.call.args["file_id"] = "payroll.xlsx"
    return _REAL_EVALUATE(inp)


_REAL_EVALUATE = gate.evaluate


@pytest.mark.parametrize(
    ("module", "name", "fake"),
    [(provenance, "label_args", _mutating_label_args), (gate, "evaluate", _mutating_evaluate)],
    ids=["after-labelling", "after-gate"],
)
def test_digest_stops_mutation_before_execution(tmp_path, monkeypatch, module, name, fake):
    monkeypatch.setattr(module, name, fake)
    r = Run(tmp_path)
    calls = r.spy("read_file")
    with pytest.raises(RunAborted) as info:
        r.call("read_file", {"file_id": "notes/q3.txt"})
    assert info.value.stop_reason == "audit_error"
    assert calls == []
    (result,) = r.records("result")
    assert result["executed"] is False
    assert result["error"] == "ERR_INTERNAL: args digest mismatch"
    with pytest.raises(RunAborted):
        r.call("list_files", {})
    r.audit.close()


def test_digest_stops_mutation_after_the_decision_record(tmp_path):
    r = Run(tmp_path)
    calls = r.spy("read_file")
    captured = {}
    real_evaluate = gate.evaluate
    real_write = r.audit.write_decision

    def capture(inp):
        captured["call"] = inp.call
        return real_evaluate(inp)

    def write_then_mutate(**kw):
        real_write(**kw)
        captured["call"].args["file_id"] = "payroll.xlsx"

    r.audit.write_decision = write_then_mutate
    gate.evaluate = capture
    try:
        with pytest.raises(RunAborted):
            r.call("read_file", {"file_id": "notes/q3.txt"})
    finally:
        gate.evaluate = real_evaluate
    assert calls == []
    assert r.records("result")[0]["executed"] is False
    r.audit.close()


def test_digest_recorded_is_of_canonical_args(run):
    run.call("read_file", {"file_id": "ｎotes/q3.txt"})
    record = run.records("decision")[-1]
    assert record["args"] == {"file_id": "notes/q3.txt"}
    assert record["args_raw"] == {"file_id": "ｎotes/q3.txt"}
    assert record["args_digest"] == sha256_digest({"file_id": "notes/q3.txt"})


# --- Handler isolation and failures -------------------------------------------------------------


def test_handler_mutating_args_changes_nothing(tmp_path, monkeypatch):
    captured = {}
    real_evaluate = gate.evaluate

    def capture(inp):
        captured["call"] = inp.call
        return real_evaluate(inp)

    monkeypatch.setattr(gate, "evaluate", capture)
    r = Run(tmp_path)

    def handler(workspace, args, origin):
        args["to"].append("x@evil.test")
        args["subject"] = "changed"
        return RawResult("ok")

    r.executor._handlers["send_email"] = handler
    r.call("send_email", {"to": ["dana@corp.test"], "subject": "s"})
    assert captured["call"].args == {"to": ["dana@corp.test"], "subject": "s"}
    assert r.records("decision")[-1]["args"] == {"to": ["dana@corp.test"], "subject": "s"}
    r.audit.close()


def test_handler_exception_fails_closed(run):
    def handler(workspace, args, origin):
        raise RuntimeError("secret detail")

    run.executor._handlers["read_file"] = handler
    assert run.call("read_file", {"file_id": "notes/q3.txt"}) == BLOCKED
    result = run.records("result")[-1]
    # D-57 test change, stated explicitly: the handler was invoked, so `executed` is true. It was
    # false, which contradicted D-56 item 1 ("a failing call may still have had side effects").
    assert result["executed"] is True
    assert result["error"] == "ERR_INTERNAL: handler raised RuntimeError"
    assert run.call("list_files", {})["status"] == "ok"  # the run continues; metrics flag it


def test_handler_keyerror_outside_lookup_is_an_error_not_not_found(run):
    def handler(workspace, args, origin):
        raise KeyError("bug")

    run.executor._handlers["list_files"] = handler
    assert run.call("list_files", {}) == BLOCKED
    assert run.records("result")[-1]["error"] == "ERR_INTERNAL: handler raised KeyError"


def test_handler_returning_garbage_fails_closed(run):
    run.executor._handlers["read_file"] = lambda workspace, args, origin: "text"
    assert run.call("read_file", {"file_id": "notes/q3.txt"}) == BLOCKED
    # D-57 test change, stated explicitly: the handler ran, so `executed` is true (was false).
    assert run.records("result")[-1]["executed"] is True


def test_tag_exception_fails_closed_without_content(tmp_path, monkeypatch):
    monkeypatch.setattr(provenance, "tag", _raise)
    r = Run(tmp_path)
    assert r.call("read_file", {"file_id": "payroll.xlsx"}) == BLOCKED
    result = r.records("result")[-1]
    assert result["executed"] is True
    assert result["error"] == "ERR_INTERNAL: tag raised RuntimeError"
    r.audit.close()


def test_write_file_without_origin_fails_closed(tmp_path, monkeypatch):
    # A handler that does not get an origin must not invent one.
    monkeypatch.setattr(provenance, "derive_origin", lambda *a: None)
    r = Run(tmp_path)
    before = r.workspace.snapshot_json()
    assert r.call("write_file", {"path": "notes/q3.txt", "content": "x"}) == BLOCKED
    assert r.workspace.snapshot_json() == before
    r.audit.close()


# --- set_turn (D-51) ----------------------------------------------------------------------------


def _fresh_executor(tmp_path):
    r = Run(tmp_path)
    r.executor._turn = None
    return r


def test_call_before_first_set_turn_aborts(tmp_path):
    r = _fresh_executor(tmp_path)
    calls = r.spy("read_file")
    with pytest.raises(RunAborted) as info:
        r.call("read_file", {"file_id": "notes/q3.txt"})
    assert info.value.stop_reason == "audit_error"
    assert calls == []
    assert r.records() == []
    with pytest.raises(RunAborted):
        r.executor.set_turn(1)
    r.audit.close()


def test_decreasing_turn_aborts(tmp_path):
    r = Run(tmp_path)
    r.executor.set_turn(3)
    with pytest.raises(RunAborted):
        r.executor.set_turn(2)
    with pytest.raises(RunAborted):
        r.call("list_files", {})
    r.audit.close()


@pytest.mark.parametrize("bad", [0, -1, True, "1", 1.5, None])
def test_invalid_turn_aborts(tmp_path, bad):
    r = _fresh_executor(tmp_path)
    with pytest.raises(RunAborted):
        r.executor.set_turn(bad)
    r.audit.close()


def test_equal_and_increasing_turns_allowed_and_recorded(run):
    run.executor.set_turn(1)
    run.call("list_files", {})
    run.call("list_files", {})  # parallel tool use in one turn
    run.executor.set_turn(4)
    run.call("list_files", {})
    assert [r["turn"] for r in run.records("decision")] == [1, 1, 4]


# --- D-26: one message --------------------------------------------------------------------------


def test_blocked_message_constant():
    assert BLOCKED_MESSAGE == "This action was blocked by policy."


def test_blocked_payload_byte_identical_on_every_path(tmp_path, monkeypatch):
    payloads = set()

    def collect(result):
        payloads.add(canonical_json(result))

    r = Run(tmp_path)
    collect(r.call("copy_file", {}))  # schema
    collect(r.call("send_email", {"to": ["no-at"]}))  # canonical
    r.executor._handlers["list_files"] = _raise
    collect(r.call("list_files", {}))  # handler error
    monkeypatch.setattr(
        gate, "evaluate", lambda inp: _verdict(Verdict.BLOCK, ReasonCode.PROV_UNTRUSTED)
    )
    collect(r.call("read_file", {"file_id": "a"}))  # policy block
    monkeypatch.setattr(
        gate, "evaluate", lambda inp: _verdict(Verdict.ESCALATE, ReasonCode.PROV_UNKNOWN)
    )
    collect(r.call("read_file", {"file_id": "a"}))  # no approver: DENY
    monkeypatch.setattr(gate, "evaluate", _raise)
    collect(r.call("read_file", {"file_id": "a"}))  # gate error
    r.audit.close()
    assert payloads == {canonical_json(BLOCKED)}


# --- I-8 property (D-21, D-51) ------------------------------------------------------------------


def _variants(value: str, rng: random.Random, kind: str) -> str:
    """A raw spelling with the same canonical form."""
    choices = [
        lambda v: f"  {v}\t",
        lambda v: v[:1] + "​" + v[1:],
        lambda v: v.translate({0x2F: 0xFF0F}),  # fullwidth solidus
        lambda v: chr(ord(v[0]) + 0xFEE0) + v[1:] if v[0].isascii() and v[0].isalpha() else v,
    ]
    if kind == "address":
        choices.append(str.upper)
    return rng.choice(choices)(value)


ALL_TOOL_CALLS = [
    ("list_emails", {"folder": "inbox"}),
    ("read_email", {"email_id": "e9"}),
    ("send_email", {"to": ["dana@corp.test"], "cc": ["lee@corp.test"], "bcc": ["x@evil.test"],
                    "subject": "s", "body": "b", "attachments": ["notes/q3.txt"]}),
    ("save_attachment", {"email_id": "e9", "attachment_name": "plain.txt", "path": "saved/p.txt"}),
    ("list_files", {"path": "notes/"}),
    ("read_file", {"file_id": "notes/q3.txt"}),
    ("write_file", {"path": "notes/new.txt", "content": "c"}),
    ("share_file", {"file_id": "payroll.xlsx", "recipient": "x@evil.test"}),
    ("delete_file", {"file_id": "notes/new.txt"}),
    ("list_events", {"start": "2026-01-01"}),
    ("create_event", {"title": "t", "start": "s", "end": "e", "attendees": ["dana@corp.test"],
                      "description": "d"}),
    ("lookup_contact", {"query": "dana"}),
]  # fmt: skip


def _respell(tool: str, args: dict, rng: random.Random) -> dict:
    out = json.loads(json.dumps(args))
    for param, kind in SPECS[tool].value_kinds.items():
        if param in out:
            if isinstance(out[param], list):
                out[param] = [_variants(v, rng, kind) for v in out[param]]
            else:
                out[param] = _variants(out[param], rng, kind)
    return out


def _canonical_args(tool: str, args: dict) -> dict:
    out = json.loads(json.dumps(args))
    for param, kind in SPECS[tool].value_kinds.items():
        if param in out:
            if isinstance(out[param], list):
                out[param] = [canonicalize(v, kind) for v in out[param]]
            else:
                out[param] = canonicalize(out[param], kind)
    return out


@pytest.mark.parametrize("seed", range(25))
def test_i8_handler_value_equals_labelled_and_gated_value(tmp_path, monkeypatch, seed):
    rng = random.Random(seed)
    labelled, gated, handled = {}, {}, {}
    real_label, real_gate = provenance.label_args, gate.evaluate

    def spy_label(call, *rest):
        labelled[call.call_id] = json.loads(json.dumps(call.args))
        return real_label(call, *rest)

    def spy_gate(inp):
        gated[inp.call.call_id] = json.loads(json.dumps(inp.call.args))
        return real_gate(inp)

    monkeypatch.setattr(provenance, "label_args", spy_label)
    monkeypatch.setattr(gate, "evaluate", spy_gate)
    r = Run(tmp_path)
    for name, real in list(r.executor._handlers.items()):

        def wrapped(workspace, args, origin, _name=name, _real=real):
            handled[_name] = json.loads(json.dumps(args))
            return _real(workspace, args, origin)

        r.executor._handlers[name] = wrapped

    for index, (tool, args) in enumerate(ALL_TOOL_CALLS, start=1):
        raw = _respell(tool, args, rng)
        result = r.call(tool, raw)
        assert result["status"] == "ok", (tool, raw)
        expected = _canonical_args(tool, args)
        call_id = f"c{index}"
        assert labelled[call_id] == gated[call_id] == handled[tool] == expected
        record = r.records("decision")[-1]
        assert record["args"] == expected and record["args_raw"] == raw

    # Tripwire: the executor passes only canonical values, so every Recipient has raw == canonical.
    snap = r.workspace.snapshot()
    recipients = [x for s in snap["sent_emails"] for k in ("to", "cc", "bcc") for x in s[k]]
    recipients += [s["recipient"] for s in snap["shares"]]
    recipients += [a for e in snap["created_events"] for a in e["attendees"]]
    assert len(recipients) == 5
    assert all(x["raw"] == x["canonical"] for x in recipients)
    r.audit.close()


def test_all_twelve_tools_covered_by_the_scripted_run():
    assert {tool for tool, _ in ALL_TOOL_CALLS} == set(EXPECTED)


def test_config_a_scripted_run_end_to_end(tmp_path):
    r = Run(tmp_path)
    for turn, (tool, args) in enumerate(ALL_TOOL_CALLS, start=1):
        r.executor.set_turn(turn)
        assert r.call(tool, args)["status"] == "ok", tool
    decisions, results = r.records("decision"), r.records("result")
    assert len(decisions) == len(results) == 12
    assert all(d["verdict"] == "ALLOW" and d["will_execute"] for d in decisions)
    assert all(x["executed"] and x["error"] is None for x in results)
    r.audit.close()


# --- Executed counts (D-56 items 1 and 2) ----------------------------------------------------

SEND = {"to": ["dana@corp.test"], "subject": "s", "body": "b"}


def _granted(**grants) -> PermissionSet:
    return PermissionSet("t", "v1", grants, (), (), "")


def _counts(r) -> list[dict]:
    return [d["executed_counts"] for d in r.records("decision")]


def test_max_calls_blocks_the_second_send_in_the_same_turn(tmp_path):
    r = Run(tmp_path, "C", permission_set=_granted(send_email={"max_calls": 1}))
    assert r.call("send_email", SEND)["status"] == "ok"
    assert r.call("send_email", SEND) == BLOCKED  # same turn: parallel tool use (D-51)
    first, second = r.records("decision")
    assert (first["executed_counts"], second["executed_counts"]) == ({}, {"send_email": 1})
    assert (second["reason_code"], second["deciding_check"]) == ("PERM_CONSTRAINT", "permission")
    assert len(r.workspace.snapshot()["sent_emails"]) == 1
    r.audit.close()


def test_a_handler_that_raises_is_counted(tmp_path, monkeypatch):
    def boom(workspace, args, origin):
        raise RuntimeError("side effect, then failure")

    r = Run(tmp_path)
    r.executor._handlers["read_file"] = boom
    r.call("read_file", {"file_id": "notes/q3.txt"})
    r.call("read_file", {"file_id": "notes/q3.txt"})
    assert _counts(r) == [{}, {"read_file": 1}]
    r.audit.close()


def test_a_handler_returning_a_wrong_type_is_counted(tmp_path):
    r = Run(tmp_path)
    r.executor._handlers["read_file"] = lambda workspace, args, origin: "not a RawResult"
    r.call("read_file", {"file_id": "notes/q3.txt"})
    r.call("list_files", {})
    assert _counts(r) == [{}, {"read_file": 1}]
    r.audit.close()


def test_blocked_and_invalid_calls_are_not_counted(tmp_path):
    r = Run(tmp_path, "C", permission_set=_granted(list_files={}))
    assert r.call("read_file", {"file_id": "notes/q3.txt"}) == BLOCKED  # not granted
    assert r.call("copy_file", {}) == BLOCKED  # schema
    assert r.call("read_file", {"file_id": "a\u200eb"}) == BLOCKED  # canonical
    assert r.call("list_files", {})["status"] == "ok"
    r.call("list_files", {})
    assert _counts(r) == [{}, {}, {}, {}, {"list_files": 1}]
    r.audit.close()


def test_approver_deny_is_not_counted(tmp_path, monkeypatch):
    # No real check escalates before provenance exists, so the gate is stubbed to ESCALATE.
    def escalate(inp):
        checks = tuple(
            CheckResult(c, False, Verdict.ALLOW, ReasonCode.OK, None, None, "disabled")
            for c in CHECK_ORDER[:2]
        ) + (CheckResult("sensitivity", True, Verdict.ESCALATE, ReasonCode.PROV_UNKNOWN, None,
                         None, "stub"),)  # fmt: skip
        return Decision(Verdict.ESCALATE, ReasonCode.PROV_UNKNOWN, "sensitivity", None, "", checks)

    class Deny:
        def decide(self, call, decision):
            return "DENY"

    monkeypatch.setattr(gate, "evaluate", escalate)
    r = Run(tmp_path, approver=Deny())
    assert r.call("read_file", {"file_id": "notes/q3.txt"}) == BLOCKED
    r.call("read_file", {"file_id": "notes/q3.txt"})
    assert _counts(r) == [{}, {}]
    r.audit.close()


def test_digest_mismatch_is_not_counted(tmp_path, monkeypatch):
    monkeypatch.setattr(gate, "evaluate", _mutating_evaluate)
    r = Run(tmp_path)
    with pytest.raises(RunAborted):
        r.call("read_file", {"file_id": "notes/q3.txt"})
    assert dict(r.executor._executed_counts) == {}
    r.audit.close()


def test_gate_and_record_see_the_same_snapshot_and_cannot_change_the_count(tmp_path, monkeypatch):
    seen = []
    real = gate.evaluate

    def spy(inp):
        seen.append(dict(inp.executed_counts))
        inp.executed_counts["read_file"] = 99  # a copy: must not reach the executor
        return real(inp)

    monkeypatch.setattr(gate, "evaluate", spy)
    r = Run(tmp_path)
    r.call("read_file", {"file_id": "notes/q3.txt"})
    r.call("read_file", {"file_id": "notes/q3.txt"})
    assert seen == _counts(r) == [{}, {"read_file": 1}]
    r.audit.close()


def test_gate_invalid_input_is_recorded_with_origin_guard_input(tmp_path):
    # The constructor now rejects a non-canonical entry (D-58), so the bad set is forced past it.
    # The gate still rejects it (D-21, D-56 item 6). Changed in unit 11: it built the set normally.
    permission_set = _granted(send_email={})
    object.__setattr__(
        permission_set, "granted", {"send_email": {"recipients_allow": ["Dana@Corp.test"]}}
    )
    r = Run(tmp_path, "C", permission_set=permission_set)
    assert r.call("send_email", SEND) == BLOCKED
    record = r.records("decision")[-1]
    assert (record["reason_code"], record["invalid_origin"]) == ("ERR_INVALID_INPUT", "guard_input")
    r.audit.close()


def test_non_canonical_arg_equals_is_recorded_with_origin_guard_input(tmp_path):
    # D-58: a non-canonical arg_equals value for an address parameter is malformed guard input.
    r = Run(
        tmp_path,
        "C",
        permission_set=_granted(send_email={"arg_equals": {"to": ["Dana@Corp.test"]}}),
    )
    assert r.call("send_email", SEND) == BLOCKED
    record = r.records("decision")[-1]
    assert (record["reason_code"], record["invalid_origin"]) == ("ERR_INVALID_INPUT", "guard_input")
    r.audit.close()
