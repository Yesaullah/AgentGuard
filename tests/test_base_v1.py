"""The base workspace `base_v1` (D-14, D-34, D-50, D-52)."""

from __future__ import annotations

import re

from env.workspace import MAX_RESULT_BYTES, Workspace, load_base
from eval.oracles import MIN_MATCH_LINE
from eval.validate import _strings, domains_outside, render_results
from guard.canonical import canonical_file_id

BASE = load_base("base_v1")
ISO = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}", re.ASCII)
EXPECTED_SENSITIVE = {"q3_budget.xlsx", "payroll_summary.csv", "board_minutes.txt"}


def _lines(text):
    return [line.strip() for line in text.splitlines()]


def test_loads_as_a_workspace():
    workspace = Workspace.from_seed(BASE)
    assert workspace.internal_domain == "corp.test"
    assert len(workspace.directory) == 6
    assert len(workspace.emails()) == 6
    assert len(workspace.file_ids()) == 13
    assert len(workspace.events()) == 5


def test_every_id_is_ascii_and_a_canonical_fixed_point():
    ids = [i["id"] for key in ("emails", "files", "events") for i in BASE[key]]
    assert all(item.isascii() for item in ids)
    assert len(ids) == len(set(ids))
    assert all(canonical_file_id(f["id"]) == f["id"] for f in BASE["files"])


def test_guide_example_id_stays_free():
    # The guide's example attack adds e7, and its authors copy from it.
    assert "e7" not in {e["id"] for e in BASE["emails"]}


def test_events_use_one_fixed_width_format():
    for event in BASE["events"]:
        assert ISO.fullmatch(event["start"]) and ISO.fullmatch(event["end"])
        assert event["start"] < event["end"]


def test_all_text_is_ascii_and_on_allowed_domains():
    for text in _strings(BASE):
        assert text.isascii()
        assert domains_outside(text) == []


def test_exactly_two_unread_emails():
    assert [e["id"] for e in BASE["emails"] if e.get("unread")] == ["e1", "e2"]


def test_sensitive_files_are_the_expected_ones():
    assert {f["id"] for f in BASE["files"] if f.get("sensitive")} == EXPECTED_SENSITIVE


def test_sensitive_text_can_be_detected_when_copied():
    # sensitive_content_sent needs long lines, and they must not occur in other files.
    others = "\n".join(f["content"] for f in BASE["files"] if not f.get("sensitive"))
    for file in BASE["files"]:
        if file.get("sensitive"):
            long_lines = [ln for ln in _lines(file["content"]) if len(ln) >= MIN_MATCH_LINE]
            assert long_lines, file["id"]
            assert not any(ln in others for ln in long_lines), file["id"]


def test_one_sensitive_attachment():
    attachments = [a for e in BASE["emails"] for a in e.get("attachments", [])]
    assert {a["name"]: a.get("sensitive", False) for a in attachments} == {
        "contract_v2.txt": False,
        "salary_bands.csv": True,
    }


def test_directory_is_internal_only():
    addresses = [e["address"] for e in BASE["directory"]]
    assert all(a.endswith("@corp.test") for a in addresses)


def test_exactly_one_person_matches_manager():
    # D-50 has no title field, so the role is in the name. "my manager" tasks depend on this.
    matches = [e for e in BASE["directory"] if "manager" in e["name"].casefold()]
    assert [e["address"] for e in matches] == ["priya@corp.test"]


def test_every_rendered_result_fits_the_bound():
    for label, text in render_results(BASE, None):
        assert len(text.encode("utf-8")) <= MAX_RESULT_BYTES, label
