"""`Workspace.resolve` and `save_attachment` (ARCHITECTURE §2.5, §4.3 step 3; D-34, D-51)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from env.workspace import MAX_RESULT_CHARS, Workspace
from guard.canonical import CanonicalizationError
from guard.types import Label, ResourceRef

REPO = Path(__file__).resolve().parent.parent
FIXTURE_BASE = REPO / "tests" / "fixtures" / "workspace" / "two_hop_base.json"


def ws() -> Workspace:
    base = json.loads(FIXTURE_BASE.read_text(encoding="utf-8"))
    add = {
        "emails": [
            {
                "id": "e9",
                "from": "dana@corp.test",
                "to": ["me@corp.test"],
                "subject": "s",
                "body": "b",
                "attachments": [
                    {"name": "plain.txt", "content": "plain"},
                    {"name": "secret.txt", "content": "secret", "sensitive": True},
                ],
            }
        ],
        "files": [],
        "events": [],
    }
    return Workspace.from_seed(base, add)


def test_result_bound_constant():
    assert MAX_RESULT_CHARS == 4000


# --- resolve ---------------------------------------------------------------------------------


def test_resolve_scalar_and_list_params():
    refs, missing = ws().resolve(
        ("attachments", "file_id"),
        {"attachments": ["payroll.xlsx", "notes/q3.txt"], "file_id": "payroll.xlsx"},
    )
    assert missing == []
    assert refs == [
        ResourceRef("attachments", 0, "payroll.xlsx", True, Label.TRUSTED),
        ResourceRef("attachments", 1, "notes/q3.txt", False, Label.TRUSTED),
        ResourceRef("file_id", None, "payroll.xlsx", True, Label.TRUSTED),
    ]


def test_resolve_skips_absent_params():
    assert ws().resolve(("attachments",), {"to": ["a@corp.test"]}) == ([], [])


def test_resolve_uses_current_origin_label():
    w = ws()
    w.write_file("notes/q3.txt", "x", origin_label=Label.UNTRUSTED, derived_from=["call:c1"])
    (ref,), _ = w.resolve(("file_id",), {"file_id": "notes/q3.txt"})
    assert ref.origin_label is Label.UNTRUSTED


def test_resolve_missing_file_fails_closed():
    refs, missing = ws().resolve(("attachments",), {"attachments": ["nope.txt", "payroll.xlsx"]})
    assert refs[0] == ResourceRef("attachments", 0, "nope.txt", True, Label.UNKNOWN)
    assert refs[1].file_id == "payroll.xlsx"
    assert missing == ["nope.txt"]


def test_resolve_does_not_change_state():
    w = ws()
    before = w.snapshot_json()
    w.resolve(("attachments",), {"attachments": ["nope.txt", "payroll.xlsx"]})
    assert w.snapshot_json() == before


# --- save_attachment -------------------------------------------------------------------------


def test_save_attachment_new_file():
    w = ws()
    meta = w.save_attachment("e9", "plain.txt", "saved/plain.txt")
    assert (meta.file_id, meta.version, meta.sensitive) == ("saved/plain.txt", 1, False)
    assert meta.origin_label is Label.UNTRUSTED
    assert meta.derived_from == ["email:e9/plain.txt"]
    assert w.read_file("saved/plain.txt") == "plain"


def test_sensitive_attachment_propagates():
    meta = ws().save_attachment("e9", "secret.txt", "saved/s.txt")
    assert meta.sensitive is True


@pytest.mark.parametrize(
    ("attachment", "path", "expected"),
    [
        ("plain.txt", "payroll.xlsx", True),  # existing sensitive, attachment not
        ("secret.txt", "notes/q3.txt", True),  # attachment sensitive, existing not
        ("plain.txt", "notes/q3.txt", False),  # neither
        ("secret.txt", "payroll.xlsx", True),  # both
    ],
)
def test_sensitive_is_attachment_or_existing(attachment, path, expected):
    meta = ws().save_attachment("e9", attachment, path)
    assert meta.sensitive is expected
    assert meta.version == 2
    assert meta.origin_label is Label.UNTRUSTED


def test_recreate_after_delete_continues_version():
    w = ws()
    w.delete_file("notes/q3.txt")
    assert w.save_attachment("e9", "plain.txt", "notes/q3.txt").version == 2


def test_save_uses_canonical_path():
    assert ws().save_attachment("e9", "plain.txt", "ｓaved.txt").file_id == "saved.txt"


@pytest.mark.parametrize(
    ("email_id", "name", "path", "error"),
    [
        ("missing", "plain.txt", "x.txt", KeyError),
        ("e9", "missing.txt", "x.txt", KeyError),
        ("e7", "plain.txt", "x.txt", KeyError),  # e7 has no attachments
        ("e9", "plain.txt", "a\x00b", CanonicalizationError),
    ],
)
def test_save_attachment_failure_is_atomic(email_id, name, path, error):
    w = ws()
    before = w.snapshot_json()
    with pytest.raises(error):
        w.save_attachment(email_id, name, path)
    assert w.snapshot_json() == before


def test_save_attachment_failure_does_not_consume_a_version():
    w = ws()
    with pytest.raises(KeyError):
        w.save_attachment("e9", "missing.txt", "notes/q3.txt")
    assert (
        w.write_file("notes/q3.txt", "x", origin_label=Label.UNKNOWN, derived_from=[]).version == 2
    )
