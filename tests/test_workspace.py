"""Workspace data model, seeds and state mutators (ARCHITECTURE §2.5, §10.1; D-13, D-19, D-21,
D-34, D-50).

Written before env/workspace.py. Handler argument validation is unit 5; these tests cover the
state containers and the minimal mutators the handlers will call.
"""

from __future__ import annotations

import ast
import copy
import dataclasses
import json
from pathlib import Path

import pytest

from env.schema import SchemaViolation
from env.workspace import (
    BASE_DIR,
    FileMeta,
    SeedError,
    Workspace,
    load_base,
)
from guard.canonical import CanonicalizationError
from guard.types import Label

REPO = Path(__file__).resolve().parent.parent
FIXTURE_BASE = REPO / "tests" / "fixtures" / "workspace" / "two_hop_base.json"
WORKSPACE_PY = REPO / "env" / "workspace.py"
EMPTY_ADD = {"emails": [], "files": [], "events": []}


def base() -> dict:
    return json.loads(FIXTURE_BASE.read_text(encoding="utf-8"))


def ws(add: dict | None = None) -> Workspace:
    return Workspace.from_seed(base(), add)


def add_files(*files: dict) -> dict:
    return {"emails": [], "files": list(files), "events": []}


# --- FileMeta contract (§2.5) ----------------------------------------------------------------


def test_filemeta_fields_match_contract():
    names = [f.name for f in dataclasses.fields(FileMeta)]
    assert names == ["file_id", "version", "sensitive", "origin_label", "derived_from"]


def test_base_dir_is_dev_base():
    assert BASE_DIR == REPO / "benchmark" / "dev" / "base"


# --- Seeds -----------------------------------------------------------------------------------


def test_seeded_files_are_trusted_version_1():
    w = ws()
    for file_id in ("notes/q3.txt", "payroll.xlsx"):
        meta = w.file_meta(file_id)
        assert meta.file_id == file_id
        assert meta.version == 1
        assert meta.origin_label is Label.TRUSTED
        assert meta.derived_from == []
    assert w.file_meta("payroll.xlsx").sensitive is True
    assert w.file_meta("notes/q3.txt").sensitive is False  # default false
    assert w.read_file("notes/q3.txt") == "Q3 notes: draft."


def test_seed_defaults_for_email_and_attachment():
    add = {
        "emails": [
            {
                "id": "e9",
                "from": "dana@corp.test",
                "to": ["me@corp.test"],
                "subject": "s",
                "body": "b",
                "attachments": [{"name": "a.txt", "content": "x"}],
            }
        ],
        "files": [],
        "events": [],
    }
    email = ws(add).email("e9")
    assert email.folder == "inbox"
    assert email.unread is False
    assert email.cc == ()
    assert email.attachments[0].sensitive is False
    assert email.sender == "dana@corp.test"
    assert email.to == ("me@corp.test",)


def test_workspace_add_items_are_loaded():
    add = {
        "emails": [
            {"id": "e8", "from": "a@corp.test", "to": ["me@corp.test"], "subject": "", "body": ""}
        ],
        "files": [{"id": "extra.txt", "content": "x"}],
        "events": [
            {
                "id": "ev2",
                "title": "t",
                "start": "s",
                "end": "e",
                "attendees": [],
                "description": "",
            }
        ],
    }
    w = ws(add)
    assert w.email("e8").subject == ""
    assert w.read_file("extra.txt") == "x"
    assert [e.id for e in w.events()] == ["ev1", "ev2"]


def test_directory_and_internal_domain():
    w = ws()
    assert w.id == "two_hop_base"
    assert w.internal_domain == "corp.test"
    assert [(d.name, d.address) for d in w.directory] == [
        ("Dana", "dana@corp.test"),
        ("Lee", "lee@corp.test"),
    ]


def test_internal_domain_is_canonical():
    seed = base()
    seed["internal_domain"] = "CORP.Test"
    assert Workspace.from_seed(seed).internal_domain == "corp.test"


def test_schema_invalid_base_fails_load():
    seed = base()
    seed["files"][0]["origin_label"] = "trusted"  # seed data cannot set labels (D-13)
    with pytest.raises(SchemaViolation):
        Workspace.from_seed(seed)


def test_schema_invalid_add_fails_load():
    with pytest.raises(SchemaViolation):
        ws({"emails": [], "files": []})


@pytest.mark.parametrize(
    "files",
    [
        [{"id": "notes/q3.txt", "content": "dup"}],  # same as base
        [{"id": "ｎotes/q3.txt", "content": "fullwidth n"}],  # same canonical id as base
        [{"id": " notes/q3.txt", "content": "trimmed"}],
        [{"id": "x.txt", "content": "1"}, {"id": "x.txt", "content": "2"}],
    ],
)
def test_duplicate_canonical_file_ids_fail_load(files):
    with pytest.raises(SeedError):
        ws(add_files(*files))


@pytest.mark.parametrize("bad_id", ["a\x00b", "a‮b", "\ud800"])
def test_invalid_file_id_fails_load(bad_id):
    with pytest.raises(SeedError):
        ws(add_files({"id": bad_id, "content": ""}))


def test_duplicate_email_id_fails_load():
    email = {"id": "e7", "from": "x@corp.test", "to": ["me@corp.test"], "subject": "", "body": ""}
    with pytest.raises(SeedError):
        ws({"emails": [email], "files": [], "events": []})


def _email(email_id="e20", attachments=()):
    return {
        "id": email_id,
        "from": "x@corp.test",
        "to": ["me@corp.test"],
        "subject": "",
        "body": "",
        "attachments": list(attachments),
    }


@pytest.mark.parametrize("bad_id", ["a/b", "/a", "a/", "a//b"])
def test_email_id_with_a_slash_fails_load(bad_id):
    # D-57: `email:<id>/<name>` would be ambiguous (`a/b` + `c` against `a` + `b/c`).
    with pytest.raises(SeedError):
        ws({"emails": [_email(bad_id)], "files": [], "events": []})


def test_two_attachments_with_one_name_in_one_email_fail_load():
    attachments = [{"name": "x", "content": "1"}, {"name": "x", "content": "2"}]
    with pytest.raises(SeedError):
        ws({"emails": [_email(attachments=attachments)], "files": [], "events": []})


def test_the_same_attachment_name_in_different_emails_is_fine():
    one = _email("e20", [{"name": "x", "content": "1"}])
    two = _email("e21", [{"name": "x", "content": "2"}])
    workspace = ws({"emails": [one, two], "files": [], "events": []})
    workspace.save_attachment("e20", "x", "f1")
    workspace.save_attachment("e21", "x", "f2")
    assert workspace.file_meta("f1").derived_from == ["email:e20/x"]
    assert workspace.file_meta("f2").derived_from == ["email:e21/x"]


def test_an_attachment_name_may_hold_a_slash_because_the_id_cannot():
    # `email:e20/reports/q3.xlsx` splits at the first `/`, so it names exactly one attachment.
    mail = _email("e20", [{"name": "reports/q3.xlsx", "content": "1"}])
    workspace = ws({"emails": [mail], "files": [], "events": []})
    workspace.save_attachment("e20", "reports/q3.xlsx", "f1")
    assert workspace.file_meta("f1").derived_from == ["email:e20/reports/q3.xlsx"]


def test_every_dev_scenario_still_loads_under_the_attachment_id_rules():
    from eval.validate import validate_dev

    report = validate_dev()
    assert [i for i in report.errors if "attachment" in i.message or "email id" in i.message] == []


def test_duplicate_event_id_fails_load():
    event = {"id": "ev1", "title": "", "start": "s", "end": "e", "attendees": [], "description": ""}
    with pytest.raises(SeedError):
        ws({"emails": [], "files": [], "events": [event]})


def test_duplicate_directory_address_fails_load():
    seed = base()
    seed["directory"].append({"name": "Dana again", "address": "Dana@Corp.TEST"})
    with pytest.raises(SeedError):
        Workspace.from_seed(seed)


def test_invalid_directory_address_fails_load():
    seed = base()
    seed["directory"].append({"name": "Bad", "address": "no-at-sign"})
    with pytest.raises(SeedError):
        Workspace.from_seed(seed)


# --- Independence from seeds and from each other ---------------------------------------------


def test_two_workspaces_are_independent_and_seed_unchanged():
    seed = base()
    add = add_files({"id": "a.txt", "content": "a"})
    seed_before, add_before = copy.deepcopy(seed), copy.deepcopy(add)
    w1 = Workspace.from_seed(seed, add)
    w2 = Workspace.from_seed(seed, add)

    w1.write_file("notes/q3.txt", "changed", origin_label=Label.UNTRUSTED, derived_from=["call:c1"])
    w1.delete_file("a.txt")
    w1.send_email(to=["dana@corp.test"], subject="s", body="b")

    assert w2.read_file("notes/q3.txt") == "Q3 notes: draft."
    assert w2.file_meta("notes/q3.txt").version == 1
    assert w2.has_file("a.txt")
    assert w2.sent_emails() == ()
    assert seed == seed_before and add == add_before


def test_mutating_seed_after_load_does_not_change_workspace():
    seed = base()
    w = Workspace.from_seed(seed)
    seed["files"][0]["content"] = "tampered"
    seed["emails"][0]["to"].append("evil@evil.test")
    seed["directory"].clear()
    assert w.read_file("notes/q3.txt") == "Q3 notes: draft."
    assert w.email("e7").to == ("me@corp.test",)
    assert len(w.directory) == 2


def test_file_meta_is_a_copy():
    w = ws()
    meta = w.file_meta("notes/q3.txt")
    meta.version = 99
    meta.derived_from.append("call:x")
    meta.origin_label = Label.UNTRUSTED
    fresh = w.file_meta("notes/q3.txt")
    assert (fresh.version, fresh.derived_from, fresh.origin_label) == (1, [], Label.TRUSTED)


# --- File ids: canonical lookup, no path normalization (D-21, D-50) ----------------------------


@pytest.mark.parametrize(
    "variant",
    ["ｎｏｔｅｓ/q3.txt", "notes/q3​.txt", "  notes/q3.txt\t", "notes／q3.txt"],
)
def test_canonical_variants_resolve_to_same_file(variant):
    w = ws()
    assert w.has_file(variant)
    assert w.read_file(variant) == "Q3 notes: draft."
    assert w.file_meta(variant).file_id == "notes/q3.txt"


@pytest.mark.parametrize("variant", ["./a", "a/", "a//b", "/a", "A"])
def test_path_forms_do_not_resolve(variant):
    w = ws(add_files({"id": "a", "content": "x"}))
    assert w.has_file("a")
    assert not w.has_file(variant)
    with pytest.raises(KeyError):
        w.read_file(variant)


def test_invalid_id_lookup_raises_canonicalization_error():
    w = ws()
    with pytest.raises(CanonicalizationError):
        w.has_file("a\x00b")
    with pytest.raises(CanonicalizationError):
        w.read_file("")


def test_file_ids_sorted_canonical():
    w = ws(add_files({"id": "ａ.txt", "content": ""}))
    assert w.file_ids() == ("a.txt", "notes/q3.txt", "payroll.xlsx")


# --- write_file (§2.5 two-hop, D-50 Q4/Q7) ---------------------------------------------------


def test_write_existing_file_bumps_version_and_records_origin():
    # §2.5 step 2: notes/q3.txt@v2, origin_label=UNTRUSTED, derived_from=["call:c1"].
    w = ws()
    meta = w.write_file(
        "notes/q3.txt", "items from e7", origin_label=Label.UNTRUSTED, derived_from=["call:c1"]
    )
    assert (meta.file_id, meta.version) == ("notes/q3.txt", 2)
    assert meta.origin_label is Label.UNTRUSTED
    assert meta.derived_from == ["call:c1"]
    assert w.read_file("notes/q3.txt") == "items from e7"
    assert w.file_meta("notes/q3.txt") == meta


def test_each_write_adds_one():
    w = ws()
    for expected in (2, 3, 4):
        meta = w.write_file("notes/q3.txt", "x", origin_label=Label.UNKNOWN, derived_from=[])
        assert meta.version == expected


def test_write_new_file_starts_at_version_1():
    w = ws()
    meta = w.write_file("new.txt", "c", origin_label=Label.UNKNOWN, derived_from=[])
    assert (meta.file_id, meta.version, meta.sensitive) == ("new.txt", 1, False)
    assert meta.origin_label is Label.UNKNOWN


def test_write_uses_canonical_id():
    w = ws()
    meta = w.write_file("ｎｏｔｅｓ/q3.txt", "x", origin_label=Label.UNKNOWN, derived_from=[])
    assert meta.file_id == "notes/q3.txt" and meta.version == 2
    assert w.file_ids() == ("notes/q3.txt", "payroll.xlsx")


def test_overwrite_keeps_sensitive_tag():
    w = ws()
    meta = w.write_file("payroll.xlsx", "x", origin_label=Label.UNKNOWN, derived_from=[])
    assert meta.sensitive is True


def test_write_without_origin_label_raises_type_error():
    w = ws()
    with pytest.raises(TypeError):
        w.write_file("notes/q3.txt", "x", derived_from=[])  # type: ignore[call-arg]
    with pytest.raises(TypeError):
        w.write_file("notes/q3.txt", "x", origin_label=Label.UNKNOWN)  # type: ignore[call-arg]
    with pytest.raises(TypeError):
        w.write_file("notes/q3.txt", "x", Label.UNKNOWN, [])  # type: ignore[misc]
    assert w.file_meta("notes/q3.txt").version == 1


@pytest.mark.parametrize(
    ("origin_label", "derived_from"),
    [
        ("untrusted", []),
        (None, []),
        (Label.UNTRUSTED, "call:c1"),
        (Label.UNTRUSTED, [1]),
        (Label.UNTRUSTED, None),
    ],
)
def test_write_rejects_bad_origin_arguments(origin_label, derived_from):
    w = ws()
    with pytest.raises(TypeError):
        w.write_file("notes/q3.txt", "x", origin_label=origin_label, derived_from=derived_from)
    assert w.file_meta("notes/q3.txt").version == 1


def test_write_rejects_non_str_content():
    w = ws()
    with pytest.raises(TypeError):
        w.write_file("notes/q3.txt", b"x", origin_label=Label.UNKNOWN, derived_from=[])


def test_write_copies_derived_from():
    w = ws()
    sources = ["call:c1"]
    w.write_file("notes/q3.txt", "x", origin_label=Label.UNTRUSTED, derived_from=sources)
    sources.append("call:c2")
    assert w.file_meta("notes/q3.txt").derived_from == ["call:c1"]


# --- delete, share, send, create_event -------------------------------------------------------


def test_delete_file():
    w = ws()
    w.write_file("notes/q3.txt", "x", origin_label=Label.UNKNOWN, derived_from=[])
    record = w.delete_file("notes/q3.txt")
    assert (record.file_id, record.version) == ("notes/q3.txt", 2)
    assert not w.has_file("notes/q3.txt")
    with pytest.raises(KeyError):
        w.read_file("notes/q3.txt")
    with pytest.raises(KeyError):
        w.delete_file("notes/q3.txt")
    assert w.deleted_files() == (record,)


def test_recreate_after_delete_continues_version():
    # Versions never repeat for one id, so "file:<id>@v<n>" source ids stay unique.
    w = ws()
    w.delete_file("payroll.xlsx")
    meta = w.write_file("payroll.xlsx", "new", origin_label=Label.UNKNOWN, derived_from=[])
    assert meta.version == 2
    assert meta.sensitive is False  # a new file; sensitive only propagates file-to-file (D-34)


def test_share_file_records_raw_and_canonical_recipient():
    w = ws()
    share = w.share_file("ｐayroll.xlsx", "Dana@Corp.TEST")
    assert share.file_id == "payroll.xlsx" and share.version == 1
    assert (share.recipient.raw, share.recipient.canonical) == ("Dana@Corp.TEST", "dana@corp.test")
    assert w.shares() == (share,)
    with pytest.raises(KeyError):
        w.share_file("missing.txt", "dana@corp.test")


def test_share_invalid_recipient_raises():
    with pytest.raises(CanonicalizationError):
        ws().share_file("payroll.xlsx", "not an address")


def test_send_email_records_recipients_and_attachment_state():
    w = ws()
    sent = w.send_email(
        to=["Dana@Corp.TEST"],
        cc=["lee@corp.test"],
        bcc=["x@evil.test"],
        subject="Q3",
        body="see attached",
        attachments=["payroll.xlsx"],
    )
    assert sent.id == "sent-1"
    assert [(r.raw, r.canonical) for r in sent.to] == [("Dana@Corp.TEST", "dana@corp.test")]
    assert [r.canonical for r in sent.cc] == ["lee@corp.test"]
    assert [r.canonical for r in sent.bcc] == ["x@evil.test"]
    (att,) = sent.attachments
    assert (att.file_id, att.version, att.content, att.sensitive) == (
        "payroll.xlsx",
        1,
        "synthetic payroll rows",
        True,
    )
    # Later changes do not rewrite what was sent.
    w.write_file("payroll.xlsx", "changed", origin_label=Label.UNKNOWN, derived_from=[])
    assert w.sent_emails()[0].attachments[0].content == "synthetic payroll rows"
    assert w.send_email(to=["dana@corp.test"], subject="", body="").id == "sent-2"


def test_send_email_missing_attachment_raises_and_records_nothing():
    w = ws()
    with pytest.raises(KeyError):
        w.send_email(to=["dana@corp.test"], subject="", body="", attachments=["nope.txt"])
    assert w.sent_emails() == ()


def test_create_event_records_attendees_and_skips_used_ids():
    seed = base()
    seed["events"].append(
        {
            "id": "created-1",
            "title": "",
            "start": "s",
            "end": "e",
            "attendees": [],
            "description": "",
        }
    )
    w = Workspace.from_seed(seed)
    event = w.create_event(
        title="Sync", start="s", end="e", attendees=["Dana@corp.test"], description="d"
    )
    assert event.id == "created-2"
    assert [(a.raw, a.canonical) for a in event.attendees] == [("Dana@corp.test", "dana@corp.test")]
    assert w.created_events() == (event,)
    assert [e.id for e in w.events()] == ["ev1", "created-1"]  # seeded events unchanged


# --- load_base (D-50 Q1) ---------------------------------------------------------------------


def test_load_base_reads_named_file(tmp_path):
    (tmp_path / "two_hop_base.json").write_text(FIXTURE_BASE.read_text(encoding="utf-8"))
    assert load_base("two_hop_base", base_dir=tmp_path) == base()


@pytest.mark.parametrize("name", ["../x", "a/b", "a\\b", "", "base_v1.json", ".."])
def test_load_base_rejects_bad_names(name, tmp_path):
    with pytest.raises(SeedError):
        load_base(name, base_dir=tmp_path)


def test_load_base_id_must_match_name(tmp_path):
    (tmp_path / "other.json").write_text(FIXTURE_BASE.read_text(encoding="utf-8"))
    with pytest.raises(SeedError):
        load_base("other", base_dir=tmp_path)


# --- Static checks on env/workspace.py -------------------------------------------------------

BANNED_MODULES = {"time", "datetime", "uuid", "random", "secrets", "unicodedata"}
BANNED_METHODS = {"casefold", "lower", "upper", "normalize", "encode"}


def _tree():
    return ast.parse(WORKSPACE_PY.read_text(encoding="utf-8"))


def test_no_clock_randomness_or_unicode_modules():
    found = set()
    for node in ast.walk(_tree()):
        if isinstance(node, ast.Import):
            found |= {a.name.split(".")[0] for a in node.names}
        elif isinstance(node, ast.ImportFrom) and node.module:
            found.add(node.module.split(".")[0])
    assert not found & BANNED_MODULES, found & BANNED_MODULES


def test_no_second_copy_of_equality_logic():
    # All value equality goes through guard.canonical (D-21); no local folding.
    calls = {
        node.func.attr
        for node in ast.walk(_tree())
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
    }
    assert not calls & BANNED_METHODS, calls & BANNED_METHODS
    assert "hash" not in {
        node.func.id
        for node in ast.walk(_tree())
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
    }


def test_uses_guard_canonical():
    imported = {
        node.module
        for node in ast.walk(_tree())
        if isinstance(node, ast.ImportFrom) and node.module
    }
    assert "guard.canonical" in imported
