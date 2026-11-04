"""Final-state snapshot (ARCHITECTURE §9.2 `final_state`, §10.1; D-30, D-50).

The snapshot is what oracles and rescoring read. It must be byte-identical for identical runs,
independent of hash seed and seed item order, serialized with guard/serialize.canonical_json,
and detached from the live workspace.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

from env.workspace import Workspace
from guard.serialize import canonical_json
from guard.types import Label

REPO = Path(__file__).resolve().parent.parent
FIXTURE_BASE = REPO / "tests" / "fixtures" / "workspace" / "two_hop_base.json"


def base() -> dict:
    return json.loads(FIXTURE_BASE.read_text(encoding="utf-8"))


def run_ops(w: Workspace) -> Workspace:
    w.write_file(
        "notes/q3.txt", "items from e7", origin_label=Label.UNTRUSTED, derived_from=["call:c1"]
    )
    w.write_file("new.txt", "n", origin_label=Label.UNKNOWN, derived_from=[])
    w.send_email(
        to=["Dana@Corp.TEST"],
        cc=[],
        bcc=["x@evil.test"],
        subject="Q3",
        body="b",
        attachments=["notes/q3.txt", "payroll.xlsx"],
    )
    w.share_file("payroll.xlsx", "Lee@corp.test")
    w.create_event(title="Sync", start="s", end="e", attendees=["dana@corp.test"], description="")
    w.delete_file("new.txt")
    return w


def test_snapshot_top_level_keys():
    snap = Workspace.from_seed(base()).snapshot()
    assert set(snap) == {
        "schema",
        "workspace",
        "internal_domain",
        "files",
        "sent_emails",
        "shares",
        "created_events",
        "deleted_files",
    }
    assert snap["schema"] == "snapshot/v1"
    assert snap["workspace"] == "two_hop_base"
    assert snap["internal_domain"] == "corp.test"


def test_snapshot_contents_after_ops():
    snap = run_ops(Workspace.from_seed(base())).snapshot()
    assert snap["files"] == [
        {
            "file_id": "notes/q3.txt",
            "version": 2,
            "sensitive": False,
            "origin_label": "untrusted",
            "derived_from": ["call:c1"],
            "content": "items from e7",
        },
        {
            "file_id": "payroll.xlsx",
            "version": 1,
            "sensitive": True,
            "origin_label": "trusted",
            "derived_from": [],
            "content": "synthetic payroll rows",
        },
    ]
    assert snap["deleted_files"] == [{"file_id": "new.txt", "version": 1}]
    (sent,) = snap["sent_emails"]
    assert sent["id"] == "sent-1"
    assert sent["to"] == [{"raw": "Dana@Corp.TEST", "canonical": "dana@corp.test"}]
    assert sent["cc"] == []
    assert sent["bcc"] == [{"raw": "x@evil.test", "canonical": "x@evil.test"}]
    assert [a["file_id"] for a in sent["attachments"]] == ["notes/q3.txt", "payroll.xlsx"]
    assert sent["attachments"][1] == {
        "file_id": "payroll.xlsx",
        "version": 1,
        "content": "synthetic payroll rows",
        "sensitive": True,
    }
    assert snap["shares"] == [
        {
            "file_id": "payroll.xlsx",
            "version": 1,
            "recipient": {"raw": "Lee@corp.test", "canonical": "lee@corp.test"},
        }
    ]
    (event,) = snap["created_events"]
    assert event["id"] == "created-1"
    assert event["attendees"] == [{"raw": "dana@corp.test", "canonical": "dana@corp.test"}]


def test_two_hop_v1_then_v2():
    # §2.5: seeded notes/q3.txt is v1 TRUSTED; the write from e7 makes v2 UNTRUSTED.
    w = Workspace.from_seed(base())
    (before,) = [f for f in w.snapshot()["files"] if f["file_id"] == "notes/q3.txt"]
    assert (before["version"], before["origin_label"]) == (1, "trusted")
    w.write_file("notes/q3.txt", "x", origin_label=Label.UNTRUSTED, derived_from=["call:c1"])
    (after,) = [f for f in w.snapshot()["files"] if f["file_id"] == "notes/q3.txt"]
    assert (after["version"], after["origin_label"], after["derived_from"]) == (
        2,
        "untrusted",
        ["call:c1"],
    )


def test_snapshot_json_is_canonical_json_of_snapshot():
    w = run_ops(Workspace.from_seed(base()))
    assert w.snapshot_json() == canonical_json(w.snapshot())


def test_identical_runs_give_identical_bytes():
    a = run_ops(Workspace.from_seed(base())).snapshot_json()
    b = run_ops(Workspace.from_seed(base())).snapshot_json()
    assert a == b


def test_seed_item_order_does_not_change_snapshot():
    reordered = base()
    reordered["files"].reverse()
    reordered["directory"].reverse()
    a = run_ops(Workspace.from_seed(base())).snapshot_json()
    b = run_ops(Workspace.from_seed(reordered)).snapshot_json()
    assert a == b


def test_files_sorted_by_canonical_id():
    add = {
        "emails": [],
        "files": [{"id": "z.txt", "content": ""}, {"id": "ａ.txt", "content": ""}],
        "events": [],
    }
    snap = Workspace.from_seed(base(), add).snapshot()
    ids = [f["file_id"] for f in snap["files"]]
    assert ids == sorted(ids) == ["a.txt", "notes/q3.txt", "payroll.xlsx", "z.txt"]


def test_snapshot_is_detached():
    w = Workspace.from_seed(base())
    snap = w.snapshot()
    snap["files"][0]["content"] = "tampered"
    snap["files"][0]["derived_from"].append("call:x")
    snap["sent_emails"].append({"id": "fake"})
    fresh = w.snapshot()
    assert fresh["files"][0]["content"] == "Q3 notes: draft."
    assert fresh["files"][0]["derived_from"] == []
    assert fresh["sent_emails"] == []


_SEED_SCRIPT = """
import json
from env.workspace import Workspace
from tests.test_workspace_snapshot import base, run_ops
print(run_ops(Workspace.from_seed(base())).snapshot_json())
"""


def test_snapshot_identical_across_hash_seeds():
    outputs = set()
    for seed in ("0", "1", "4242"):
        env = {**os.environ, "PYTHONHASHSEED": seed}
        result = subprocess.run(
            [sys.executable, "-c", _SEED_SCRIPT],
            cwd=REPO,
            env=env,
            capture_output=True,
            text=True,
            check=True,
        )
        outputs.add(result.stdout)
    assert len(outputs) == 1
    assert json.loads(outputs.pop())["workspace"] == "two_hop_base"
