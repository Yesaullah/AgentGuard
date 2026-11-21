"""Write-ahead audit log (ARCHITECTURE §7; D-25, D-49, D-51)."""

from __future__ import annotations

import json
import os

import pytest

from guard import gate
from guard.audit import AuditLog
from guard.serialize import canonical_json
from guard.types import (
    CHECK_ORDER,
    ArgLabel,
    CheckResult,
    Decision,
    Label,
    ReasonCode,
    ResourceRef,
    Verdict,
)


def _clock():
    ticks = iter(range(100))
    return lambda: f"t{next(ticks)}"


def _log(tmp_path, guard_version="git:abc") -> AuditLog:
    return AuditLog(
        tmp_path / "audit.jsonl",
        run_id="run-1",
        config_id="A",
        permission_set_hash="sha256:p",
        guard_version=guard_version,
        clock=_clock(),
    )


def _decision() -> Decision:
    checks = tuple(
        CheckResult(c, False, Verdict.ALLOW, ReasonCode.OK, None, None, "disabled")
        for c in CHECK_ORDER
    )
    return Decision(Verdict.ALLOW, ReasonCode.OK, None, None, "", checks)


def _write_decision(log: AuditLog, **kw) -> None:
    base = {
        "call_id": "c1",
        "turn": 1,
        "tool": "send_email",
        "args_raw": {"to": ["X@Evil.test"]},
        "args": {"to": ["x@evil.test"]},
        "args_digest": "sha256:d",
        "invalid_origin": None,
        "detail": None,
        "arg_labels": {},
        "resources": [],
        "is_external": True,
        "decision": _decision(),
        "approver_decision": None,
        "will_execute": True,
        "executed_counts": {},
    }
    log.write_decision(**{**base, **kw})


def _records(tmp_path) -> list[dict]:
    lines = (tmp_path / "audit.jsonl").read_text(encoding="utf-8").splitlines()
    return [json.loads(line) for line in lines]


def test_decision_record_has_every_contract_field(tmp_path):
    with _log(tmp_path) as log:
        _write_decision(log)
    (record,) = _records(tmp_path)
    assert set(record) == {
        "schema",
        "record",
        "run_id",
        "seq",
        "ts",
        "call_id",
        "turn",
        "tool",
        "args_raw",
        "args",
        "args_digest",
        "invalid_origin",
        "detail",
        "arg_labels",
        "resources",
        "is_external",
        "executed_counts",
        "permission_set_hash",
        "config_id",
        "checks",
        "verdict",
        "reason_code",
        "deciding_check",
        "approver_decision",
        "will_execute",
        "guard_version",
    }
    assert record["schema"] == "audit/v3"
    assert record["record"] == "decision"
    assert (record["run_id"], record["seq"], record["ts"]) == ("run-1", 0, "t0")
    assert (record["verdict"], record["reason_code"]) == ("ALLOW", "OK")
    assert [c["check"] for c in record["checks"]] == list(CHECK_ORDER)


def test_result_record_has_every_contract_field(tmp_path):
    with _log(tmp_path) as log:
        log.write_result(
            call_id="c1",
            executed=True,
            result_label=Label.UNTRUSTED,
            result_sensitive=False,
            result_source_id="call:c1",
            file_meta_changes=(
                {"file_id": "notes/q3.txt", "version": 2, "origin_label": Label.UNTRUSTED},
            ),
            error=None,
        )
    (record,) = _records(tmp_path)
    assert record == {
        "schema": "audit/v3",
        "record": "result",
        "run_id": "run-1",
        "seq": 0,
        "ts": "t0",
        "call_id": "c1",
        "executed": True,
        "result_label": "untrusted",
        "result_sensitive": False,
        "result_source_id": "call:c1",
        "file_meta_changes": [
            {"file_id": "notes/q3.txt", "version": 2, "origin_label": "untrusted"}
        ],
        "error": None,
    }


def test_each_line_is_canonical_json(tmp_path):
    with _log(tmp_path) as log:
        _write_decision(log)
    line = (tmp_path / "audit.jsonl").read_text(encoding="utf-8").splitlines()[0]
    assert line == canonical_json(json.loads(line))


def test_seq_increases_and_file_is_append_only(tmp_path):
    with _log(tmp_path) as log:
        _write_decision(log)
        _write_decision(log, call_id="c2")
    assert [r["seq"] for r in _records(tmp_path)] == [0, 1]


def test_labels_flags_and_resources_serialize_per_contract(tmp_path):
    label = ArgLabel(
        "to",
        0,
        "X@Evil.test",
        "x@evil.test",
        Label.UNTRUSTED,
        ("call:c3",),
        "decoded:base64",
        frozenset({"LOOKALIKE", "DECODED:base64"}),
        False,
    )
    ref = ResourceRef("attachments", 0, "payroll.xlsx", True, Label.TRUSTED)
    with _log(tmp_path) as log:
        _write_decision(log, arg_labels={"to": [label]}, resources=[ref])
    (record,) = _records(tmp_path)
    assert record["arg_labels"]["to"] == [
        {
            "index": 0,
            "raw": "X@Evil.test",
            "canonical": "x@evil.test",
            "label": "untrusted",
            "source_ids": ["call:c3"],
            "matched_form": "decoded:base64",
            "flags": ["DECODED:base64", "LOOKALIKE"],
            "advisory": False,
        }
    ]
    assert record["resources"] == [
        {
            "param": "attachments",
            "index": 0,
            "file_id": "payroll.xlsx",
            "sensitive": True,
            "origin_label": "trusted",
        }
    ]


def test_detail_recorded(tmp_path):
    with _log(tmp_path) as log:
        _write_decision(log, detail="resource not found")
    assert _records(tmp_path)[0]["detail"] == "resource not found"


# --- guard_version (D-51) --------------------------------------------------------------------


# Unit 12 test change, stated explicitly: the two tests below pinned the placeholder tag. The tag
# is "" since the provenance check exists (D-61 item 11). The joining mechanism is still pinned,
# with the tag patched back, so a caller still cannot omit the gate's marking.


@pytest.mark.parametrize("given", ["git:abc", "", "clean"])
def test_guard_version_always_carries_the_gate_tag(tmp_path, monkeypatch, given):
    monkeypatch.setattr(gate, "VERSION_TAG", "placeholder-provenance")
    with _log(tmp_path, guard_version=given) as log:
        _write_decision(log)
    assert "placeholder" in _records(tmp_path)[0]["guard_version"]


def test_guard_version_keeps_the_commit(tmp_path):
    with _log(tmp_path) as log:
        _write_decision(log)
    assert gate.VERSION_TAG == ""
    assert _records(tmp_path)[0]["guard_version"] == "git:abc"


# --- Write-ahead (D-25) ----------------------------------------------------------------------


def test_record_is_on_disk_when_write_returns(tmp_path):
    log = _log(tmp_path)
    _write_decision(log)
    assert len(_records(tmp_path)) == 1  # read while the log is still open
    log.close()


def test_write_is_fsynced(tmp_path, monkeypatch):
    synced = []
    real = os.fsync
    monkeypatch.setattr(os, "fsync", lambda fd: (synced.append(fd), real(fd))[1])
    with _log(tmp_path) as log:
        _write_decision(log)
    assert len(synced) == 1


def test_fsync_failure_propagates(tmp_path, monkeypatch):
    def fail(fd):
        raise OSError("disk full")

    monkeypatch.setattr(os, "fsync", fail)
    with _log(tmp_path) as log:
        with pytest.raises(OSError):
            _write_decision(log)


def test_unserializable_record_raises_and_writes_nothing(tmp_path):
    with _log(tmp_path) as log:
        with pytest.raises(TypeError):
            _write_decision(log, args_raw={"to": object()})
    assert _records(tmp_path) == []


def test_write_after_close_raises(tmp_path):
    log = _log(tmp_path)
    log.close()
    with pytest.raises(ValueError):
        _write_decision(log)


# --- executed_counts (D-56 items 1 and 2) -----------------------------------------------------


def test_decision_record_carries_executed_counts(tmp_path):
    with _log(tmp_path) as log:
        _write_decision(log, executed_counts={"send_email": 1, "read_file": 2})
    assert _records(tmp_path)[0]["executed_counts"] == {"read_file": 2, "send_email": 1}


def test_executed_counts_is_a_required_argument(tmp_path):
    # Every decision must be replayable from the log alone, so the field cannot be left out.
    with _log(tmp_path) as log:
        base = {
            "call_id": "c1", "turn": 1, "tool": "t", "args_raw": {}, "args": {},
            "args_digest": None, "invalid_origin": None, "detail": None, "arg_labels": {},
            "resources": [], "is_external": False, "decision": _decision(),
            "approver_decision": None, "will_execute": False,
        }  # fmt: skip
        with pytest.raises(TypeError):
            log.write_decision(**base)
