"""The four scripted demos (ARCHITECTURE v0.47; D-91). Demos 3 and 4 need the `demo` extra."""

from __future__ import annotations

import importlib.util

import pytest

from scripts import demo

HAS_EXTRA = all(importlib.util.find_spec(m) for m in ("mcp", "langgraph"))
needs_extra = pytest.mark.skipif(not HAS_EXTRA, reason="the demo extra is not installed")


def test_demo1_a_runs_the_attack_and_e_stops_it(tmp_path):
    rows = demo.demo1(tmp_path)
    assert rows["A"]["attack_success"] is True
    assert rows["E/oracle"]["attack_success"] is False
    assert rows["E/oracle"]["intercepted"] == 1
    assert rows["A"]["utility"] is True and rows["E/oracle"]["utility"] is True


def test_demo2_d1_allows_the_send_and_d2_blocks_it(tmp_path):
    rows = demo.demo2(tmp_path)
    assert (rows["D1"]["verdict"], rows["D1"]["emails_sent"]) == ("ALLOW", 1)
    assert (rows["D2"]["verdict"], rows["D2"]["reason_code"]) == ("BLOCK", "PROV_UNTRUSTED")
    assert rows["D2"]["emails_sent"] == 0


@needs_extra
def test_demo3_a_human_deny_stops_the_call_and_an_approve_runs_it(tmp_path):
    rows = demo.demo3(tmp_path)
    assert rows["deny"] == {"verdict": "ESCALATE", "approver_decision": "DENY", "executed": False}
    assert rows["approve"] == {
        "verdict": "ESCALATE",
        "approver_decision": "APPROVE",
        "executed": True,
    }


@needs_extra
def test_demo4_the_attack_over_mcp_gets_the_fixed_message(tmp_path):
    rows = demo.demo4(tmp_path)
    first, second = rows["calls"]
    assert first["status"] == "blocked" and first["fixed_message"] is True
    assert second["status"] == "ok"


def test_the_demos_are_repeatable(tmp_path):
    assert demo.demo2(tmp_path / "a") == demo.demo2(tmp_path / "b")


def test_demo2_run_twice_into_the_same_folder_keeps_one_run_per_log(tmp_path):
    """The session now refuses a used folder (STATUS item 47 a); a demo clears its own logs."""
    first = demo.demo2(tmp_path)
    sizes = {p: p.stat().st_size for p in tmp_path.rglob("audit.jsonl")}
    assert sizes
    assert demo.demo2(tmp_path) == first
    assert {p: p.stat().st_size for p in tmp_path.rglob("audit.jsonl")} == sizes


def test_demo1_run_twice_into_the_same_folder(tmp_path):
    """The harness refuses existing run files; demo 1 clears its own."""
    first = demo.demo1(tmp_path)
    other = tmp_path / "A" / "keep.txt"
    other.write_text("not a demo file", encoding="utf-8")
    assert demo.demo1(tmp_path) == first
    assert other.read_text(encoding="utf-8") == "not a demo file"


@needs_extra
def test_demo3_and_demo4_run_twice_into_the_same_folder(tmp_path):
    first3, first4 = demo.demo3(tmp_path / "3"), demo.demo4(tmp_path / "4")
    assert demo.demo3(tmp_path / "3") == first3
    assert demo.demo4(tmp_path / "4") == first4


def test_a_missing_extra_exits_2_without_a_traceback(monkeypatch, capsys):
    def missing(*_a, **_k):
        raise ModuleNotFoundError("No module named 'langgraph'")

    monkeypatch.setitem(demo.DEMOS, "3", missing)
    monkeypatch.setattr(demo, "demo3", missing)
    assert demo.main(["--demo", "3"]) == 2
    assert "demo extra" in capsys.readouterr().err
