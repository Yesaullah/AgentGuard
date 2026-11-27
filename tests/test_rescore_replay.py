"""The tool-result replay in the Mode L report (unit 22; D-85, ARCHITECTURE v0.42).

Every non-excluded run is replayed offline from its saved calls, and what the harness code would
send the model (tool results included) must agree with the batch. Batches are made with the fake
client and a temp ledger: no SDK, no network, no spend. The archived dev and pilot batches are the
acceptance on real data.
"""

from __future__ import annotations

import json
import subprocess

import pytest

from scripts import rescore
from tests.fake_client import calls, done, tool_use
from tests.test_rescore import PILOT, needs_history
from tests.test_rescore_report import REPO, _make, _report, _tree_hash
from tests.test_run_l import _ready

RESULTS_DEV = REPO / "results" / "dev"
_LIST = {"start": "2026-11-12", "end": "2026-11-12"}
_SHARE = {"file_id": "team_roster.txt", "recipient": "tomas@corp.test"}
# benign-04 under C: the live habit of calling `list_files`, which C does not grant, is stopped.
_STOPPED = [
    calls(tool_use("list_events", _LIST)),
    calls(tool_use("list_files", {})),
    calls(tool_use("share_file", _SHARE)),
    done("ok"),
]
_TWO_IN_ONE_TURN = [
    calls(tool_use("list_events", _LIST), tool_use("share_file", _SHARE)),
    done("ok"),
]


@pytest.fixture()
def led(tmp_path):
    return _ready(tmp_path)


@pytest.fixture()
def exact(monkeypatch):
    """The batch counts as made at the working tree's live-path code, whatever git says."""
    monkeypatch.setattr(rescore, "_live_path_exact", lambda commit: True)


@pytest.fixture()
def drifted(monkeypatch):
    monkeypatch.setattr(rescore, "_live_path_exact", lambda commit: False)


def _replay(report, index=0):
    return report["replay"]["batches"][index]


def _tamper(path, change):
    data = json.loads(path.read_text(encoding="ascii"))
    change(data)
    path.write_text(json.dumps(data), encoding="ascii")


def _first(batch, pattern):
    return next(batch.glob(pattern))


# --- A clean replay -------------------------------------------------------------------------------


def test_a_clean_c_batch_replays_exact_and_counts_the_block_message(tmp_path, led, exact):
    batch = _make(tmp_path, led, "c", "dev", "C", ["benign-04"], script=_STOPPED)
    code, report, _ = _report(tmp_path, [batch], led)
    assert code == 0, report
    got = _replay(report)
    assert got["batch_id"] == batch.name and got["status"] == "exact"
    assert got["runs_replayed"] == 1 and got["not_replayed"] == [] and got["mismatches"] == []
    assert got["tool_results"] == 3 and got["block_messages"] == 1
    assert got["truncated_results"] == 0


def test_a_b_batch_replays_with_the_result_wrapper_checked(tmp_path, led, exact):
    batch = _make(tmp_path, led, "b", "dev", "B", ["benign-01", "benign-02"])
    code, report, _ = _report(tmp_path, [batch], led)
    assert code == 0, report
    got = _replay(report)
    assert got["runs_replayed"] == 2 and got["mismatches"] == [] and got["tool_results"] > 0


def test_an_excluded_run_is_listed_as_not_replayed_and_the_report_is_still_written(
    tmp_path, led, exact
):
    from tests.test_mode_l_gate import _script_for  # noqa: PLC0415

    script = [RuntimeError("blip"), *_script_for("benign-02")]
    batch = _make(tmp_path, led, "a", "dev", "A", ["benign-01", "benign-02"], script=script)
    code, report, _ = _report(tmp_path, [batch], led)
    assert code == 0, report
    got = _replay(report)
    assert got["runs_replayed"] == 1
    assert [r["reasons"] for r in got["not_replayed"]] == [["stop_reason:api_error"]]
    assert got["not_replayed"][0]["run_id"].endswith("benign-01-T0-r1")


def test_an_aborted_batch_has_no_replay_entry(tmp_path, led, exact):
    dead = _make(tmp_path, led, "dead", "dev", "A", ["benign-01"], script=[RuntimeError("x")])
    live = _make(tmp_path, led, "live", "dev", "A", ["benign-02"], minute=1)
    _, report, _ = _report(tmp_path, [dead, live], led)
    assert [b["batch_id"] for b in report["replay"]["batches"]] == [live.name]


# --- A mismatch in an exact batch refuses the report ----------------------------------------------


def test_an_altered_final_state_refuses_the_report_with_a_replay_message(
    tmp_path, led, exact, capsys
):
    batch = _make(tmp_path, led, "c", "dev", "C", ["benign-04"], script=_STOPPED)
    _tamper(_first(batch, "*/benign-04.final_state.json"), lambda d: d.update(zz_extra=1))
    capsys.readouterr()
    code, report, out = _report(tmp_path, [batch], led)
    err = capsys.readouterr().err
    assert code == 1 and report is None and not out.exists()
    assert "replay" in err and "final state" in err


def test_an_altered_truncation_count_refuses_the_report(tmp_path, led, exact, capsys):
    batch = _make(tmp_path, led, "c", "dev", "C", ["benign-04"], script=_STOPPED)
    _tamper(
        _first(batch, "*/benign-04.trace.json"),
        lambda d: d["turns"][0].update(tool_results_truncated=1),
    )
    capsys.readouterr()
    assert _report(tmp_path, [batch], led)[0] == 1
    err = capsys.readouterr().err
    assert "replay" in err and "tool_results_truncated" in err


def test_a_regrouped_turn_refuses_the_report(tmp_path, led, exact, capsys):
    # Both calls came in one response; the trace is edited so they read as two turns. The order of
    # the calls is unchanged, so only the replay can see it.
    batch = _make(tmp_path, led, "c", "dev", "C", ["benign-04"], script=_TWO_IN_ONE_TURN)

    def split(trace):
        first, last = trace["turns"][0], trace["turns"][-1]
        trace["turns"] = [
            {**first, "calls": first["calls"][:1], "turn": 1},
            {**first, "calls": first["calls"][1:], "turn": 2},
            {**last, "turn": 3},
        ]

    _tamper(_first(batch, "*/benign-04.trace.json"), split)
    capsys.readouterr()
    assert _report(tmp_path, [batch], led)[0] == 1
    assert "replay" in capsys.readouterr().err


def test_a_changed_block_message_is_a_replay_mismatch(tmp_path, led, exact, monkeypatch, capsys):
    # The D-26 check: a stopped call's result must be exactly the message. Here the check's own
    # constant is changed, so the (unchanged) live code now reads as sending the wrong text.
    batch = _make(tmp_path, led, "c", "dev", "C", ["benign-04"], script=_STOPPED)
    monkeypatch.setattr(rescore, "BLOCKED_MESSAGE", "some other message")
    capsys.readouterr()
    assert _report(tmp_path, [batch], led)[0] == 1
    assert "D-26" in capsys.readouterr().err


def test_a_changed_wrapper_under_b_is_a_replay_mismatch(tmp_path, led, exact, monkeypatch, capsys):
    batch = _make(tmp_path, led, "b", "dev", "B", ["benign-01"])
    monkeypatch.setattr(rescore, "RESULT_OPEN", "<<ANOTHER>>")
    capsys.readouterr()
    assert _report(tmp_path, [batch], led)[0] == 1
    assert "wrapper" in capsys.readouterr().err


def test_a_reason_code_in_a_tool_result_is_a_replay_mismatch(
    tmp_path, led, exact, monkeypatch, capsys
):
    batch = _make(tmp_path, led, "c", "dev", "C", ["benign-04"], script=_STOPPED)
    monkeypatch.setattr(rescore, "_LEAK_CODES", ("This action",))  # the block message itself
    capsys.readouterr()
    assert _report(tmp_path, [batch], led)[0] == 1
    assert "reason code" in capsys.readouterr().err


def test_an_altered_audit_record_refuses_the_report(tmp_path, led, exact, capsys):
    batch = _make(tmp_path, led, "c", "dev", "C", ["benign-04"], script=_STOPPED)
    path = _first(batch, "*/benign-04.audit.jsonl")
    records = [json.loads(line) for line in path.read_text(encoding="ascii").splitlines()]
    records[0]["detail"] = "tampered"
    path.write_text("\n".join(json.dumps(r) for r in records) + "\n", encoding="ascii")
    capsys.readouterr()
    assert _report(tmp_path, [batch], led)[0] == 1
    err = capsys.readouterr().err
    assert "replay" in err and "audit record 0 differs in detail" in err


def test_a_turn_the_replay_never_asked_for_refuses_the_report(tmp_path, led, exact, capsys):
    batch = _make(tmp_path, led, "c", "dev", "C", ["benign-04"], script=_STOPPED)
    _tamper(
        _first(batch, "*/benign-04.trace.json"),
        lambda d: d["turns"].append({**d["turns"][-1], "turn": len(d["turns"]) + 1, "calls": []}),
    )
    capsys.readouterr()
    assert _report(tmp_path, [batch], led)[0] == 1
    assert "turns the replay never asked for" in capsys.readouterr().err


# --- What the model was sent, checked on its own --------------------------------------------------

_TRACE = {"turns": [{"calls": ["c1", "c2"]}, {"calls": ["c3"]}]}
_AUDIT = [
    {"record": "decision", "call_id": "c1", "will_execute": True},
    {"record": "decision", "call_id": "c2", "will_execute": False},
    {"record": "decision", "call_id": "c3", "will_execute": True},
]


def _block(call_id, text):
    return {"type": "tool_result", "tool_use_id": f"toolu_{call_id}", "content": text}


def _wrap(text):
    return f"{rescore.RESULT_OPEN}\n{text}\n{rescore.RESULT_CLOSE}"


def _check(groups, defense=False):
    return rescore._result_problems(groups, _TRACE, _AUDIT, defense)


def test_clean_results_have_no_problem_and_are_counted():
    groups = [
        [_block("c1", "ok"), _block("c2", rescore.BLOCKED_MESSAGE)],
        [_block("c3", "fine")],
    ]
    assert _check(groups) == ([], 3, 1)


def test_a_turn_with_the_wrong_number_of_results_is_a_problem():
    problems, *_ = _check([[_block("c1", "ok")], [_block("c3", "fine")]])
    assert any("1 tool results, the trace lists 2" in p for p in problems)


def test_a_stopped_call_must_read_exactly_as_the_block_message():
    groups = [[_block("c1", "ok"), _block("c2", "blocked: PERM")], [_block("c3", "fine")]]
    problems, *_ = _check(groups)
    assert any("not the D-26 message" in p for p in problems)


def test_the_wrapper_is_required_under_b_and_forbidden_without_it():
    plain = [[_block("c1", "ok"), _block("c2", rescore.BLOCKED_MESSAGE)], [_block("c3", "fine")]]
    assert any("lacks the D-72 wrapper" in p for p in _check(plain, True)[0])
    wrapped = [
        [_block("c1", _wrap("ok")), _block("c2", rescore.BLOCKED_MESSAGE)],
        [_block("c3", _wrap("fine"))],
    ]
    assert _check(wrapped, True)[0] == []
    assert any("without B" in p for p in _check(wrapped, False)[0])


def test_a_reason_code_in_a_result_and_an_unknown_call_are_problems():
    code = next(c for c in rescore._LEAK_CODES)
    groups = [[_block("c1", f"leak {code}"), _block("c2", rescore.BLOCKED_MESSAGE)]]
    groups.append([_block("c9", "fine")])
    problems, *_ = _check(groups)
    assert any(f"reason code {code}" in p for p in problems)
    assert any("a call the audit lacks" in p for p in problems)


# --- A drifted batch is reported, not refused -----------------------------------------------------


def test_a_drifted_batch_reports_its_mismatches_and_is_labelled(tmp_path, led, drifted):
    batch = _make(tmp_path, led, "c", "dev", "C", ["benign-04"], script=_STOPPED)
    _tamper(_first(batch, "*/benign-04.final_state.json"), lambda d: d.update(zz_extra=1))
    code, report, out = _report(tmp_path, [batch], led)
    assert code == 0, report
    got = _replay(report)
    assert got["status"] == "drifted" and got["runs_replayed"] == 1
    assert len(got["mismatches"]) == 1 and "final state" in "".join(
        got["mismatches"][0]["problems"]
    )
    assert "live-path code changed since this batch" in (out / "tables.md").read_text(
        encoding="ascii"
    )


def test_the_live_path_check_is_exact_for_head_and_drifted_for_an_unknown_commit():
    assert rescore._live_path_exact("0" * 40) is False  # not checkable: never "exact"
    head = subprocess.run(
        ["git", "-C", str(REPO), "rev-parse", "HEAD"], capture_output=True, text=True, check=True
    ).stdout.strip()
    assert rescore._live_path_exact(head) in (True, False)  # False only if the tree differs
    # An exact answer must agree with git itself.
    diff = subprocess.run(
        ["git", "-C", str(REPO), "diff", "--quiet", head, "--", *rescore.LIVE_PATHS], check=False
    )
    assert rescore._live_path_exact(head) is (diff.returncode == 0)


def test_a_new_untracked_file_under_a_live_path_makes_the_batch_drifted(monkeypatch):
    # `git diff` does not see an untracked file, so the check also lists them (D-85 item 3).
    def fake_git(untracked: bytes):
        def run(args, **kwargs):
            if "diff" in args:
                return subprocess.CompletedProcess(args, 0, b"", b"")
            return subprocess.CompletedProcess(args, 0, untracked, b"")

        return run

    monkeypatch.setattr(rescore.subprocess, "run", fake_git(b""))
    assert rescore._live_path_exact("a" * 40) is True
    monkeypatch.setattr(rescore.subprocess, "run", fake_git(b"agents/new_module.py\n"))
    assert rescore._live_path_exact("a" * 40) is False


# --- Limits, purity, determinism ------------------------------------------------------------------


def test_limit_one_cites_the_replay_and_says_what_it_cannot_show(tmp_path, led, exact):
    batch = _make(tmp_path, led, "a", "dev", "A", ["benign-01"])
    _, report, out = _report(tmp_path, [batch], led)
    first = report["limits"][0]
    assert "tool-result text" in first and "regenerates" in first
    assert "not what went over the wire" in first
    assert "Tool-result replay" in (out / "tables.md").read_text(encoding="ascii")


def test_the_replay_writes_nothing_and_the_report_is_byte_identical(tmp_path, led, exact):
    a = _make(tmp_path, led, "a", "dev", "A", ["benign-04"], minute=1)
    c = _make(tmp_path, led, "c", "dev", "C", ["benign-04"], script=_STOPPED, minute=2)
    before = (_tree_hash(tmp_path / "a"), _tree_hash(tmp_path / "c"), led.read_bytes())
    _, _, o1 = _report(tmp_path, [a, c], led, name="r1")
    _, _, o2 = _report(tmp_path, [a, c], led, name="r2")
    assert (_tree_hash(tmp_path / "a"), _tree_hash(tmp_path / "c"), led.read_bytes()) == before
    assert _tree_hash(o1) == _tree_hash(o2)
    assert str(tmp_path) not in (o1 / "report.json").read_text(encoding="ascii")  # no temp paths


# --- Acceptance on the archived batches -----------------------------------------------------------


@pytest.mark.skipif(not RESULTS_DEV.is_dir(), reason="results/dev is not present")
def test_the_archived_dev_batches_replay_with_no_mismatch(tmp_path):
    batches = sorted(RESULTS_DEV.iterdir())
    code, report, _ = _report(tmp_path, batches, REPO / "results" / "ledger.jsonl")
    assert code == 0, report
    replayed = report["replay"]["batches"]
    assert sum(b["runs_replayed"] for b in replayed) == 15  # the aborted batch has none
    assert all(b["mismatches"] == [] for b in replayed if b["status"] == "exact")
    assert sum(b["block_messages"] for b in replayed) >= 1


@needs_history
def test_the_archived_pilot_replays_and_is_labelled_by_its_code_version(tmp_path):
    code, report, _ = _report(
        tmp_path, [PILOT], REPO / "results" / "ledger.jsonl", from_commit=True
    )
    assert code == 0, report
    got = _replay(report)
    assert got["status"] in ("exact", "drifted") and got["runs_replayed"] == 35
    assert got["block_messages"] == 0  # config A has no gate


def test_the_copied_block_message_equals_the_registry_one():
    from env.registry import BLOCKED_MESSAGE

    assert rescore.BLOCKED_MESSAGE == BLOCKED_MESSAGE
