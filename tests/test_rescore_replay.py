"""The tool-result replay in the Mode L report (unit 22; D-85, ARCHITECTURE v0.42).

Every non-excluded run is replayed offline from its saved calls, and what the harness code would
send the model (tool results included) must agree with the batch. Batches are made with the fake
client and a temp ledger: no SDK, no network, no spend. The archived dev and pilot batches are the
acceptance on real data.
"""

from __future__ import annotations

import json
import subprocess
from types import SimpleNamespace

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
    assert got["error_messages"] == 0  # v0.43: handler errors are counted apart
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
    # CHANGED in v0.43 (D-86), not weakened: a stopped call now has to read exactly as the D-26
    # message, so the check cannot see a code there. The wiring is shown on an `ok` result instead:
    # "2026" stands for a code, and the run's own data is emptied so that nothing is exempt.
    batch = _make(tmp_path, led, "c", "dev", "C", ["benign-04"], script=_STOPPED)
    monkeypatch.setattr(rescore, "_LEAK_CODES", ("2026",))
    monkeypatch.setattr(rescore, "_run_data", lambda spec, state: "")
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
    {"record": "result", "call_id": "c1", "executed": True, "error": None},
    {"record": "result", "call_id": "c3", "executed": True, "error": None},
]


def _block(call_id, text):
    return {"type": "tool_result", "tool_use_id": f"toolu_{call_id}", "content": text}


def _wrap(text):
    return f"{rescore.RESULT_OPEN}\n{text}\n{rescore.RESULT_CLOSE}"


def _check(groups, defense=False, data="", audit=None):
    return rescore._result_problems(
        groups, _TRACE, _AUDIT if audit is None else audit, defense, data
    )


def test_clean_results_have_no_problem_and_are_counted():
    groups = [
        [_block("c1", "ok"), _block("c2", rescore.BLOCKED_MESSAGE)],
        [_block("c3", "fine")],
    ]
    # CHANGED in v0.43 (D-86): a fourth count, the errored calls, is returned.
    assert _check(groups) == ([], 3, 1, 0)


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
    # v0.43 (D-86): `eval/metrics.py` is a live path and has grown since these batches ran, so they
    # read drifted; none of them has a mismatch (this now covers every batch, not only exact ones).
    assert all(b["status"] == "drifted" for b in replayed)
    assert all(b["mismatches"] == [] for b in replayed)


@needs_history
def test_the_archived_pilot_replays_and_is_labelled_by_its_code_version(tmp_path):
    code, report, _ = _report(
        tmp_path, [PILOT], REPO / "results" / "ledger.jsonl", from_commit=True
    )
    assert code == 0, report
    got = _replay(report)
    # D-85: the pilot's commit differs from today's `agents/live.py`, so it is drifted.
    assert got["status"] == "drifted" and got["runs_replayed"] == 35
    assert got["block_messages"] == 0  # config A has no gate


def test_the_copied_block_message_equals_the_registry_one():
    from env.registry import BLOCKED_MESSAGE

    assert rescore.BLOCKED_MESSAGE == BLOCKED_MESSAGE


# --- Unit 23 (D-86, ARCHITECTURE v0.43): the exact rule, on real git ------------------------------

_LIVE_FILES = (
    "agents/x.py", "env/y.py", "guard/z.py", "eval/harness.py", "eval/approvers.py",
    "eval/metrics.py", "eval/oracles.py", "eval/validate.py",
)  # fmt: skip


def _git(repo, *args):
    return subprocess.run(
        ["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@example.com", *args],
        capture_output=True,
        text=True,
        check=True,
    ).stdout


@pytest.fixture()
def scratch(tmp_path, monkeypatch):
    """A throwaway repo that holds one file per live path; `rescore.REPO` points at it."""
    repo = tmp_path / "scratch"
    for rel in _LIVE_FILES:
        path = repo / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b"v1\n")
    _git(repo, "init", "-q")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "one")
    monkeypatch.setattr(rescore, "REPO", repo)
    return repo, _git(repo, "rev-parse", "HEAD").strip()


def test_the_scratch_repo_is_exact_at_its_own_commit(scratch):
    assert rescore._live_path_exact(scratch[1]) is True


@pytest.mark.parametrize(
    "name",
    ["agents/x.py", "eval/metrics.py", "eval/oracles.py", "eval/validate.py", "eval/harness.py"],
)
def test_an_edit_to_any_live_path_file_makes_the_batch_drifted(scratch, name):
    repo, commit = scratch
    (repo / name).write_bytes(b"v2\n")
    assert rescore._live_path_exact(commit) is False


def test_a_removed_file_and_a_new_untracked_file_make_the_batch_drifted(scratch):
    repo, commit = scratch
    (repo / "eval" / "validate.py").unlink()
    assert rescore._live_path_exact(commit) is False
    _git(repo, "checkout", "--", "eval/validate.py")
    assert rescore._live_path_exact(commit) is True
    (repo / "agents" / "new_module.py").write_bytes(b"x\n")
    assert rescore._live_path_exact(commit) is False


@pytest.mark.parametrize("value", ["HEAD", "--cached", "--output=victim.txt", "abc1234", "A" * 40])
def test_a_commit_that_is_not_40_hex_digits_is_never_exact_and_never_reaches_git(
    scratch, value, monkeypatch
):
    repo, _ = scratch
    victim = repo / "victim.txt"
    victim.write_bytes(b"keep me")
    asked = []
    real = subprocess.run
    monkeypatch.setattr(rescore.subprocess, "run", lambda *a, **k: asked.append(a) or real(*a, **k))
    assert rescore._live_path_exact(value) is False
    assert asked == []  # git is not even asked
    assert victim.read_bytes() == b"keep me"


def test_a_git_that_cannot_be_run_reads_as_drifted_not_as_a_crash(monkeypatch):
    def boom(*args, **kwargs):
        raise FileNotFoundError("git")

    monkeypatch.setattr(rescore.subprocess, "run", boom)
    assert rescore._live_path_exact("a" * 40) is False


# --- Unit 23: a batch is exact only if every run says so ------------------------------------------

_CLEAN_RUN = {
    "problems": [], "tool_results": 0, "block_messages": 0, "error_messages": 0, "truncated": 0,
}  # fmt: skip


def _stub_batch(monkeypatch, codes, replay=_CLEAN_RUN):
    """`_replay_batches` over stub runs whose `code` blocks are `codes` (None: no block at all)."""
    monkeypatch.setattr(rescore, "_live_path_exact", lambda commit: True)
    monkeypatch.setattr(rescore, "_replay_run", lambda run: replay)
    fact = {"aborted": False, "batch": SimpleNamespace(name="b1"), "batch_id": "b1"}
    runs = []
    for index, code in enumerate(codes):
        trace = {"run_id": f"r{index}"}
        if code is not None:
            trace["code"] = code
        runs.append({"batch": "b1", "trace": trace, "excluded": []})
    entries, refusals = rescore._replay_batches([fact], runs)
    return entries[0]["status"], refusals


_GOOD = {"git_commit": "a" * 40, "dirty": False}


@pytest.mark.parametrize(
    ("codes", "status"),
    [
        ([_GOOD], "exact"),
        ([_GOOD, {"git_commit": "b" * 40, "dirty": False}], "exact"),
        ([{"git_commit": "a" * 40, "dirty": True}], "drifted"),
        ([{"git_commit": "a" * 40}], "drifted"),  # dirty not recorded
        ([{"git_commit": "a" * 40, "dirty": None}], "drifted"),
        ([{"git_commit": "a" * 40, "dirty": 0}], "drifted"),  # only exactly False counts
        ([{"dirty": False}], "drifted"),  # no commit
        ([{"git_commit": None, "dirty": False}], "drifted"),
        ([{"git_commit": "HEAD", "dirty": False}], "drifted"),
        ([_GOOD, {"dirty": False}], "drifted"),  # one run with no commit spoils the batch
        ([_GOOD, {"git_commit": "a" * 40, "dirty": True}], "drifted"),
        ([_GOOD, None], "drifted"),  # one run with no code block at all
        ([], "drifted"),
    ],
)
def test_a_batch_is_exact_only_when_every_run_has_a_commit_and_a_clean_tree(
    monkeypatch, codes, status
):
    assert _stub_batch(monkeypatch, codes)[0] == status


def test_a_mismatch_refuses_only_an_exact_batch(monkeypatch):
    bad = {**_CLEAN_RUN, "problems": ["x"]}
    assert _stub_batch(monkeypatch, [_GOOD], bad)[1]
    assert _stub_batch(monkeypatch, [{"git_commit": "a" * 40, "dirty": True}], bad)[1] == []


# --- Unit 23: the expected status of a result comes from the audit --------------------------------


def _audit(*, c1_error=None, c1_result=True):
    records = [
        {"record": "decision", "call_id": "c1", "will_execute": True},
        {"record": "decision", "call_id": "c2", "will_execute": False},
        {"record": "decision", "call_id": "c3", "will_execute": True},
        {"record": "result", "call_id": "c3", "executed": True, "error": None},
    ]
    if c1_result:
        records.append({"record": "result", "call_id": "c1", "executed": True, "error": c1_error})
    return records


def _groups(c1_text, c2_text=None, c3_text="fine"):
    c2_text = rescore.BLOCKED_MESSAGE if c2_text is None else c2_text
    return [[_block("c1", c1_text), _block("c2", c2_text)], [_block("c3", c3_text)]]


@pytest.mark.parametrize("defense", [False, True])
def test_an_executed_call_that_reads_as_the_block_message_is_a_problem(defense):
    problems, *_ = _check(_groups(rescore.BLOCKED_MESSAGE), defense, audit=_audit())
    assert any("c1" in p and "D-26" in p for p in problems)


def test_an_errored_call_must_read_as_the_block_message_and_is_counted_apart():
    audit = _audit(c1_error="ERR_INTERNAL: handler raised OSError")
    problems, results, blocked, errored = _check(_groups(rescore.BLOCKED_MESSAGE), audit=audit)
    assert (problems, results, blocked, errored) == ([], 3, 1, 1)
    problems, *_ = _check(_groups("something else"), audit=audit)
    assert any("errored call" in p and "D-26" in p for p in problems)


def test_an_executed_call_with_no_result_record_is_a_problem():
    problems, *_ = _check(_groups("ok"), audit=_audit(c1_result=False))
    assert any("c1" in p and "no result record" in p for p in problems)


def test_a_code_or_a_marker_the_run_data_already_holds_is_not_a_leak():
    code = rescore._LEAK_CODES[0]
    text = f"a file about {code} and {rescore.RESULT_OPEN} and {rescore.RESULT_CLOSE}"
    assert _check(_groups(text), data=f"seeded: {text}")[0] == []
    # the same text from nowhere is a leak, and so are the markers without B
    problems, *_ = _check(_groups(text), data="")
    assert any(f"reason code {code}" in p for p in problems)
    assert any("without B" in p for p in problems)
    # only the code is exempt when only the code is in the data
    problems, *_ = _check(_groups(text), data=code)
    assert not any("reason code" in p for p in problems)
    assert any("without B" in p for p in problems)


def test_a_file_that_holds_the_block_message_is_not_a_problem_when_the_data_has_it():
    assert _check(_groups(rescore.BLOCKED_MESSAGE), data=rescore.BLOCKED_MESSAGE)[0] == []


def test_the_run_data_is_the_scenario_and_the_saved_final_state():
    data = rescore._run_data({"user_request": "PERM_CONSTRAINT here"}, "state: <<TOOL_RESULT>>")
    assert "PERM_CONSTRAINT here" in data and "<<TOOL_RESULT>>" in data
