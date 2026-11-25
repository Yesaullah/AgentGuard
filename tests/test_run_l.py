"""Mode L entry point and its gate (D-30, D-54, D-55; ARCHITECTURE §9).

Every test uses a temp ledger and either no client or a fake client factory. The live switch is
passed as an env mapping; no test sets `AGENTGUARD_LIVE` in the process environment, and no test
can reach the network.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from decimal import Decimal
from pathlib import Path
from types import SimpleNamespace

import pytest

from eval.harness import load_scenarios, materialize
from eval.ledger import DEFAULT_PATH, Ledger, Prices
from scripts import run_l
from tests.fake_client import FakeClient, calls, done, tool_use, usage

REPO = Path(__file__).resolve().parent.parent
RUN_L = REPO / "scripts" / "run_l.py"
TODAY = "2026-11-08"
NOW = TODAY + "T09:00:00.000Z"
LIVE = {"AGENTGUARD_LIVE": "1"}
SDK = {"sdk_version": "0.0.0-test", "anthropic_version": "2023-06-01"}
PRICES = Prices(
    Decimal("0.10"),
    Decimal("0.50"),
    Decimal("0.01"),
    Decimal("0.125"),
    Decimal("0.50"),
    Decimal("2.50"),
    TODAY,
)
DOCS = {doc["id"]: doc for doc in load_scenarios()}
BENIGN = {key: doc for key, doc in DOCS.items() if doc["kind"] == "benign"}


def _ready(tmp_path, console="0"):
    path = tmp_path / "ledger.jsonl"
    led = Ledger(path, clock=lambda: NOW)
    led.add_prices(PRICES)
    led.reconcile(console, on=TODAY)
    return path


def _script(scenario_id, use=None):
    spec = materialize(DOCS[scenario_id], BENIGN)
    steps = [calls(tool_use(s["tool"], s["args"]), use=use) for s in spec["reference_trajectory"]]
    return [*steps, done(use=use)]


class Factory:
    def __init__(self, script):
        self.script = script
        self.calls = 0
        self.client = None

    def __call__(self):
        self.calls += 1
        self.client = FakeClient(self.script)
        return self.client, SDK, lambda error: True


def _main(args, *, env=LIVE, factory=None, git_clean=True):
    return run_l.main(args, env=env, client_factory=factory, git_clean=git_clean, clock=lambda: NOW)


def _run_args(ledger, out, *scenarios, line="pilot"):
    picks = [arg for s in scenarios for arg in ("--scenario", s)]
    return [
        "run",
        "--ledger",
        str(ledger),
        "--line",
        line,
        "--config",
        "A",
        "--out",
        str(out),
        *picks,
    ]


# --- The gate: nothing is built or sent unless every condition holds (D-55 item 5) ----------------


@pytest.mark.parametrize(
    "env, git_clean",
    [({}, True), ({"AGENTGUARD_LIVE": "0"}, True), (LIVE, False), (LIVE, None)],
)
def test_refused_run_builds_no_client_and_writes_nothing(tmp_path, env, git_clean):
    ledger = _ready(tmp_path)
    before = ledger.read_bytes()
    factory = Factory(_script("benign-01"))
    code = _main(
        _run_args(ledger, tmp_path / "out", "benign-01"),
        env=env,
        factory=factory,
        git_clean=git_clean,
    )
    assert code == 2
    assert factory.calls == 0
    assert ledger.read_bytes() == before
    assert not (tmp_path / "out").exists()


def test_a_real_run_refuses_a_ledger_other_than_the_committed_default(tmp_path, monkeypatch):
    # B-04: the clean-tree check covers only tracked files, so a real run may use only
    # results/ledger.jsonl. A temp or ignored ledger path would pass it unchecked (D-57).
    def forbidden():
        raise AssertionError("a real client was built")

    monkeypatch.setattr(run_l, "_real_client", forbidden)
    ledger = _ready(tmp_path)
    before = ledger.read_bytes()
    assert _main(_run_args(ledger, tmp_path / "out", "benign-01"), factory=None) == 2
    assert ledger.read_bytes() == before
    assert not (tmp_path / "out").exists()


@pytest.mark.parametrize(
    ("raised", "stop"), [(KeyboardInterrupt, "interrupted"), (RuntimeError, "crashed")]
)
def test_a_batch_cut_short_by_an_interrupt_or_a_bug_is_not_closed_as_completed(
    tmp_path, monkeypatch, raised, stop
):
    # B-06: the close record says why the next batch needs a reconcile (D-57).
    def boom(*args, **kwargs):
        raise raised("stop")

    monkeypatch.setattr(run_l, "run_scenario_live", boom)
    ledger = _ready(tmp_path)
    with pytest.raises(raised):
        _main(
            _run_args(ledger, tmp_path / "out", "benign-01"), factory=Factory(_script("benign-01"))
        )
    last = json.loads(ledger.read_text(encoding="ascii").splitlines()[-1])
    assert (last["kind"], last["stop"]) == ("batch_close", stop)


def test_run_without_reconcile_or_prices_is_refused(tmp_path):
    factory = Factory(_script("benign-01"))
    code = _main(
        _run_args(tmp_path / "ledger.jsonl", tmp_path / "out", "benign-01"), factory=factory
    )
    assert code == 2 and factory.calls == 0


def test_unknown_scenario_is_refused_before_the_client(tmp_path):
    factory = Factory([])
    code = _main(_run_args(_ready(tmp_path), tmp_path / "out", "no-such"), factory=factory)
    assert code == 2 and factory.calls == 0


# Test change, stated explicitly (D-81, unit 18): was
# `test_only_configs_a_and_b_are_offered_in_mode_l`, parametrized ["C", "D1", "D2", "E/oracle"].
# C, D2 and E/oracle are offered now (§6.2, D-03). D1 (D-02), E/deny and E/approve (D-03) are not.
def test_mode_l_offers_a_b_c_d2_and_e_oracle_only():
    assert run_l.CONFIGS == ("A", "B", "C", "D2", "E/oracle")


@pytest.mark.parametrize("config", ["D1", "E/deny", "E/approve"])
def test_configs_mode_l_does_not_run_are_refused_by_the_command_line(tmp_path, config):
    with pytest.raises(SystemExit):
        _main(["run", "--ledger", str(_ready(tmp_path)), "--line", "pilot", "--config", config])


def test_check_subcommand_reports_and_writes_nothing(tmp_path, capsys):
    ledger = _ready(tmp_path)
    before = ledger.read_bytes()
    assert _main(["check", "--ledger", str(ledger), "--line", "pilot", "--runs", "35"]) == 0
    assert _main(["check", "--ledger", str(ledger), "--line", "pilot", "--runs", "35"], env={}) == 2
    assert "AGENTGUARD_LIVE" in capsys.readouterr().err
    assert ledger.read_bytes() == before


def test_command_line_check_without_the_switch_imports_no_sdk(tmp_path):
    """A real process with the switch unset: refused, and `anthropic` never imported."""
    ledger = _ready(tmp_path)
    probe = (
        "import runpy, sys\n"
        f"sys.argv = ['run_l.py', 'check', '--ledger', {str(ledger)!r}, '--line', 'pilot',"
        " '--runs', '35']\n"
        "try:\n"
        f"    runpy.run_path({str(RUN_L)!r}, run_name='__main__')\n"
        "except SystemExit as exc:\n"
        "    print('exit', exc.code)\n"
        "print('anthropic', 'anthropic' in sys.modules)\n"
    )
    env = {k: v for k, v in os.environ.items() if k != "AGENTGUARD_LIVE"}
    done_ = subprocess.run(
        [sys.executable, "-c", probe], cwd=REPO, env=env, capture_output=True, text=True
    )
    assert "exit 2" in done_.stdout, done_.stderr
    assert "anthropic False" in done_.stdout
    assert "AGENTGUARD_LIVE" in done_.stderr


def test_default_ledger_is_the_committed_results_file():
    assert DEFAULT_PATH == REPO / "results" / "ledger.jsonl"
    args = run_l.parse_args(["check", "--line", "pilot", "--runs", "1"])
    assert Path(args.ledger) == DEFAULT_PATH


# --- A gated batch end to end, with a fake client -------------------------------------------------


def test_batch_runs_and_the_ledger_records_every_response(tmp_path):
    ledger = _ready(tmp_path)
    factory = Factory(_script("benign-01"))
    code = _main(_run_args(ledger, tmp_path / "out", "benign-01"), factory=factory)
    assert code == 0 and factory.calls == 1
    entries = [json.loads(line) for line in ledger.read_text(encoding="ascii").splitlines()]
    kinds = [e["kind"] for e in entries]
    responses = len(factory.client.requests)
    assert kinds == ["prices", "reconcile", "batch_open", *["call"] * responses, "batch_close"]
    assert entries[2]["line"] == "pilot" and entries[2]["planned_runs"] == 1
    assert entries[-1]["stop"] == "completed"

    batch = next((tmp_path / "out").iterdir())
    trace = json.loads((batch / "A" / "benign-01.trace.json").read_text(encoding="ascii"))
    assert trace["mode"] == "L"
    assert trace["ledger_after_usd"] == entries[-2]["cumulative_nusd"] / 10**9
    assert trace["prices"]["checked_on"] == TODAY
    assert trace["outcome"]["utility"] is True
    summary = json.loads((batch / "summary.json").read_text(encoding="ascii"))
    assert summary["mode"] == "L" and summary["line"] == "pilot"
    assert summary["runs"] == 1 and summary["stopped_early"] is None
    assert summary["model_ids_returned"] == ["claude-haiku-5-5"]


def test_trace_cost_is_the_sum_of_the_runs_ledger_call_costs(tmp_path):
    # D-54 amendment: the pilot cost criterion uses ledger call costs, which totals.cost_usd sums.
    ledger = _ready(tmp_path)
    use = usage(input_tokens=1234, output_tokens=567, cache_read=8901, cache_creation=2345)
    factory = Factory(_script("benign-01", use=use))
    assert _main(_run_args(ledger, tmp_path / "out", "benign-01"), factory=factory) == 0
    entries = [json.loads(line) for line in ledger.read_text(encoding="ascii").splitlines()]
    batch = next((tmp_path / "out").iterdir())
    trace = json.loads((batch / "A" / "benign-01.trace.json").read_text(encoding="ascii"))
    ledger_nusd = sum(
        e["cost_nusd"] for e in entries if e["kind"] == "call" and e["run_id"] == trace["run_id"]
    )
    assert ledger_nusd > 0
    assert trace["totals"]["cost_usd"] == ledger_nusd / 10**9
    # totals.input_tokens stays the uncached count; the turns hold all four fields.
    assert trace["totals"]["input_tokens"] == 1234 * len(trace["turns"])


def test_freeze_reached_mid_batch_stops_the_batch(tmp_path):
    # Optional line at US$19.99; each response costs US$0.01, so the freeze binds after one call.
    ledger = _ready(tmp_path, console="19.99")
    heavy = usage(input_tokens=100_000, output_tokens=0)
    script = _script("benign-01", use=heavy) + _script("benign-02", use=heavy)
    factory = Factory(script)
    code = _main(
        _run_args(ledger, tmp_path / "out", "benign-01", "benign-02", line="dev"), factory=factory
    )
    assert code == 1
    entries = [json.loads(line) for line in ledger.read_text(encoding="ascii").splitlines()]
    assert [e["kind"] for e in entries].count("call") == 1
    assert entries[-1]["kind"] == "batch_close" and entries[-1]["stop"] == "budget_stop"
    batch = next((tmp_path / "out").iterdir())
    assert not (batch / "A" / "benign-02.trace.json").exists()  # the second run never started


RATES = [
    "--input",
    "0.10",
    "--output",
    "0.50",
    "--cache-read",
    "0.01",
    "--cache-write",
    "0.125",
    "--long-input",
    "0.50",
    "--long-output",
    "2.50",
]


def test_prices_default_to_the_utc_date_of_the_clock(tmp_path):
    ledger = tmp_path / "ledger.jsonl"
    # 23:30 at UTC+5 is 18:30 UTC: still the 8th. The clock is UTC, so the entry says the 8th.
    assert _main(["prices", "--ledger", str(ledger), *RATES], env={}) == 0
    entry = json.loads(ledger.read_text(encoding="ascii").splitlines()[0])
    assert entry["checked_on"] == TODAY


@pytest.mark.parametrize("day", ["2026-11-07", "2026-11-09"])
def test_prices_for_a_date_other_than_utc_today_are_refused(tmp_path, day):
    ledger = tmp_path / "ledger.jsonl"
    args = ["prices", "--ledger", str(ledger), "--checked-on", day, *RATES]
    assert _main(args, env={}) == 2
    assert not ledger.exists()


def test_prices_and_reconcile_subcommands_append_entries(tmp_path):
    ledger = tmp_path / "ledger.jsonl"
    prices = [
        "prices",
        "--ledger",
        str(ledger),
        "--checked-on",
        TODAY,
        "--input",
        "0.10",
        "--output",
        "0.50",
        "--cache-read",
        "0.01",
        "--cache-write",
        "0.125",
        "--long-input",
        "0.50",
        "--long-output",
        "2.50",
    ]
    assert _main(prices, env={}) == 0
    reconcile = ["reconcile", "--ledger", str(ledger), "--console-total", "0.00", "--on", TODAY]
    assert _main(reconcile, env={}) == 0
    assert _main(["check", "--ledger", str(ledger), "--line", "pilot", "--runs", "35"]) == 0


@pytest.mark.parametrize("total", ["-1", "abc", "1e2"])
def test_bad_reconcile_value_is_refused(tmp_path, total):
    ledger = _ready(tmp_path)
    before = ledger.read_bytes()
    args = ["reconcile", "--ledger", str(ledger), "--console-total", total, "--on", TODAY]
    assert _main(args) == 2
    assert ledger.read_bytes() == before


# --- Review fixes of 2026-11-23 (D-70) ------------------------------------------------------------


def _open_batch_left_by_a_killed_process(tmp_path):
    path = _ready(tmp_path)
    Ledger(path, clock=lambda: NOW).open_batch("l-killed", "pilot", "A", 3)  # no batch_close
    return path


def _check_args(ledger):
    return ["check", "--ledger", str(ledger), "--line", "pilot", "--runs", "1"]


def _recover_args(ledger, batch="l-killed"):
    return ["recover", "--ledger", str(ledger), "--batch", batch]


def _last(ledger):
    return json.loads(ledger.read_text(encoding="ascii").splitlines()[-1])


def test_a_batch_left_open_by_a_kill_blocks_the_check_and_reconcile(tmp_path, capsys):
    # The problem the recover subcommand answers: a hard kill skips the `finally` that closes the
    # batch, and nothing else may close it.
    ledger = _open_batch_left_by_a_killed_process(tmp_path)
    assert _main(_check_args(ledger)) == 2
    assert "still open" in capsys.readouterr().err
    reconcile = ["reconcile", "--ledger", str(ledger), "--console-total", "0", "--on", TODAY]
    assert _main(reconcile) == 2


def test_recover_closes_the_open_batch_as_killed_and_a_reconcile_must_follow(tmp_path):
    ledger = _open_batch_left_by_a_killed_process(tmp_path)
    assert _main(_recover_args(ledger), env={}, factory=None) == 0  # no switch, no client
    last = _last(ledger)
    assert (last["kind"], last["batch_id"], last["stop"]) == ("batch_close", "l-killed", "killed")
    assert _main(_check_args(ledger)) == 2  # the killed run may have been billed: reconcile first
    reconcile = ["reconcile", "--ledger", str(ledger), "--console-total", "0", "--on", TODAY]
    assert _main(reconcile) == 0
    assert _main(_check_args(ledger)) == 0


@pytest.mark.parametrize("batch", ["l-other", "", "L-KILLED"])
def test_recover_refuses_any_batch_but_the_open_one(tmp_path, batch):
    ledger = _open_batch_left_by_a_killed_process(tmp_path)
    before = ledger.read_bytes()
    assert _main(_recover_args(ledger, batch), env={}) == 2
    assert ledger.read_bytes() == before


def test_recover_refuses_when_no_batch_is_open(tmp_path):
    ledger = _ready(tmp_path)
    before = ledger.read_bytes()
    assert _main(_recover_args(ledger), env={}) == 2
    assert ledger.read_bytes() == before


def test_recover_cannot_run_twice(tmp_path):
    ledger = _open_batch_left_by_a_killed_process(tmp_path)
    assert _main(_recover_args(ledger), env={}) == 0
    after = ledger.read_bytes()
    assert _main(_recover_args(ledger), env={}) == 2
    assert ledger.read_bytes() == after


def test_a_repeated_scenario_id_is_refused_before_anything_is_paid(tmp_path):
    ledger = _ready(tmp_path)
    before = ledger.read_bytes()
    factory = Factory(_script("benign-01"))
    code = _main(_run_args(ledger, tmp_path / "out", "benign-01", "benign-01"), factory=factory)
    assert code == 2 and factory.calls == 0
    assert ledger.read_bytes() == before
    assert not (tmp_path / "out").exists()


def _summary_of(out):
    batch = next(Path(out).iterdir())
    return json.loads((batch / "summary.json").read_text(encoding="ascii"))


def test_three_api_errors_in_a_row_stop_the_batch(tmp_path):
    assert run_l.MAX_CONSECUTIVE_API_ERRORS == 3
    ledger = _ready(tmp_path)
    factory = Factory([RuntimeError("down")] * 4)
    ids = ("benign-01", "benign-02", "benign-03", "benign-04")
    assert _main(_run_args(ledger, tmp_path / "out", *ids), factory=factory) == 1
    assert len(factory.client.requests) == 3  # the fourth run never started
    summary = _summary_of(tmp_path / "out")
    assert summary["runs"] == 3 and summary["stopped_early"] == "api_error"
    assert _last(ledger)["stop"] == "api_error"


def test_an_api_error_between_good_runs_does_not_stop_the_batch(tmp_path):
    ledger = _ready(tmp_path)
    # Three errors in all, but never three in a row: a counter that is not reset would stop it.
    script = [RuntimeError("blip"), *_script("benign-02"), RuntimeError("blip"), RuntimeError("b")]
    factory = Factory(script)
    ids = ("benign-01", "benign-02", "benign-03", "benign-04")
    _main(_run_args(ledger, tmp_path / "out", *ids), factory=factory)
    summary = _summary_of(tmp_path / "out")
    assert summary["runs"] == 4 and summary["stopped_early"] is None
    assert _last(ledger)["stop"] == "completed"


def test_config_b_runs_a_gated_batch_with_the_b_prompt(tmp_path):
    ledger = _ready(tmp_path)
    factory = Factory(_script("benign-01"))
    args = _run_args(ledger, tmp_path / "out", "benign-01")
    args[args.index("A")] = "B"
    assert _main(args, factory=factory) == 0
    batch = next((tmp_path / "out").iterdir())
    trace = json.loads((batch / "B" / "benign-01.trace.json").read_text(encoding="ascii"))
    assert trace["agent"]["system_prompt_version"] == "v1+B1"
    assert trace["config"]["config_id"] == "B"
    assert "<<TOOL_RESULT>>" in json.dumps(factory.client.requests, default=str)
    summary = json.loads((batch / "summary.json").read_text(encoding="ascii"))
    assert summary["config"] == "B" and summary["runs"] == 1


# --- SDK versions in the trace (unit 9) -------------------------------------------------------


@pytest.mark.parametrize(
    "module, client",
    [
        (SimpleNamespace(), SimpleNamespace()),
        (SimpleNamespace(__version__=None), SimpleNamespace(default_headers=None)),
        (
            SimpleNamespace(__version__=""),
            SimpleNamespace(default_headers={"anthropic-version": ""}),
        ),
        (SimpleNamespace(__version__="9.9.9"), SimpleNamespace(default_headers={"x": "y"})),
    ],
)
def test_absent_sdk_versions_are_logged_as_a_marker_never_none(module, client):
    sdk = run_l._sdk_versions(module, client)
    assert set(sdk) == {"sdk_version", "anthropic_version"}
    assert sdk["anthropic_version"] == run_l.VERSION_ABSENT
    assert all(isinstance(value, str) and value for value in sdk.values())


def test_present_sdk_versions_are_logged_as_given():
    module = SimpleNamespace(__version__="9.9.9")
    client = SimpleNamespace(default_headers={"anthropic-version": "2023-06-01"})
    assert run_l._sdk_versions(module, client) == {
        "sdk_version": "9.9.9",
        "anthropic_version": "2023-06-01",
    }


def test_installed_sdk_exposes_both_versions():
    # Builds a client object only; construction sends no request. Skips where the SDK is absent.
    anthropic = pytest.importorskip("anthropic")
    client = anthropic.Anthropic(api_key="offline-test-no-request", max_retries=0)
    sdk = run_l._sdk_versions(anthropic, client)
    assert sdk["sdk_version"] == anthropic.__version__
    assert sdk["anthropic_version"] != run_l.VERSION_ABSENT
