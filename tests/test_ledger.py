"""Spend ledger, per-call budget check and pre-run check (D-30, D-54 item 12, D-55 + amendment).

Every ledger here lives in `tmp_path`. No test reads or writes `results/ledger.jsonl`, and no test
sets `AGENTGUARD_LIVE`: the check takes an env mapping.
"""

from __future__ import annotations

import json
import os
from decimal import Decimal

import pytest

from eval import ledger as ledger_mod
from eval.ledger import (
    HARD_CAP_USD,
    LINES,
    REQUIRED_LINES,
    RUN_RESERVE_USD,
    BudgetStop,
    Ledger,
    LedgerError,
    Prices,
    call_cost_nusd,
    cost_bound_nusd,
    preflight,
)
from tests.fake_client import calls, done, to_response, usage

TODAY = "2026-11-08"
NOW = TODAY + "T09:00:00Z"
LIVE = {"AGENTGUARD_LIVE": "1"}
PRICES = Prices(
    input=Decimal("0.10"),
    output=Decimal("0.50"),
    cache_read=Decimal("0.01"),
    cache_write=Decimal("0.125"),
    long_input=Decimal("0.50"),
    long_output=Decimal("2.50"),
    checked_on=TODAY,
)


def _usage(input_tokens=0, output_tokens=0, cache_read=0, cache_creation=0) -> dict:
    return usage(input_tokens, output_tokens, cache_read, cache_creation)


def _ledger(tmp_path, *, prices=True, console="0", **kwargs) -> Ledger:
    tmp_path.mkdir(parents=True, exist_ok=True)
    led = Ledger(tmp_path / "ledger.jsonl", clock=lambda: NOW, **kwargs)
    if prices:
        led.add_prices(PRICES)
    if console is not None:
        led.reconcile(console, on=TODAY)
    return led


def _check(tmp_path, *, env=LIVE, line="pilot", runs=35, git_clean=True, today=TODAY):
    return preflight(
        tmp_path / "ledger.jsonl",
        env=env,
        line=line,
        planned_runs=runs,
        today=today,
        git_clean=git_clean,
    )


def _response(**use):
    return to_response(calls(use=_usage(**use)))


# --- Constants (D-54 item 12, D-55 item 1) --------------------------------------------------------


def test_budget_lines_and_required_lines():
    assert LINES == ("pilot", "dev", "main", "agentdojo", "redteam", "reserve")
    assert REQUIRED_LINES == frozenset({"pilot", "main"})
    assert HARD_CAP_USD == Decimal("30") and RUN_RESERVE_USD == Decimal("0.34")


def test_run_reserve_covers_twenty_worst_case_turns():
    worst_turn = cost_bound_nusd(100_000, PRICES)
    assert worst_turn == 16_596_000  # US$0.016596
    assert 20 * worst_turn <= RUN_RESERVE_USD * 10**9


# --- Cost (D-55 item 2 and amendment) -------------------------------------------------------------


@pytest.mark.parametrize(
    "use, nusd, flagged",
    [
        (_usage(1000, 100, 2000, 3000), 545_000, False),
        (_usage(100_000, 0), 10_000_000, False),  # exactly 100K: standard tier
        (_usage(100_001, 0), 50_000_500, True),  # over 100K: every token at the long rates
        (_usage(1, 10, 50_000, 50_000), 56_275_500, True),  # cache write at 1.25 x 0.50
        (_usage(0, 0), 0, False),
        (_usage(1, 0), 100, False),
        (_usage(0, 0, 1, 0), 10, False),
    ],
)
def test_call_cost_vectors(use, nusd, flagged):
    assert call_cost_nusd(use, PRICES) == (nusd, flagged)


def test_cost_rounds_up_never_down():
    odd = Prices(**{**PRICES.__dict__, "input": Decimal("0.0000001")})
    assert call_cost_nusd(_usage(1, 0), odd) == (1, False)


@pytest.mark.parametrize(
    "bound, nusd",
    [
        (100_000, 16_596_000),
        (100_001, 82_980_625),  # 100,001 x 0.625 + 8,192 x 2.50
        (0, 4_096_000),
    ],
)
def test_cost_bound_uses_the_cache_write_rate_of_its_tier(bound, nusd):
    assert cost_bound_nusd(bound, PRICES) == nusd


@pytest.mark.parametrize("bad", [-1, True, 1.5, "10", None])
def test_cost_bound_rejects_a_bad_token_count(bad):
    with pytest.raises((TypeError, ValueError)):
        cost_bound_nusd(bad, PRICES)


# --- Ledger file: append-only, hash-chained (D-55 item 2) -----------------------------------------


def test_entries_are_canonical_lines_chained_by_hash(tmp_path):
    led = _ledger(tmp_path)
    led.open_batch("b1", "pilot", "A", 35)
    led.record("run-1", _response(input_tokens=1000, output_tokens=100))
    lines = (tmp_path / "ledger.jsonl").read_text(encoding="ascii").splitlines()
    entries = [json.loads(line) for line in lines]
    assert [e["seq"] for e in entries] == [1, 2, 3, 4]
    assert entries[0]["prev_sha256"] == "0" * 64
    for prev_line, entry in zip(lines, entries[1:], strict=False):
        assert entry["prev_sha256"] == ledger_mod.line_sha256(prev_line)
    assert [e["kind"] for e in entries] == ["prices", "reconcile", "batch_open", "call"]


def test_reload_restores_the_same_state(tmp_path):
    led = _ledger(tmp_path)
    led.open_batch("b1", "pilot", "A", 35)
    led.record("run-1", _response(input_tokens=1000, output_tokens=100))
    again = Ledger(tmp_path / "ledger.jsonl", clock=lambda: NOW)
    assert again.cumulative_nusd == led.cumulative_nusd == 150_000
    assert again.open_batch_id == "b1"


def _rewrite(path, transform):
    lines = path.read_text(encoding="ascii").splitlines(keepends=True)
    path.write_text("".join(transform(lines)), encoding="ascii", newline="")


def _tampered_cost(lines):
    entry = json.loads(lines[3])
    entry["cost_nusd"] = 1
    from guard.serialize import canonical_json

    return [*lines[:3], canonical_json(entry) + "\n", *lines[4:]]


@pytest.mark.parametrize(
    "transform",
    [
        _tampered_cost,
        lambda lines: [*lines[:2], *lines[3:]],  # a line removed
        lambda lines: [lines[1], lines[0], *lines[2:]],  # reordered
        lambda lines: [*lines[:-1], lines[-1].rstrip("\n")],  # last line cut
        lambda lines: [*lines[:-1], lines[-1][:20] + "\n"],  # last line truncated
        lambda lines: [*lines, "\n"],  # blank line
        lambda lines: [*lines, "not json\n"],
        lambda lines: [lines[0].replace('"seq":1', '"seq":1 '), *lines[1:]],  # not canonical
    ],
)
def test_tampered_reordered_or_truncated_ledger_is_refused(tmp_path, transform):
    led = _ledger(tmp_path)
    led.open_batch("b1", "pilot", "A", 35)
    led.record("run-1", _response(input_tokens=1000, output_tokens=100))
    _rewrite(tmp_path / "ledger.jsonl", transform)
    with pytest.raises(LedgerError):
        Ledger(tmp_path / "ledger.jsonl", clock=lambda: NOW)
    assert any("ledger" in p for p in _check(tmp_path))


def test_recorded_cumulative_must_recompute(tmp_path):
    led = _ledger(tmp_path)
    led.open_batch("b1", "pilot", "A", 35)
    led.record("run-1", _response(input_tokens=1000))

    def wrong_total(lines):
        from guard.serialize import canonical_json

        entry = json.loads(lines[-1])
        entry["cumulative_nusd"] += 1
        prefix = lines[:-1]
        return [*prefix, canonical_json(entry) + "\n"]

    _rewrite(tmp_path / "ledger.jsonl", wrong_total)
    with pytest.raises(LedgerError):
        Ledger(tmp_path / "ledger.jsonl", clock=lambda: NOW)


def test_missing_file_is_an_empty_ledger(tmp_path):
    led = Ledger(tmp_path / "ledger.jsonl", clock=lambda: NOW)
    assert led.cumulative_nusd == 0 and led.prices is None
    assert not (tmp_path / "ledger.jsonl").exists()


def test_first_write_creates_a_missing_folder(tmp_path):
    # A fresh clone has no results/ folder; the first `run_l.py prices` must still write.
    path = tmp_path / "results" / "ledger.jsonl"
    led = Ledger(path, clock=lambda: NOW)
    assert not path.parent.exists()  # loading alone creates nothing
    led.add_prices(PRICES)
    assert Ledger(path, clock=lambda: NOW).prices == PRICES


def test_failed_write_changes_nothing_in_memory_and_breaks_the_ledger(tmp_path, monkeypatch):
    led = _ledger(tmp_path)
    led.open_batch("b1", "pilot", "A", 35)

    def fail(_fd):
        raise OSError("disk full")

    monkeypatch.setattr(ledger_mod.os, "fsync", fail)
    with pytest.raises(OSError):
        led.record("run-1", _response(input_tokens=1000))
    monkeypatch.setattr(ledger_mod.os, "fsync", os.fsync)
    assert led.cumulative_nusd == 0
    with pytest.raises(BudgetStop):
        led.authorize(10)


# --- Batches and records (D-55 items 3, 4) --------------------------------------------------------


def test_record_returns_cost_and_updates_cumulative(tmp_path):
    led = _ledger(tmp_path)
    led.open_batch("b1", "pilot", "A", 35)
    cost = led.record("run-1", _response(input_tokens=1000, output_tokens=100, cache_read=2000))
    assert cost == pytest.approx(0.00017)
    assert led.cumulative_usd == pytest.approx(0.00017)
    entry = led.entries[-1]
    assert entry["run_id"] == "run-1" and entry["batch_id"] == "b1"
    assert entry["usage"] == _usage(1000, 100, 2000, 0)
    assert entry["model"] == "claude-haiku-5-5"
    assert entry["request_id"].startswith("req_")


def test_record_and_authorize_need_an_open_batch(tmp_path):
    led = _ledger(tmp_path)
    with pytest.raises(LedgerError):
        led.record("run-1", _response(input_tokens=1))
    with pytest.raises(BudgetStop):
        led.authorize(10)


def test_authorize_needs_prices(tmp_path):
    led = _ledger(tmp_path, prices=False)
    led.open_batch("b1", "pilot", "A", 35)
    with pytest.raises(BudgetStop):
        led.authorize(10)


def test_batch_cannot_open_twice_or_close_unopened(tmp_path):
    led = _ledger(tmp_path)
    with pytest.raises(LedgerError):
        led.close_batch("completed")
    led.open_batch("b1", "pilot", "A", 35)
    with pytest.raises(LedgerError):
        led.open_batch("b2", "pilot", "A", 35)
    with pytest.raises(LedgerError):
        led.reconcile("0", on=TODAY)  # no reconcile while a batch is open
    led.close_batch("completed")
    assert led.open_batch_id is None


@pytest.mark.parametrize("line", ["", "Pilot", "other"])
def test_unknown_budget_line_is_refused(tmp_path, line):
    led = _ledger(tmp_path)
    with pytest.raises(LedgerError):
        led.open_batch("b1", line, "A", 35)


def test_hard_cap_boundary_is_inclusive(tmp_path):
    # 29.983404 + 0.016596 = 30 exactly: allowed. One nano-dollar more: refused.
    led = _ledger(tmp_path, console="29.983404")
    led.open_batch("b1", "pilot", "A", 1)
    led.authorize(100_000)
    led2 = _ledger(tmp_path / "x", console="29.983404001")
    led2.open_batch("b1", "pilot", "A", 1)
    with pytest.raises(BudgetStop):
        led2.authorize(100_000)


def test_freeze_stops_optional_lines_at_twenty_but_not_required_ones(tmp_path):
    led = _ledger(tmp_path, console="19.999999999")
    led.open_batch("b1", "dev", "A", 1)
    led.authorize(10)
    for line, allowed in (("dev", False), ("agentdojo", False), ("pilot", True), ("main", True)):
        other = _ledger(tmp_path / line, console="20")
        other.open_batch("b1", line, "A", 1)
        if allowed:
            other.authorize(10)
        else:
            with pytest.raises(BudgetStop):
                other.authorize(10)


def test_bound_over_100k_uses_the_long_rates_in_authorize(tmp_path):
    led = _ledger(tmp_path, console="29.92")  # 0.08 left: enough for 100K, not for 100,001
    led.open_batch("b1", "pilot", "A", 1)
    led.authorize(100_000)
    with pytest.raises(BudgetStop):
        led.authorize(100_001)


# --- Reserves and reconcile (D-54 item 8, D-55 amendment) -----------------------------------------


class Timeout(Exception):
    pass


class StatusError(Exception):
    pass


def test_unknown_cost_failure_books_a_reserve_at_the_bound(tmp_path):
    led = _ledger(tmp_path)
    led.open_batch("b1", "pilot", "A", 35)
    led.reserve("run-1", Timeout("slow"), 100_000)
    entry = led.entries[-1]
    assert entry["kind"] == "reserve" and entry["cost_nusd"] == 16_596_000
    assert entry["error"] == "Timeout"
    assert led.cumulative_nusd == 16_596_000


def test_failure_the_classifier_marks_unbilled_books_nothing(tmp_path):
    led = _ledger(tmp_path, unknown_cost=lambda error: not isinstance(error, StatusError))
    led.open_batch("b1", "pilot", "A", 35)
    count = len(led.entries)
    led.reserve("run-1", StatusError("400"), 100_000)
    assert len(led.entries) == count and led.cumulative_nusd == 0


def test_default_classifier_books_a_reserve_for_any_failure(tmp_path):
    led = _ledger(tmp_path)
    led.open_batch("b1", "pilot", "A", 35)
    led.reserve("run-1", StatusError("400"), 0)
    assert led.entries[-1]["kind"] == "reserve"


def _with_call_and_reserve(tmp_path):
    led = _ledger(tmp_path)
    led.open_batch("b1", "pilot", "A", 35)
    led.record("run-1", _response(input_tokens=100_000))  # US$0.01
    led.reserve("run-2", Timeout("slow"), 100_000)  # US$0.016596
    led.close_batch("completed")
    return led


@pytest.mark.parametrize(
    "console, expected",
    [
        ("0.01", 10_000_000),  # unbilled failure: the reserve leaves the total
        ("0.005", 10_000_000),  # console behind the ledger: never below the call total
        ("0.02", 20_000_000),  # console ahead: never below the console
    ],
)
def test_reconcile_settles_reserves_and_takes_the_larger_total(tmp_path, console, expected):
    led = _with_call_and_reserve(tmp_path)
    assert led.cumulative_nusd == 26_596_000
    led.reconcile(console, on=TODAY)
    assert led.cumulative_nusd == expected
    assert Ledger(tmp_path / "ledger.jsonl", clock=lambda: NOW).cumulative_nusd == expected


def test_reconcile_never_lowers_the_total_below_either_side(tmp_path):
    led = _with_call_and_reserve(tmp_path)
    led.reconcile("0.0", on=TODAY)
    assert led.cumulative_nusd == 10_000_000


def test_spend_after_a_reconcile_adds_to_it(tmp_path):
    led = _with_call_and_reserve(tmp_path)
    led.reconcile("0.02", on=TODAY)
    led.open_batch("b2", "pilot", "A", 1)
    led.record("run-3", _response(input_tokens=50_000))  # US$0.005
    led.reserve("run-4", Timeout("slow"), 0)  # US$0.004096
    assert led.cumulative_nusd == 20_000_000 + 5_000_000 + 4_096_000


def test_a_console_that_has_not_caught_up_cannot_lower_confirmed_spend(tmp_path):
    # D-55 amendment (D-57): reconcile US$19.99, spend US$0.01, reconcile the same console figure.
    led = _ledger(tmp_path, console="19.99")
    assert led.cumulative_nusd == 19_990_000_000
    led.open_batch("b1", "dev", "A", 1)
    led.record("run-1", _response(input_tokens=100_000))  # US$0.01
    led.close_batch("completed")
    led.reconcile("19.99", on=TODAY)  # the console still shows the old figure
    assert led.cumulative_nusd == 20_000_000_000
    assert Ledger(tmp_path / "ledger.jsonl", clock=lambda: NOW).cumulative_nusd == 20_000_000_000
    assert any("freeze" in problem for problem in _check(tmp_path, line="dev"))


def test_reconcile_never_goes_below_the_previous_reconciled_figure(tmp_path):
    led = _ledger(tmp_path, console="5")
    led.reconcile("3", on=TODAY)
    assert led.cumulative_nusd == 5_000_000_000


def test_a_console_total_ahead_of_the_floor_is_taken(tmp_path):
    led = _ledger(tmp_path, console="5")
    led.open_batch("b1", "pilot", "A", 1)
    led.record("run-1", _response(input_tokens=100_000))  # US$0.01
    led.close_batch("completed")
    led.reconcile("5.5", on=TODAY)
    assert led.cumulative_nusd == 5_500_000_000


def test_a_reserve_is_still_settled_by_a_reconcile_after_a_floor(tmp_path):
    led = _ledger(tmp_path, console="5")
    led.open_batch("b1", "pilot", "A", 1)
    led.reserve("run-1", Timeout("slow"), 100_000)  # US$0.016596, unconfirmed
    led.close_batch("crashed")
    assert led.cumulative_nusd == 5_016_596_000
    led.reconcile("5", on=TODAY)  # the console shows no charge: the reserve leaves the total
    assert led.cumulative_nusd == 5_000_000_000


# --- A second writer is caught at the next call (D-55 amendment, D-57) ---------------------------


def _two_writers(tmp_path):
    first = _ledger(tmp_path)
    second = Ledger(tmp_path / "ledger.jsonl", clock=lambda: NOW)  # loaded before `first` writes
    return first, second


def test_a_second_writer_stops_authorize_and_appends_nothing(tmp_path):
    first, second = _two_writers(tmp_path)
    for led in (first, second):
        assert led.open_batch_id is None
    first.open_batch("b1", "pilot", "A", 1)
    path = tmp_path / "ledger.jsonl"
    before = path.read_bytes()
    with pytest.raises(BudgetStop):
        second.authorize(1000)
    with pytest.raises(LedgerError):
        second.open_batch("b2", "pilot", "A", 1)
    assert path.read_bytes() == before  # the second instance wrote nothing


def test_two_instances_cannot_both_open_a_batch_and_spend_against_one_balance(tmp_path):
    # The reviewer's probe: two processes pass the pre-run check at US$29.66 and both start a batch.
    first = _ledger(tmp_path, console="29.66")
    second = Ledger(tmp_path / "ledger.jsonl", clock=lambda: NOW)  # loaded at the same balance
    first.open_batch("b1", "pilot", "A", 1)
    with pytest.raises(LedgerError):
        second.open_batch("b2", "pilot", "A", 1)  # the same seq would have been written twice
    first.authorize(1000)
    first.record("run-1", _response(input_tokens=1000))
    with pytest.raises(BudgetStop):
        second.authorize(1000)


def test_a_file_changed_from_outside_stops_authorize(tmp_path):
    led = _ledger(tmp_path)
    led.open_batch("b1", "pilot", "A", 1)
    led.authorize(1000)
    with open(tmp_path / "ledger.jsonl", "ab") as handle:
        handle.write(b"\n")
    with pytest.raises(BudgetStop):
        led.authorize(1000)


def test_a_file_cut_from_outside_stops_authorize(tmp_path):
    led = _ledger(tmp_path)
    led.open_batch("b1", "pilot", "A", 1)
    path = tmp_path / "ledger.jsonl"
    path.write_bytes(path.read_bytes()[:-5])
    with pytest.raises(BudgetStop):
        led.authorize(1000)


def test_a_single_writers_own_appends_never_trip_the_size_check(tmp_path):
    led = _ledger(tmp_path)
    led.open_batch("b1", "pilot", "A", 1)
    for number in range(20):
        led.authorize(1000)
        led.record(f"run-{number}", _response(input_tokens=1000))
    led.close_batch("completed")
    led.reconcile("1", on=TODAY)
    reloaded = Ledger(tmp_path / "ledger.jsonl", clock=lambda: NOW)
    assert reloaded.cumulative_nusd == led.cumulative_nusd


@pytest.mark.parametrize("bad", ["-1", "abc", "", "1e3", "0.1234567891", "NaN"])
def test_reconcile_rejects_a_bad_console_total(tmp_path, bad):
    led = _ledger(tmp_path)
    with pytest.raises(LedgerError):
        led.reconcile(bad, on=TODAY)


# --- Pre-run check (D-55 item 5) ------------------------------------------------------------------


def _ready(tmp_path):
    _ledger(tmp_path)
    return tmp_path


def test_preflight_passes_when_every_condition_holds(tmp_path):
    assert _check(_ready(tmp_path)) == []


@pytest.mark.parametrize(
    "env",
    [
        {},
        {"AGENTGUARD_LIVE": "0"},
        {"AGENTGUARD_LIVE": "true"},
        {"AGENTGUARD_LIVE": " 1"},
        {"AGENTGUARD_LIVE": "1\n"},
    ],
)
def test_preflight_needs_the_live_switch_exactly(tmp_path, env):
    problems = _check(_ready(tmp_path), env=env)
    assert any("AGENTGUARD_LIVE" in p for p in problems)


@pytest.mark.parametrize("git_clean", [False, None])
def test_preflight_needs_a_clean_tree(tmp_path, git_clean):
    assert any("clean" in p for p in _check(_ready(tmp_path), git_clean=git_clean))


def test_preflight_refuses_an_open_batch(tmp_path):
    led = _ledger(tmp_path)
    led.open_batch("b1", "pilot", "A", 35)
    assert any("open" in p for p in _check(tmp_path))


def test_preflight_needs_a_reconcile_after_the_last_batch(tmp_path):
    led = _ledger(tmp_path)
    led.open_batch("b1", "pilot", "A", 35)
    led.close_batch("completed")
    assert any("reconcile" in p for p in _check(tmp_path))
    led.reconcile("0", on=TODAY)
    assert _check(tmp_path) == []


def test_preflight_needs_a_reconcile_at_all(tmp_path):
    _ledger(tmp_path, console=None)
    assert any("reconcile" in p for p in _check(tmp_path))


def test_preflight_needs_prices_checked_today(tmp_path):
    _ledger(tmp_path)
    assert any("prices" in p for p in _check(tmp_path, today="2026-11-09"))
    _ledger(tmp_path / "none", prices=False)
    assert any("prices" in p for p in _check(tmp_path / "none"))


def test_preflight_needs_room_for_one_run_reserve(tmp_path):
    _ledger(tmp_path, console="29.66")
    assert _check(tmp_path, runs=1) == []  # 29.66 + 0.34 = 30
    _ledger(tmp_path / "over", console="29.660000001")
    assert any("reserve" in p for p in _check(tmp_path / "over", runs=1))


def test_preflight_needs_room_for_the_planned_runs(tmp_path):
    _ledger(tmp_path, console="29")
    assert _check(tmp_path, runs=33) == []  # 0.99 <= 1.00
    assert any("planned" in p for p in _check(tmp_path, runs=34))  # 1.02 > 1.00


def test_preflight_freezes_optional_lines_at_twenty(tmp_path):
    _ledger(tmp_path, console="20")
    assert any("freeze" in p for p in _check(tmp_path, line="dev", runs=1))
    assert _check(tmp_path, line="main", runs=1) == []


@pytest.mark.parametrize("line, runs", [("other", 1), ("pilot", 0), ("pilot", -1), ("pilot", True)])
def test_preflight_refuses_a_bad_batch(tmp_path, line, runs):
    assert _check(_ready(tmp_path), line=line, runs=runs) != []


def test_preflight_writes_nothing(tmp_path):
    _ready(tmp_path)
    before = (tmp_path / "ledger.jsonl").read_bytes()
    _check(tmp_path, env={})
    _check(tmp_path)
    assert (tmp_path / "ledger.jsonl").read_bytes() == before


def test_preflight_reports_every_problem_at_once(tmp_path):
    problems = _check(tmp_path, env={}, git_clean=False)
    assert len(problems) >= 4  # switch, tree, reconcile, prices


# --- The ledger protocol the harness uses ---------------------------------------------------------


def test_prices_block_is_the_section_9_2_shape(tmp_path):
    led = _ledger(tmp_path)
    assert led.prices_block() == {
        "input_per_mtok_usd": 0.10,
        "output_per_mtok_usd": 0.50,
        "cache_read_per_mtok_usd": 0.01,
        "cache_write_5m_per_mtok_usd": 0.125,
        "checked_on": TODAY,
    }


def test_end_turn_response_records_like_any_other(tmp_path):
    led = _ledger(tmp_path)
    led.open_batch("b1", "pilot", "A", 1)
    cost = led.record("run-1", to_response(done(use=_usage(10, 10))))
    assert cost == pytest.approx(10 * 0.10e-6 + 10 * 0.50e-6)
