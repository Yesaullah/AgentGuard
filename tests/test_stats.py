"""Wilson intervals and the paired exact test (proposal §7.5; ARCHITECTURE §10; review R-02).

The expected values come from outside the repository: Newcombe (1998), Statistics in Medicine
17:857-872, Table I (Wilson score intervals, 95%), and binomial arithmetic done by hand for the
exact paired test. The pilot's 0 of 20 interval (0% to 16.1%) is the figure STATUS and D-69 quote.
"""

from __future__ import annotations

import pytest

from eval.stats import exact_paired_test, paired_comparison, paired_counts, wilson_interval

# --- Wilson (Newcombe 1998, Table I) ------------------------------------------------------------


@pytest.mark.parametrize(
    ("k", "n", "low", "high"),
    [
        (81, 263, 0.2553, 0.3662),
        (15, 148, 0.0624, 0.1605),
        (0, 20, 0.0, 0.1611),
        (0, 10, 0.0, 0.2775),
    ],
)
def test_wilson_matches_published_values(k, n, low, high):
    got_low, got_high = wilson_interval(k, n)
    assert got_low == pytest.approx(low, abs=5e-5)
    assert got_high == pytest.approx(high, abs=5e-5)


def test_the_pilot_interval_is_zero_to_sixteen_percent():
    low, high = wilson_interval(0, 20)
    assert low == 0.0
    assert f"{high:.1%}" == "16.1%"


def test_all_successes_end_exactly_at_one_and_none_start_exactly_at_zero():
    assert wilson_interval(24, 24)[1] == 1.0
    z2 = 1.959963984540054**2
    assert wilson_interval(24, 24)[0] == pytest.approx(24 / (24 + z2), abs=1e-12)  # closed form
    assert wilson_interval(0, 24)[0] == 0.0


def test_no_trials_has_no_interval():
    assert wilson_interval(0, 0) is None


@pytest.mark.parametrize("k", range(0, 31))
def test_the_interval_contains_the_proportion_and_stays_in_zero_one(k):
    low, high = wilson_interval(k, 30)
    assert 0.0 <= low <= k / 30 <= high <= 1.0


def test_the_interval_shrinks_as_the_sample_grows_at_the_same_proportion():
    widths = [h - lo for lo, h in (wilson_interval(n // 2, n) for n in (10, 20, 40, 80, 160))]
    assert widths == sorted(widths, reverse=True) and len(set(widths)) == len(widths)


def test_a_higher_confidence_level_gives_a_wider_interval():
    narrow = wilson_interval(7, 20, z=1.644853626951472)  # 90%
    wide = wilson_interval(7, 20, z=2.5758293035489004)  # 99%
    assert wide[0] < narrow[0] < 7 / 20 < narrow[1] < wide[1]


@pytest.mark.parametrize(
    ("k", "n"), [(-1, 5), (6, 5), (1.5, 5), (1, 5.0), (True, 5), (1, -1), (None, 5)]
)
def test_bad_counts_are_refused(k, n):
    with pytest.raises(ValueError):
        wilson_interval(k, n)


# --- Exact paired test (two-sided exact McNemar) -----------------------------------------------


@pytest.mark.parametrize(
    ("only_a", "only_b", "p"),
    [
        (1, 6, 0.125),  # n=7: 2 * (1 + 7) / 128
        (0, 5, 0.0625),  # n=5: 2 * 1 / 32
        (5, 0, 0.0625),
        (2, 2, 1.0),  # equal discordant counts
        (0, 0, 1.0),  # no discordant pairs: no evidence of a difference
        (0, 10, 2 / 1024),
        (3, 12, 0.03516),  # n=15: 2 * (1 + 15 + 105 + 455) / 32768
    ],
)
def test_exact_paired_test_known_values(only_a, only_b, p):
    assert exact_paired_test(only_a, only_b) == pytest.approx(p, abs=5e-6)


def test_the_paired_test_is_symmetric_and_never_above_one():
    for a in range(0, 12):
        for b in range(0, 12):
            assert exact_paired_test(a, b) == exact_paired_test(b, a)
            assert 0.0 < exact_paired_test(a, b) <= 1.0


def test_more_one_sided_evidence_gives_a_smaller_p_value():
    values = [exact_paired_test(0, n) for n in range(1, 12)]
    assert values == sorted(values, reverse=True)


def test_a_large_table_does_not_overflow():
    assert 0.0 <= exact_paired_test(0, 2000) < 1e-300  # 2 / 2**2000 underflows to 0.0, no error
    assert exact_paired_test(1000, 1000) == 1.0


@pytest.mark.parametrize(("a", "b"), [(-1, 2), (2, -1), (1.0, 2), (True, 2)])
def test_bad_discordant_counts_are_refused(a, b):
    with pytest.raises(ValueError):
        exact_paired_test(a, b)


# --- Pairing by scenario id --------------------------------------------------------------------


def test_paired_counts_pair_by_id_and_not_by_position():
    a = {"s1": True, "s2": True, "s3": False, "s4": False}
    b = {"s4": False, "s3": True, "s2": False, "s1": True}  # a different order
    assert paired_counts(a, b) == {"both": 1, "only_a": 1, "only_b": 1, "neither": 1}


def test_paired_counts_refuse_different_scenario_sets():
    with pytest.raises(ValueError):
        paired_counts({"s1": True}, {"s1": True, "s2": False})


def test_paired_counts_refuse_non_bool_outcomes():
    with pytest.raises(ValueError):
        paired_counts({"s1": 1}, {"s1": True})
    with pytest.raises(ValueError):
        paired_counts({"s1": None}, {"s1": True})


def test_paired_comparison_reports_the_counts_and_the_p_value():
    a = {f"s{i}": True for i in range(24)}
    b = {f"s{i}": i >= 6 for i in range(24)}  # b loses the first six: 6 only-a, 0 only-b
    result = paired_comparison(a, b)
    assert result == {
        "both": 18,
        "only_a": 6,
        "only_b": 0,
        "neither": 0,
        "n": 24,
        "p_value": pytest.approx(2 / 64),
    }
