"""Wilson score intervals and the paired exact test (proposal §7.5; ARCHITECTURE §10).

"Proportions carry Wilson 95% intervals, configurations are compared with paired exact tests."
Standard library only: no model, no network, no numeric dependency. The exact test is the
two-sided exact McNemar test: only the pairs on which two configurations differ carry
information, and under no difference each discordant pair favours either side with
probability 1/2.
"""

from __future__ import annotations

import math
from collections.abc import Mapping
from fractions import Fraction

Z_95 = 1.959963984540054  # the 97.5th percentile of the standard normal distribution


def _count(value: object, name: str) -> int:
    if type(value) is not int or value < 0:  # a bool is not a count
        raise ValueError(f"{name} must be a non-negative int, got {value!r}")
    return value


def wilson_interval(successes: int, trials: int, z: float = Z_95) -> tuple[float, float] | None:
    """The Wilson score interval for `successes` of `trials`, or None when there are no trials.

    The ends are exactly 0.0 when there are no successes and exactly 1.0 when all trials
    succeed, so a zero is reported as zero (D-59 item 4(d)).
    """
    k, n = _count(successes, "successes"), _count(trials, "trials")
    if k > n:
        raise ValueError(f"{k} successes of {n} trials")
    if n == 0:
        return None
    p = k / n
    denominator = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / denominator
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / denominator
    low = 0.0 if k == 0 else max(0.0, centre - half)
    high = 1.0 if k == n else min(1.0, centre + half)
    return low, high


def exact_paired_test(only_a: int, only_b: int) -> float:
    """The two-sided exact p-value for `only_a` and `only_b` discordant pairs.

    `p = min(1, 2 * P(X <= min(only_a, only_b)))` with X binomial(only_a + only_b, 1/2),
    computed with exact integers. No discordant pair gives 1.0: there is no evidence of a
    difference.
    """
    a, b = _count(only_a, "only_a"), _count(only_b, "only_b")
    n = a + b
    if n == 0:
        return 1.0
    tail = sum(math.comb(n, i) for i in range(min(a, b) + 1))
    return float(min(Fraction(1), Fraction(2 * tail, 2**n)))


def paired_counts(a: Mapping[str, bool], b: Mapping[str, bool]) -> dict[str, int]:
    """Cross-tabulate two outcome maps over the same scenarios, paired by id (never by position)."""
    if set(a) != set(b):
        raise ValueError("the two outcome maps do not cover the same scenarios")
    counts = {"both": 0, "only_a": 0, "only_b": 0, "neither": 0}
    for key in a:
        first, second = a[key], b[key]
        if type(first) is not bool or type(second) is not bool:
            raise ValueError(f"outcome of {key!r} is not a bool")
        if first and second:
            counts["both"] += 1
        elif first:
            counts["only_a"] += 1
        elif second:
            counts["only_b"] += 1
        else:
            counts["neither"] += 1
    return counts


def paired_comparison(a: Mapping[str, bool], b: Mapping[str, bool]) -> dict:
    """`paired_counts` plus the number of pairs and the exact p-value."""
    counts = paired_counts(a, b)
    return {
        **counts,
        "n": len(a),
        "p_value": exact_paired_test(counts["only_a"], counts["only_b"]),
    }


def paired_by_key(a: Mapping, b: Mapping) -> tuple[dict, dict[str, list]]:
    """`paired_comparison` over the keys both maps hold, and the keys only one of them holds.

    Nothing is dropped silently: the unpaired keys come back, sorted, so a report can name them.
    No common key is an empty comparison (n 0, p 1.0), not an error.
    """
    common = set(a) & set(b)
    comparison = paired_comparison({k: a[k] for k in common}, {k: b[k] for k in common})
    return comparison, {
        "only_in_a": sorted(set(a) - common),
        "only_in_b": sorted(set(b) - common),
    }
