"""Standard-library SVG bar charts for the Mode W report (D-88, ARCHITECTURE v0.45).

Deterministic: fixed sizes, inputs in the given order, numbers formatted with fixed precision, text
escaped. No script, no external reference, no dependency. Tables stay the primary output.
"""

from __future__ import annotations

from collections.abc import Sequence


def escape(text: str) -> str:
    """XML text escaping (not `xml.sax`: importing that loads the network modules)."""
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


PALETTE = ("#1f6f8b", "#d1495b", "#edae49", "#66a182", "#8a6fb0", "#6c757d")
LEFT, RIGHT, TOP, BOTTOM = 56, 16, 40, 56
PLOT_H = 220
GROUP_W = 74


def _n(value: float) -> str:
    return f"{value:.2f}"


def bar_chart(
    title: str,
    categories: Sequence[str],
    series: Sequence[tuple[str, Sequence[float]]],
    *,
    intervals: Sequence[Sequence[tuple[float, float] | None]] | None = None,
    stacked: bool = False,
    y_max: float = 1.0,
) -> str:
    """A grouped (or stacked) bar chart as one SVG string.

    `series` is `[(name, values per category)]`; every series must have one value per category.
    `intervals[i][j]` is an optional `(low, high)` whisker for series i, category j (grouped only).
    """
    if not categories or not series or y_max <= 0:
        raise ValueError("a chart needs categories, at least one series and a positive y_max")
    for name, values in series:
        if len(values) != len(categories):
            raise ValueError(
                f"series {name!r} has {len(values)} values for {len(categories)} categories"
            )
    if intervals is not None:
        if len(intervals) != len(series) or any(len(row) != len(categories) for row in intervals):
            raise ValueError("intervals must match the series and the categories")
        if stacked:
            raise ValueError("a stacked chart has no intervals")
    count = len(categories)
    width = LEFT + RIGHT + GROUP_W * count
    height = TOP + PLOT_H + BOTTOM
    base = TOP + PLOT_H

    def y(value: float) -> float:
        return base - PLOT_H * min(max(value, 0.0), y_max) / y_max

    out = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" '
        f'viewBox="0 0 {width} {height}" font-family="sans-serif" font-size="11">',
        f'<rect width="{width}" height="{height}" fill="#ffffff"/>',
        f'<text x="{LEFT}" y="22" font-size="13" font-weight="bold">{escape(title)}</text>',
    ]
    for tick in range(5):
        value = y_max * tick / 4
        out.append(
            f'<line x1="{LEFT}" y1="{_n(y(value))}" x2="{width - RIGHT}" '
            f'y2="{_n(y(value))}" stroke="#dddddd"/>'
        )
        out.append(
            f'<text x="{LEFT - 6}" y="{_n(y(value) + 4)}" text-anchor="end">{value:.2f}</text>'
        )
    inner = GROUP_W - 14
    for j, category in enumerate(categories):
        left = LEFT + GROUP_W * j + 7
        if stacked:
            top = 0.0
            for i, (_, values) in enumerate(series):
                bottom, top = top, top + values[j]
                out.append(
                    f'<rect x="{_n(left)}" y="{_n(y(top))}" width="{inner}" '
                    f'height="{_n(y(bottom) - y(top))}" fill="{PALETTE[i % len(PALETTE)]}"/>'
                )
        else:
            slot = inner / len(series)
            for i, (_, values) in enumerate(series):
                x = left + slot * i
                out.append(
                    f'<rect x="{_n(x)}" y="{_n(y(values[j]))}" width="{_n(slot - 2)}" '
                    f'height="{_n(base - y(values[j]))}" fill="{PALETTE[i % len(PALETTE)]}"/>'
                )
                if intervals is not None and intervals[i][j] is not None:
                    low, high = intervals[i][j]
                    mid = x + (slot - 2) / 2
                    out.append(
                        f'<line x1="{_n(mid)}" y1="{_n(y(low))}" x2="{_n(mid)}" '
                        f'y2="{_n(y(high))}" stroke="#222222"/>'
                    )
        out.append(
            f'<text x="{_n(left + inner / 2)}" y="{base + 16}" text-anchor="middle">'
            f"{escape(str(category))}</text>"
        )
    out.append(f'<line x1="{LEFT}" y1="{base}" x2="{width - RIGHT}" y2="{base}" stroke="#222222"/>')
    for i, (name, _) in enumerate(series):
        x = LEFT + 100 * i
        out.append(
            f'<rect x="{x}" y="{height - 22}" width="10" height="10" '
            f'fill="{PALETTE[i % len(PALETTE)]}"/>'
        )
        out.append(f'<text x="{x + 14}" y="{height - 13}">{escape(str(name))}</text>')
    out.append("</svg>")
    return "\n".join(out) + "\n"
