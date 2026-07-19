"""Tick helpers for publication figures."""

from __future__ import annotations

from math import ceil
from typing import Mapping, Sequence


def year_axis_from_counts(by_year: Mapping[int, int], *, max_ticks: int = 6) -> tuple[list[int], list[int], list[int], list[str]]:
    """Return dense year-axis values with sparse interval tick labels.

    The bar chart still reserves one x-position for every calendar year in the
    range, including zero-count years, but the visible labels are sampled at
    coarse intervals to avoid collisions in narrow two-column figures.
    """

    years = sorted(year for year in by_year if year)
    if not years:
        return [], [], [], []
    dense_years = list(range(min(years), max(years) + 1))
    values = [int(by_year.get(year, 0)) for year in dense_years]
    tick_years = interval_year_ticks(dense_years, max_ticks=max_ticks)
    positions = [dense_years.index(year) for year in tick_years]
    return dense_years, values, positions, [str(year) for year in tick_years]


def interval_year_ticks(years: Sequence[int], *, max_ticks: int = 6) -> list[int]:
    """Choose readable year ticks over a multi-year axis."""

    unique_years = sorted(set(year for year in years if year))
    if len(unique_years) <= max(1, max_ticks):
        return unique_years

    first = unique_years[0]
    last = unique_years[-1]
    span = max(1, last - first)
    rough_step = ceil(span / max(1, max_ticks))
    step = _nice_year_step(rough_step)
    start = ceil(first / step) * step
    ticks = [year for year in range(start, last + 1, step)]
    if not ticks:
        ticks = [first]

    endpoint_gap = max(1, step // 2)
    if ticks[0] - first >= endpoint_gap:
        ticks.insert(0, first)
    if last - ticks[-1] >= endpoint_gap:
        ticks.append(last)

    return ticks[: max_ticks + 1]


def _nice_year_step(step: int) -> int:
    for candidate in (1, 2, 5, 10, 20, 25, 50):
        if step <= candidate:
            return candidate
    return int(ceil(step / 50) * 50)
