"""Vector figure rendering for measurement reports."""

from __future__ import annotations

from html import escape
from pathlib import Path
from typing import List, Optional

from firmtrace.measurements.records import MeasurementResult


def write_bar_chart_svg(result: MeasurementResult, path: Path, max_rows: int = 15) -> Path:
    rows = [row for row in result.rows[:max_rows] if _number(row.get(result.figure_y)) is not None]
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(render_bar_chart_svg(result, rows), encoding="utf-8")
    return path


def render_bar_chart_svg(result: MeasurementResult, rows: List[dict]) -> str:
    width = 960
    row_height = 34
    margin_left = 230
    margin_right = 110
    margin_top = 74
    margin_bottom = 58
    height = max(240, margin_top + margin_bottom + row_height * max(1, len(rows)))
    plot_width = width - margin_left - margin_right
    values = [_number(row.get(result.figure_y)) or 0.0 for row in rows]
    max_value = max(values) if values else 1.0
    if max_value <= 0:
        max_value = 1.0
    bars = []
    for index, row in enumerate(rows):
        y = margin_top + index * row_height
        value = _number(row.get(result.figure_y)) or 0.0
        bar_width = max(2.0, plot_width * value / max_value)
        label = _short_label(str(row.get(result.figure_x) or "unknown"), 34)
        bars.append(
            f'<text x="{margin_left - 12}" y="{y + 20}" class="label">{escape(label)}</text>'
            f'<rect x="{margin_left}" y="{y + 5}" width="{bar_width:.2f}" height="20" class="bar" />'
            f'<text x="{margin_left + bar_width + 8:.2f}" y="{y + 20}" class="value">{_format_number(value)}</text>'
        )
    ticks = []
    for fraction in [0.0, 0.25, 0.5, 0.75, 1.0]:
        x = margin_left + plot_width * fraction
        value = max_value * fraction
        ticks.append(
            f'<line x1="{x:.2f}" y1="{margin_top - 12}" x2="{x:.2f}" y2="{height - margin_bottom + 6}" class="grid" />'
            f'<text x="{x:.2f}" y="{height - margin_bottom + 30}" class="tick">{_format_number(value)}</text>'
        )
    return f"""<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}" role="img" aria-label="{escape(result.figure_title)}">
  <style>
    .title {{ font: 700 22px Arial, sans-serif; fill: #1b1f24; }}
    .axis {{ font: 600 13px Arial, sans-serif; fill: #3b444f; }}
    .label {{ font: 12px Arial, sans-serif; fill: #1f2933; text-anchor: end; }}
    .value {{ font: 12px Arial, sans-serif; fill: #1f2933; }}
    .tick {{ font: 11px Arial, sans-serif; fill: #5b6572; text-anchor: middle; }}
    .grid {{ stroke: #d8dee6; stroke-width: 1; }}
    .bar {{ fill: #3867a8; }}
  </style>
  <rect x="0" y="0" width="{width}" height="{height}" fill="#ffffff" />
  <text x="24" y="34" class="title">{escape(result.figure_title)}</text>
  <text x="{margin_left}" y="58" class="axis">{escape(result.figure_y.replace("_", " ").title())}</text>
  {''.join(ticks)}
  {''.join(bars)}
</svg>
"""


def _number(value: object) -> Optional[float]:
    if value is None or value == "":
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def _format_number(value: float) -> str:
    if float(value).is_integer():
        return str(int(value))
    return f"{value:.2f}"


def _short_label(value: str, limit: int) -> str:
    if len(value) <= limit:
        return value
    return value[: limit - 3] + "..."
