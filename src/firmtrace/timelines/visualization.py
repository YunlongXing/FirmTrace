"""Timeline visualization helpers."""

from __future__ import annotations

from html import escape
from pathlib import Path
from typing import Any, Dict, List

from firmtrace.timelines.records import FirmwareTimeline


def render_timeline_html(timeline: FirmwareTimeline) -> str:
    return render_timeline_dict_html(timeline.to_dict())


def render_timeline_dict_html(timeline: Dict[str, Any]) -> str:
    releases = timeline.get("releases", [])
    lifecycles = timeline.get("component_lifecycles", [])
    width = max(760, 160 + 140 * max(1, len(releases)))
    row_height = 34
    height = 150 + row_height * max(1, len(lifecycles))
    release_x = _release_positions(timeline, width)
    rows = []
    for index, lifecycle in enumerate(lifecycles):
        y = 120 + index * row_height
        points = []
        versions = []
        for observation in lifecycle.get("version_evolution", []):
            x = release_x.get(observation["record_id"])
            if x is None:
                continue
            points.append(f'<circle cx="{x}" cy="{y}" r="5" class="presence" />')
            versions.append(
                f'<text x="{x}" y="{y - 8}" class="version">{escape(observation["component_version"])}</text>'
            )
        line = ""
        if len(points) > 1:
            xs = [release_x[item["record_id"]] for item in lifecycle.get("version_evolution", []) if item["record_id"] in release_x]
            line = f'<line x1="{min(xs)}" y1="{y}" x2="{max(xs)}" y2="{y}" class="component-line" />'
        rows.append(
            f'<text x="20" y="{y + 5}" class="component">{escape(lifecycle["canonical_component"])}</text>'
            + line
            + "".join(points)
            + "".join(versions)
        )

    release_labels = []
    for release in releases:
        x = release_x[release["record_id"]]
        label = f"{release['firmware_version']} ({release.get('release_date') or 'unknown'})"
        release_labels.append(
            f'<line x1="{x}" y1="70" x2="{x}" y2="{height - 30}" class="release-grid" />'
            f'<text x="{x}" y="55" class="release-label">{escape(label)}</text>'
        )

    return f"""<!doctype html>
<html>
<head>
  <meta charset="utf-8">
  <title>FIRMTRACE Firmware Timeline</title>
  <style>
    body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; margin: 24px; color: #18202a; }}
    h1 {{ font-size: 22px; margin-bottom: 4px; }}
    .subtitle {{ color: #526070; margin-bottom: 18px; }}
    svg {{ border: 1px solid #d8dee6; background: #fbfcfe; max-width: 100%; height: auto; }}
    .release-grid {{ stroke: #d8dee6; stroke-width: 1; }}
    .release-label {{ font-size: 12px; text-anchor: middle; transform-box: fill-box; transform-origin: center; }}
    .component {{ font-size: 13px; font-weight: 600; }}
    .component-line {{ stroke: #4f7cac; stroke-width: 2; }}
    .presence {{ fill: #2f7d32; stroke: white; stroke-width: 1.5; }}
    .version {{ font-size: 10px; text-anchor: middle; fill: #445; }}
  </style>
</head>
<body>
  <h1>{escape(timeline["vendor"])} / {escape(timeline["product"])}</h1>
  <div class="subtitle">Model: {escape(timeline.get("model") or "all")} · Releases: {len(releases)} · Components: {len(lifecycles)}</div>
  <svg width="{width}" height="{height}" viewBox="0 0 {width} {height}" role="img" aria-label="Firmware component timeline">
    {''.join(release_labels)}
    {''.join(rows)}
  </svg>
</body>
</html>
"""


def write_timeline_html(timeline: FirmwareTimeline, path: Path) -> Path:
    return write_timeline_dict_html(timeline.to_dict(), path)


def write_timeline_dict_html(timeline: Dict[str, Any], path: Path) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(render_timeline_dict_html(timeline), encoding="utf-8")
    return path


def _release_positions(timeline: Dict[str, Any], width: int) -> Dict[str, int]:
    releases: List[Dict[str, Any]] = timeline.get("releases", [])
    if not releases:
        return {}
    left = 200
    right = width - 70
    if len(releases) == 1:
        return {releases[0]["record_id"]: (left + right) // 2}
    step = (right - left) / (len(releases) - 1)
    return {
        release["record_id"]: int(left + index * step)
        for index, release in enumerate(releases)
    }
