#!/usr/bin/env python3
"""Generate a userspace-only RQ5 dominant-component supplement."""

from __future__ import annotations

import argparse
import csv
import json
from pathlib import Path
from typing import Any, Dict, List, Sequence, Set

from firmtrace.measurements.figures import write_bar_chart_svg
from firmtrace.measurements.io import write_csv_report, write_latex_table
from firmtrace.measurements.records import MeasurementResult


DEFAULT_EXCLUDED_CANONICAL_IDS = {"component:linux_kernel"}
DEFAULT_EXCLUDED_COMPONENTS = {"linux kernel"}


def generate_userspace_rq5(
    *,
    component_reuse_csv: Path,
    output_dir: Path,
    top_n: int = 20,
    name: str = "rq5_userspace_only",
    exclude_canonical_ids: Sequence[str] = (),
    exclude_components: Sequence[str] = (),
) -> Dict[str, Any]:
    """Filter kernel-space components and regenerate RQ5 artifacts."""

    if top_n < 0:
        raise ValueError("top_n must be non-negative")
    output_dir = Path(output_dir)
    rows = _read_csv(Path(component_reuse_csv))
    excluded_ids = {item.casefold() for item in DEFAULT_EXCLUDED_CANONICAL_IDS}
    excluded_ids.update(str(item).casefold() for item in exclude_canonical_ids)
    excluded_names = {item.casefold() for item in DEFAULT_EXCLUDED_COMPONENTS}
    excluded_names.update(str(item).casefold() for item in exclude_components)

    kept = [
        row
        for row in rows
        if not _is_excluded_component(row, excluded_ids=excluded_ids, excluded_names=excluded_names)
    ]
    result = _rq5_userspace_result(kept, top_n=top_n)

    csv_path = write_csv_report(result, output_dir / "csv" / f"{result.name}.csv")
    latex_path = write_latex_table(result, output_dir / "latex" / f"{result.name}.tex")
    figure_path = write_bar_chart_svg(result, output_dir / "figures" / f"{result.name}.svg")
    summary = {
        "name": name,
        "component_reuse_csv": str(component_reuse_csv),
        "output_dir": str(output_dir),
        "top_n": top_n,
        "input_rows": len(rows),
        "kept_rows": len(kept),
        "excluded_rows": len(rows) - len(kept),
        "excluded_canonical_ids": sorted(excluded_ids),
        "excluded_components": sorted(excluded_names),
        "reports": {
            result.name: {
                "rows": len(result.rows),
                "csv": str(csv_path),
                "latex": str(latex_path),
                "figure": str(figure_path),
            }
        },
    }
    summary_path = output_dir / "summary.json"
    summary_path.parent.mkdir(parents=True, exist_ok=True)
    summary_path.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return summary


def _rq5_userspace_result(rows: Sequence[Dict[str, Any]], *, top_n: int) -> MeasurementResult:
    ranked = sorted(
        rows,
        key=lambda row: (
            -_int(row.get("firmware_count")),
            -_int(row.get("vendor_count")),
            -_int(row.get("vulnerability_count")),
            str(row.get("canonical_component") or "").casefold(),
        ),
    )[:top_n]
    output = []
    for index, row in enumerate(ranked, start=1):
        output.append(
            {
                "dominance_rank": index,
                "canonical_component": row.get("canonical_component") or "",
                "canonical_id": row.get("canonical_id") or "",
                "vendor_count": _int(row.get("vendor_count")),
                "product_count": _int(row.get("product_count")),
                "firmware_count": _int(row.get("firmware_count")),
                "version_count": _int(row.get("version_count")),
                "vulnerability_count": _int(row.get("vulnerability_count")),
                "versions": _json_list_cell(row.get("versions")),
            }
        )
    return MeasurementResult(
        rq="RQ5",
        name="rq5_dominant_components_userspace",
        title="RQ5: Dominant Userspace Components",
        caption="Userspace components with the largest observed firmware footprint and vulnerability concentration.",
        label="tab:rq5-dominant-components-userspace",
        columns=[
            "dominance_rank",
            "canonical_component",
            "canonical_id",
            "vendor_count",
            "product_count",
            "firmware_count",
            "version_count",
            "vulnerability_count",
            "versions",
        ],
        rows=output,
        figure_x="canonical_component",
        figure_y="firmware_count",
        figure_title="RQ5: Dominant userspace components",
    )


def _is_excluded_component(row: Dict[str, Any], *, excluded_ids: Set[str], excluded_names: Set[str]) -> bool:
    canonical_id = str(row.get("canonical_id") or "").casefold()
    canonical_component = str(row.get("canonical_component") or "").casefold()
    return canonical_id in excluded_ids or canonical_component in excluded_names


def _json_list_cell(value: Any) -> str:
    if value in (None, ""):
        return ""
    if isinstance(value, str):
        try:
            decoded = json.loads(value)
        except json.JSONDecodeError:
            return value
        if isinstance(decoded, list):
            return "; ".join(str(item) for item in decoded)
        return value
    if isinstance(value, (list, tuple, set)):
        return "; ".join(str(item) for item in value)
    return str(value)


def _int(value: Any) -> int:
    try:
        return int(float(value))
    except (TypeError, ValueError):
        return 0


def _read_csv(path: Path) -> List[Dict[str, str]]:
    with path.open(newline="", encoding="utf-8") as handle:
        return [dict(row) for row in csv.DictReader(handle)]


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--component-reuse-csv", required=True, type=Path)
    parser.add_argument("--output-dir", required=True, type=Path)
    parser.add_argument("--top-n", type=int, default=20)
    parser.add_argument("--name", default="rq5_userspace_only")
    parser.add_argument("--exclude-canonical-id", action="append", default=[])
    parser.add_argument("--exclude-component", action="append", default=[])
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    summary = generate_userspace_rq5(
        component_reuse_csv=args.component_reuse_csv,
        output_dir=args.output_dir,
        top_n=args.top_n,
        name=args.name,
        exclude_canonical_ids=args.exclude_canonical_id,
        exclude_components=args.exclude_component,
    )
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
