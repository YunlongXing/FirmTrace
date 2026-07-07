#!/usr/bin/env python3
"""Generate date-bounded clean RQ2 vulnerability propagation reports."""

from __future__ import annotations

import argparse
import csv
from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import date, datetime
import json
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, MutableMapping, Optional, Sequence, Tuple

from firmtrace.measurements.figures import write_bar_chart_svg
from firmtrace.measurements.io import write_csv_report, write_latex_table
from firmtrace.measurements.records import MeasurementResult


RQ2_COLUMNS = [
    "vulnerability_id",
    "vendor_count",
    "product_count",
    "firmware_count",
    "component_count",
    "components",
    "first_seen",
    "last_seen",
    "propagation_span_days",
    "severity",
    "published_at",
    "kev",
]


@dataclass(frozen=True)
class CleanRq2Result:
    output_dir: Path
    summary_path: Path
    csv_paths: Dict[str, Path]
    latex_paths: Dict[str, Path]
    figure_paths: Dict[str, Path]


def run_clean_rq2_measurements(
    *,
    graph_dir: Path,
    timeline_dir: Path,
    output_dir: Path,
    name: str = "clean_rq2_measurements",
    top_n: int = 25,
    min_release_date: date = date(2010, 1, 1),
    max_release_date: date = date(2026, 6, 26),
    min_date_confidence: float = 0.7,
    max_published_date: Optional[date] = None,
    exclude_embedded_pre2010: bool = True,
) -> CleanRq2Result:
    """Filter firmware-CVE observations and regenerate RQ2 propagation rows."""

    if top_n < 0:
        raise ValueError("top_n must be non-negative")
    graph_dir = Path(graph_dir)
    timeline_dir = Path(timeline_dir)
    output_dir = Path(output_dir)
    csv_dir = output_dir / "csv"
    latex_dir = output_dir / "latex"
    figure_dir = output_dir / "figures"
    support_dir = output_dir / "support"
    support_dir.mkdir(parents=True, exist_ok=True)

    timeline_rows = _read_csv(timeline_dir / "timeline_releases.csv")
    release_by_record = {row.get("record_id", ""): row for row in timeline_rows if row.get("record_id")}
    propagation_rows = _read_csv(graph_dir / "vulnerability_propagation_summary.csv")
    propagation_meta = {row.get("vulnerability_id", ""): row for row in propagation_rows if row.get("vulnerability_id")}

    kept: List[Dict[str, Any]] = []
    removed_reasons: Counter[str] = Counter()
    removed_samples: List[Dict[str, Any]] = []
    firmware_index_path = graph_dir / "firmware_cve_index.csv"
    total_rows = 0
    with firmware_index_path.open(newline="", encoding="utf-8") as handle:
        reader = csv.DictReader(handle)
        for row in reader:
            total_rows += 1
            release = release_by_record.get(row.get("record_id") or "")
            reason = _filter_reason(
                row,
                release,
                propagation_meta.get(row.get("vulnerability_id") or "", {}),
                min_release_date=min_release_date,
                max_release_date=max_release_date,
                min_date_confidence=min_date_confidence,
                max_published_date=max_published_date,
                exclude_embedded_pre2010=exclude_embedded_pre2010,
            )
            if reason:
                removed_reasons[reason] += 1
                if len(removed_samples) < 1000:
                    removed_samples.append({**row, "clean_rq2_filter_reason": reason})
                continue
            merged = dict(row)
            if release:
                merged.update(
                    {
                        "date_source": release.get("date_source", ""),
                        "date_confidence": release.get("date_confidence", ""),
                        "date_evidence": release.get("date_evidence", ""),
                    }
                )
            kept.append(merged)

    rq2_rows = _aggregate_rq2(kept, propagation_meta, top_n=top_n)
    result = MeasurementResult(
        rq="RQ2",
        name="rq2_vulnerability_propagation_clean_date_bounded",
        title="Date-bounded vulnerability propagation",
        caption="Clean date-bounded vulnerability propagation across vendors, products, and firmware releases.",
        label="tab:rq2-vulnerability-propagation-clean-date-bounded",
        columns=RQ2_COLUMNS,
        rows=rq2_rows,
        figure_x="vulnerability_id",
        figure_y="vendor_count",
        figure_title="Date-bounded vulnerability propagation",
    )

    csv_paths = {
        result.name: write_csv_report(result, csv_dir / f"{result.name}.csv"),
    }
    latex_paths = {
        result.name: write_latex_table(result, latex_dir / f"{result.name}.tex"),
    }
    figure_paths = {
        result.name: write_bar_chart_svg(result, figure_dir / f"{result.name}.svg"),
    }

    _write_csv(support_dir / "rq2_clean_firmware_cve_index.csv", kept)
    _write_csv(support_dir / "rq2_removed_firmware_cve_sample.csv", removed_samples)
    reason_rows = [
        {"filter_reason": reason, "rows": count}
        for reason, count in sorted(removed_reasons.items(), key=lambda item: (-item[1], item[0]))
    ]
    _write_csv(support_dir / "rq2_filter_reason_counts.csv", reason_rows)

    summary = {
        "name": name,
        "output_dir": str(output_dir),
        "inputs": {
            "graph_dir": str(graph_dir),
            "timeline_dir": str(timeline_dir),
            "firmware_cve_index": str(firmware_index_path),
            "timeline_releases": str(timeline_dir / "timeline_releases.csv"),
            "vulnerability_propagation_summary": str(graph_dir / "vulnerability_propagation_summary.csv"),
        },
        "filters": {
            "min_release_date": min_release_date.isoformat(),
            "max_release_date": max_release_date.isoformat(),
            "min_date_confidence": min_date_confidence,
            "max_published_date": max_published_date.isoformat() if max_published_date else "",
            "exclude_embedded_pre2010": exclude_embedded_pre2010,
        },
        "input_counts": {
            "firmware_cve_rows": total_rows,
            "timeline_release_rows": len(timeline_rows),
            "propagation_rows": len(propagation_rows),
        },
        "clean_counts": {
            "firmware_cve_rows": len(kept),
            "rq2_rows": len(rq2_rows),
        },
        "removed_reason_counts": dict(removed_reasons),
        "reports": {
            result.name: {
                "rows": len(rq2_rows),
                "csv": str(csv_paths[result.name]),
                "latex": str(latex_paths[result.name]),
                "figure": str(figure_paths[result.name]),
            }
        },
        "support": {
            "clean_firmware_cve_index": str(support_dir / "rq2_clean_firmware_cve_index.csv"),
            "removed_firmware_cve_sample": str(support_dir / "rq2_removed_firmware_cve_sample.csv"),
            "filter_reason_counts": str(support_dir / "rq2_filter_reason_counts.csv"),
        },
    }
    summary_path = output_dir / "summary.json"
    summary_path.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    return CleanRq2Result(
        output_dir=output_dir,
        summary_path=summary_path,
        csv_paths=csv_paths,
        latex_paths=latex_paths,
        figure_paths=figure_paths,
    )


def _filter_reason(
    row: Mapping[str, Any],
    release: Optional[Mapping[str, Any]],
    propagation_meta: Mapping[str, Any],
    *,
    min_release_date: date,
    max_release_date: date,
    min_date_confidence: float,
    max_published_date: Optional[date],
    exclude_embedded_pre2010: bool,
) -> str:
    if release is None:
        return "missing_timeline_release"
    release_date = _parse_date(row.get("release_date") or release.get("release_date"))
    if release_date is None:
        return "missing_or_invalid_release_date"
    if release_date < min_release_date:
        return "release_before_min_date"
    if release_date > max_release_date:
        return "release_after_max_date"
    confidence = _float(release.get("date_confidence"))
    if confidence is None:
        return "missing_date_confidence"
    if confidence < min_date_confidence:
        return "date_confidence_below_threshold"
    date_source = str(release.get("date_source") or "").lower()
    if exclude_embedded_pre2010 and "embedded" in date_source and release_date < date(2010, 1, 1):
        return "embedded_pre2010_date"
    if max_published_date is not None:
        published_date = _parse_date(propagation_meta.get("published_at"))
        if published_date is not None and published_date > max_published_date:
            return "cve_published_after_cutoff"
    return ""


def _aggregate_rq2(
    rows: Sequence[Mapping[str, Any]],
    propagation_meta: Mapping[str, Mapping[str, Any]],
    *,
    top_n: int,
) -> List[Dict[str, Any]]:
    grouped: MutableMapping[str, Dict[str, Any]] = defaultdict(
        lambda: {
            "vendors": set(),
            "products": set(),
            "firmware": set(),
            "components": set(),
            "dates": [],
        }
    )
    for row in rows:
        cve = str(row.get("vulnerability_id") or "")
        if not cve:
            continue
        group = grouped[cve]
        vendor = str(row.get("vendor") or "")
        product = str(row.get("product") or "")
        model = str(row.get("model") or "")
        record_id = str(row.get("record_id") or "")
        if vendor:
            group["vendors"].add(vendor)
        if product or model:
            group["products"].add((vendor, product, model))
        if record_id:
            group["firmware"].add(record_id)
        group["components"].update(_json_list(row.get("components")))
        release_date = _parse_date(row.get("release_date"))
        if release_date:
            group["dates"].append(release_date)

    output: List[Dict[str, Any]] = []
    for cve, group in grouped.items():
        dates = sorted(group["dates"])
        if not dates:
            continue
        first_seen = dates[0]
        last_seen = dates[-1]
        meta = propagation_meta.get(cve, {})
        components = sorted(str(component) for component in group["components"] if component)
        output.append(
            {
                "vulnerability_id": cve,
                "vendor_count": len(group["vendors"]),
                "product_count": len(group["products"]),
                "firmware_count": len(group["firmware"]),
                "component_count": len(components),
                "components": "; ".join(components),
                "first_seen": first_seen.isoformat(),
                "last_seen": last_seen.isoformat(),
                "propagation_span_days": (last_seen - first_seen).days,
                "severity": meta.get("severity", ""),
                "published_at": meta.get("published_at", ""),
                "kev": _bool_text(meta.get("kev", "")),
            }
        )
    output.sort(
        key=lambda row: (
            -int(row["vendor_count"]),
            -int(row["product_count"]),
            -int(row["firmware_count"]),
            -int(row["component_count"]),
            str(row["vulnerability_id"]),
        )
    )
    return output[:top_n]


def _read_csv(path: Path) -> List[Dict[str, str]]:
    with Path(path).open(newline="", encoding="utf-8") as handle:
        return [dict(row) for row in csv.DictReader(handle)]


def _write_csv(path: Path, rows: Sequence[Mapping[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if not rows:
        path.write_text("", encoding="utf-8")
        return
    fieldnames: List[str] = []
    for row in rows:
        for key in row:
            if key not in fieldnames:
                fieldnames.append(key)
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)


def _parse_date(value: Any) -> Optional[date]:
    if value in (None, ""):
        return None
    text = str(value).strip()
    try:
        return date.fromisoformat(text[:10])
    except ValueError:
        pass
    try:
        return datetime.fromisoformat(text.replace("Z", "+00:00")).date()
    except ValueError:
        return None


def _float(value: Any) -> Optional[float]:
    if value in (None, ""):
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def _json_list(value: Any) -> List[str]:
    if value in (None, ""):
        return []
    if isinstance(value, list):
        return [str(item) for item in value]
    try:
        parsed = json.loads(str(value))
    except json.JSONDecodeError:
        return [str(value)]
    if isinstance(parsed, list):
        return [str(item) for item in parsed]
    return [str(value)]


def _bool_text(value: Any) -> str:
    text = str(value).strip().lower()
    return "true" if text in {"1", "true", "yes"} else "false"


def _date_arg(value: str) -> date:
    parsed = _parse_date(value)
    if parsed is None:
        raise argparse.ArgumentTypeError(f"invalid ISO date: {value}")
    return parsed


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--graph-dir", required=True, type=Path)
    parser.add_argument("--timeline-dir", required=True, type=Path)
    parser.add_argument("--output-dir", required=True, type=Path)
    parser.add_argument("--name", default="clean_rq2_measurements")
    parser.add_argument("--top-n", type=int, default=25)
    parser.add_argument("--min-release-date", type=_date_arg, default=date(2010, 1, 1))
    parser.add_argument("--max-release-date", type=_date_arg, default=date(2026, 6, 26))
    parser.add_argument("--min-date-confidence", type=float, default=0.7)
    parser.add_argument("--max-published-date", type=_date_arg)
    parser.add_argument("--keep-embedded-pre2010", action="store_true")
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    result = run_clean_rq2_measurements(
        graph_dir=args.graph_dir,
        timeline_dir=args.timeline_dir,
        output_dir=args.output_dir,
        name=args.name,
        top_n=args.top_n,
        min_release_date=args.min_release_date,
        max_release_date=args.max_release_date,
        min_date_confidence=args.min_date_confidence,
        max_published_date=args.max_published_date,
        exclude_embedded_pre2010=not args.keep_embedded_pre2010,
    )
    print(json.dumps({"output_dir": str(result.output_dir), "summary": str(result.summary_path)}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
