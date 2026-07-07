#!/usr/bin/env python3
"""Generate quality-adjusted RQ3/RQ4 reports from FIRMTRACE artifacts."""

from __future__ import annotations

import argparse
import csv
from collections import defaultdict
from dataclasses import dataclass
import json
from pathlib import Path
from statistics import mean, median
from typing import Any, Dict, Iterable, List, Sequence, Tuple

from firmtrace.measurements.figures import write_bar_chart_svg
from firmtrace.measurements.io import write_csv_report, write_latex_table
from firmtrace.measurements.records import MeasurementResult


PATCHED_STATUSES = {"PATCHED_CLEAN_VERSION", "PATCHED_REMOVED_COMPONENT", "PATCHED_UNKNOWN_DATE"}
UNKNOWN_STATUSES = {"UNKNOWN_VERSION_AFTER_AFFECTED"}
UNKNOWN_VALUES = {"", "UNKNOWN", "N/A", "NONE", "NULL"}


@dataclass(frozen=True)
class CleanRunResult:
    output_dir: Path
    summary_path: Path
    csv_paths: Dict[str, Path]
    latex_paths: Dict[str, Path]
    figure_paths: Dict[str, Path]


def run_clean_rq_measurements(
    *,
    timeline_dir: Path,
    quality_check_dir: Path,
    output_dir: Path,
    top_n: int = 20,
    name: str = "clean_rq_measurements",
) -> CleanRunResult:
    """Filter audited date outliers and regenerate clean RQ3/RQ4 artifacts."""

    if top_n < 0:
        raise ValueError("top_n must be non-negative")

    output_dir = Path(output_dir)
    csv_dir = output_dir / "csv"
    latex_dir = output_dir / "latex"
    figure_dir = output_dir / "figures"
    support_dir = output_dir / "support"
    support_dir.mkdir(parents=True, exist_ok=True)

    timeline_dir = Path(timeline_dir)
    quality_check_dir = Path(quality_check_dir)
    survival_rows = _read_csv(timeline_dir / "vulnerability_survival.csv")
    patch_rows = _read_csv(timeline_dir / "patch_delays.csv")
    audit_rows = _read_csv(quality_check_dir / "survival_outlier_audit.csv")
    excluded_keys = _excluded_audit_keys(audit_rows)

    clean_survival, removed_survival = _partition_rows(
        survival_rows,
        excluded_keys,
        component_field="canonical_component",
    )
    clean_patch, removed_patch = _partition_rows(
        patch_rows,
        excluded_keys,
        component_field="canonical_component",
    )
    clean_vendor_patch = _vendor_patch_delay_summary(clean_patch)

    _write_csv(support_dir / "vulnerability_survival_clean_all.csv", clean_survival)
    _write_csv(support_dir / "vulnerability_survival_removed_by_audit.csv", removed_survival)
    _write_csv(support_dir / "patch_delays_clean_all.csv", clean_patch)
    _write_csv(support_dir / "patch_delays_removed_by_audit.csv", removed_patch)
    _write_csv(support_dir / "vendor_patch_delay_summary_clean.csv", clean_vendor_patch)

    rq3 = _rq3_vulnerability_survival(clean_survival, top_n)
    rq4 = _rq4_vendor_patch_delay(clean_vendor_patch, top_n)

    csv_paths = {
        "rq3_vulnerability_survival_clean": write_csv_report(
            rq3, csv_dir / "rq3_vulnerability_survival_clean.csv"
        ),
        "rq4_vendor_patch_delay_clean": write_csv_report(
            rq4, csv_dir / "rq4_vendor_patch_delay_clean.csv"
        ),
    }
    latex_paths = {
        "rq3_vulnerability_survival_clean": write_latex_table(
            rq3, latex_dir / "rq3_vulnerability_survival_clean.tex"
        ),
        "rq4_vendor_patch_delay_clean": write_latex_table(
            rq4, latex_dir / "rq4_vendor_patch_delay_clean.tex"
        ),
    }
    figure_paths = {
        "rq3_vulnerability_survival_clean": write_bar_chart_svg(
            rq3, figure_dir / "rq3_vulnerability_survival_clean.svg"
        ),
        "rq4_vendor_patch_delay_clean": write_bar_chart_svg(
            rq4, figure_dir / "rq4_vendor_patch_delay_clean.svg"
        ),
    }

    summary = {
        "name": name,
        "output_dir": str(output_dir),
        "inputs": {
            "timeline_dir": str(timeline_dir),
            "quality_check_dir": str(quality_check_dir),
            "survival_outlier_audit": str(quality_check_dir / "survival_outlier_audit.csv"),
        },
        "filter": {
            "source": "survival_outlier_audit.csv",
            "recommendation": "exclude_or_recompute_without_first_date",
            "matching_key": [
                "vendor",
                "product",
                "model",
                "canonical_component",
                "vulnerability_id",
                "first_affected_record_id",
                "last_affected_record_id",
            ],
            "excluded_key_count": len(excluded_keys),
        },
        "input_counts": {
            "survival_rows": len(survival_rows),
            "patch_delay_rows": len(patch_rows),
            "audit_rows": len(audit_rows),
        },
        "removed_counts": {
            "survival_rows": len(removed_survival),
            "patch_delay_rows": len(removed_patch),
        },
        "clean_counts": {
            "survival_rows": len(clean_survival),
            "patch_delay_rows": len(clean_patch),
            "vendor_patch_delay_rows": len(clean_vendor_patch),
        },
        "clean_statistics": {
            "max_survival_days": _max_numeric(clean_survival, "survival_days"),
            "median_survival_days": _median_numeric(clean_survival, "survival_days"),
            "mean_survival_days": _mean_numeric(clean_survival, "survival_days"),
            "median_patch_delay_days": _median_numeric(clean_patch, "patch_delay_days"),
            "mean_patch_delay_days": _mean_numeric(clean_patch, "patch_delay_days"),
        },
        "reports": {
            "rq3_vulnerability_survival_clean": {
                "rows": len(rq3.rows),
                "csv": str(csv_paths["rq3_vulnerability_survival_clean"]),
                "latex": str(latex_paths["rq3_vulnerability_survival_clean"]),
                "figure": str(figure_paths["rq3_vulnerability_survival_clean"]),
            },
            "rq4_vendor_patch_delay_clean": {
                "rows": len(rq4.rows),
                "csv": str(csv_paths["rq4_vendor_patch_delay_clean"]),
                "latex": str(latex_paths["rq4_vendor_patch_delay_clean"]),
                "figure": str(figure_paths["rq4_vendor_patch_delay_clean"]),
            },
        },
        "support": {
            "vulnerability_survival_clean_all": str(support_dir / "vulnerability_survival_clean_all.csv"),
            "vulnerability_survival_removed_by_audit": str(
                support_dir / "vulnerability_survival_removed_by_audit.csv"
            ),
            "patch_delays_clean_all": str(support_dir / "patch_delays_clean_all.csv"),
            "patch_delays_removed_by_audit": str(support_dir / "patch_delays_removed_by_audit.csv"),
            "vendor_patch_delay_summary_clean": str(
                support_dir / "vendor_patch_delay_summary_clean.csv"
            ),
        },
    }
    summary_path = output_dir / "summary.json"
    summary_path.parent.mkdir(parents=True, exist_ok=True)
    summary_path.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    return CleanRunResult(
        output_dir=output_dir,
        summary_path=summary_path,
        csv_paths=csv_paths,
        latex_paths=latex_paths,
        figure_paths=figure_paths,
    )


def _excluded_audit_keys(rows: Sequence[Dict[str, Any]]) -> set[Tuple[str, ...]]:
    keys = set()
    for row in rows:
        if row.get("recommendation") != "exclude_or_recompute_without_first_date":
            continue
        keys.add(
            (
                str(row.get("vendor") or ""),
                str(row.get("product") or ""),
                str(row.get("model") or ""),
                str(row.get("component") or ""),
                str(row.get("vulnerability_id") or ""),
                str(row.get("first_record_id") or ""),
                str(row.get("last_record_id") or ""),
            )
        )
    return keys


def _partition_rows(
    rows: Sequence[Dict[str, Any]],
    excluded_keys: set[Tuple[str, ...]],
    *,
    component_field: str,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    clean: List[Dict[str, Any]] = []
    removed: List[Dict[str, Any]] = []
    for row in rows:
        key = (
            str(row.get("vendor") or ""),
            str(row.get("product") or ""),
            str(row.get("model") or ""),
            str(row.get(component_field) or ""),
            str(row.get("vulnerability_id") or ""),
            str(row.get("first_affected_record_id") or ""),
            str(row.get("last_affected_record_id") or ""),
        )
        if key in excluded_keys:
            removed.append(dict(row))
        else:
            clean.append(dict(row))
    return clean, removed


def _rq3_vulnerability_survival(rows: Sequence[Dict[str, Any]], top_n: int) -> MeasurementResult:
    ranked = sorted(
        rows,
        key=lambda row: (
            -_int_or_negative(row.get("survival_days")),
            -_int(row.get("affected_firmware_count")),
            str(row.get("vulnerability_id") or ""),
        ),
    )[:top_n]
    output = [
        {
            "vulnerability_id": row.get("vulnerability_id") or "",
            "vendor": row.get("vendor") or "",
            "product": row.get("product") or "",
            "model": row.get("model") or "",
            "canonical_component": row.get("canonical_component") or "",
            "canonical_id": row.get("canonical_id") or "",
            "first_seen": row.get("first_seen") or "",
            "last_seen": row.get("last_seen") or "",
            "survival_days": _none_if_empty(row.get("survival_days")),
            "affected_firmware_count": _int(row.get("affected_firmware_count")),
            "still_present_latest": _bool_text(row.get("still_present_latest")),
        }
        for row in ranked
    ]
    return MeasurementResult(
        rq="RQ3",
        name="rq3_vulnerability_survival_clean",
        title="RQ3: Vulnerability Survival (Clean)",
        caption="Longest observed vulnerability survival windows after excluding audited release-date outliers.",
        label="tab:rq3-vulnerability-survival-clean",
        columns=[
            "vulnerability_id",
            "vendor",
            "product",
            "model",
            "canonical_component",
            "first_seen",
            "last_seen",
            "survival_days",
            "affected_firmware_count",
            "still_present_latest",
        ],
        rows=output,
        figure_x="vulnerability_id",
        figure_y="survival_days",
        figure_title="RQ3: Longest observed vulnerability survival (clean)",
    )


def _rq4_vendor_patch_delay(rows: Sequence[Dict[str, Any]], top_n: int) -> MeasurementResult:
    ranked = sorted(
        rows,
        key=lambda row: (
            -_float_or_negative(row.get("median_published_patch_delay_days") or row.get("median_patch_delay_days")),
            -_int(row.get("unpatched_vulnerability_count")),
            str(row.get("vendor") or ""),
        ),
    )[:top_n]
    output = [
        {
            "vendor": row.get("vendor") or "",
            "patched_vulnerability_count": _int(row.get("patched_vulnerability_count")),
            "unknown_vulnerability_count": _int(row.get("unknown_vulnerability_count")),
            "unpatched_vulnerability_count": _int(row.get("unpatched_vulnerability_count")),
            "median_patch_delay_days": _none_if_empty(row.get("median_patch_delay_days")),
            "mean_patch_delay_days": _none_if_empty(row.get("mean_patch_delay_days")),
            "max_patch_delay_days": _none_if_empty(row.get("max_patch_delay_days")),
            "published_delay_observation_count": _int(row.get("published_delay_observation_count")),
            "median_published_patch_delay_days": _none_if_empty(row.get("median_published_patch_delay_days")),
            "mean_published_patch_delay_days": _none_if_empty(row.get("mean_published_patch_delay_days")),
            "max_published_patch_delay_days": _none_if_empty(row.get("max_published_patch_delay_days")),
            "product_count": _int(row.get("product_count")),
            "vulnerability_count": _int(row.get("vulnerability_count")),
        }
        for row in ranked
    ]
    return MeasurementResult(
        rq="RQ4",
        name="rq4_vendor_patch_delay_clean",
        title="RQ4: Vendor Patch Delay (Clean)",
        caption="Vendor patch-delay summary after excluding audited release-date outliers.",
        label="tab:rq4-vendor-patch-delay-clean",
        columns=[
            "vendor",
            "patched_vulnerability_count",
            "unknown_vulnerability_count",
            "unpatched_vulnerability_count",
            "median_patch_delay_days",
            "mean_patch_delay_days",
            "max_patch_delay_days",
            "published_delay_observation_count",
            "median_published_patch_delay_days",
            "mean_published_patch_delay_days",
            "max_published_patch_delay_days",
            "product_count",
            "vulnerability_count",
        ],
        rows=output,
        figure_x="vendor",
        figure_y="median_published_patch_delay_days",
        figure_title="RQ4: Slowest disclosure-aware patch delays (clean)",
    )


def _vendor_patch_delay_summary(rows: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
    grouped: Dict[str, Dict[str, Any]] = defaultdict(
        lambda: {
            "delays": [],
            "published_delays": [],
            "patched": 0,
            "unknown": 0,
            "unpatched": 0,
            "products": set(),
            "vulnerabilities": set(),
        }
    )
    for row in rows:
        vendor = str(row.get("vendor") or "")
        if not vendor:
            continue
        stats = grouped[vendor]
        stats["products"].add((row.get("product") or "", row.get("model") or ""))
        if row.get("vulnerability_id"):
            stats["vulnerabilities"].add(row["vulnerability_id"])
        status = str(row.get("patch_status") or "")
        if status in PATCHED_STATUSES:
            stats["patched"] += 1
            delay = _int_or_none(row.get("patch_delay_days"))
            if delay is not None:
                stats["delays"].append(delay)
            published_delay = _int_or_none(row.get("published_patch_delay_days"))
            if published_delay is not None:
                stats["published_delays"].append(published_delay)
        elif status in UNKNOWN_STATUSES:
            stats["unknown"] += 1
        else:
            stats["unpatched"] += 1

    output: List[Dict[str, Any]] = []
    for vendor, stats in grouped.items():
        delays = stats["delays"]
        published_delays = stats["published_delays"]
        output.append(
            {
                "vendor": vendor,
                "patched_vulnerability_count": stats["patched"],
                "unknown_vulnerability_count": stats["unknown"],
                "unpatched_vulnerability_count": stats["unpatched"],
                "median_patch_delay_days": round(median(delays), 2) if delays else None,
                "mean_patch_delay_days": round(mean(delays), 2) if delays else None,
                "max_patch_delay_days": max(delays) if delays else None,
                "published_delay_observation_count": len(published_delays),
                "median_published_patch_delay_days": round(median(published_delays), 2)
                if published_delays
                else None,
                "mean_published_patch_delay_days": round(mean(published_delays), 2)
                if published_delays
                else None,
                "max_published_patch_delay_days": max(published_delays) if published_delays else None,
                "product_count": len(stats["products"]),
                "vulnerability_count": len(stats["vulnerabilities"]),
            }
        )
    return sorted(
        output,
        key=lambda row: (
            -_float_or_negative(row.get("median_patch_delay_days")),
            -_int(row.get("unpatched_vulnerability_count")),
            str(row.get("vendor") or ""),
        ),
    )


def _read_csv(path: Path) -> List[Dict[str, Any]]:
    with Path(path).open(newline="", encoding="utf-8") as handle:
        return [dict(row) for row in csv.DictReader(handle)]


def _write_csv(path: Path, rows: Sequence[Dict[str, Any]]) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fieldnames: List[str] = []
    for row in rows:
        for key in row:
            if key not in fieldnames:
                fieldnames.append(key)
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)
    return path


def _numeric_values(rows: Sequence[Dict[str, Any]], field: str) -> List[float]:
    values = []
    for row in rows:
        value = row.get(field)
        if value in (None, ""):
            continue
        try:
            values.append(float(value))
        except (TypeError, ValueError):
            continue
    return values


def _max_numeric(rows: Sequence[Dict[str, Any]], field: str) -> float | None:
    values = _numeric_values(rows, field)
    return max(values) if values else None


def _median_numeric(rows: Sequence[Dict[str, Any]], field: str) -> float | None:
    values = _numeric_values(rows, field)
    return round(median(values), 2) if values else None


def _mean_numeric(rows: Sequence[Dict[str, Any]], field: str) -> float | None:
    values = _numeric_values(rows, field)
    return round(mean(values), 2) if values else None


def _int(value: Any) -> int:
    if value in (None, ""):
        return 0
    return int(float(value))


def _int_or_negative(value: Any) -> int:
    if value in (None, ""):
        return -1
    return int(float(value))


def _int_or_none(value: Any) -> int | None:
    if value in (None, ""):
        return None
    return int(float(value))


def _float_or_negative(value: Any) -> float:
    if value in (None, ""):
        return -1.0
    return float(value)


def _none_if_empty(value: Any) -> str | None:
    if value in (None, ""):
        return None
    return str(value)


def _bool_text(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    text = str(value or "").strip().casefold()
    return "true" if text in {"1", "true", "yes", "y"} else "false"


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--timeline-dir", required=True, type=Path)
    parser.add_argument("--quality-check-dir", required=True, type=Path)
    parser.add_argument("--output-dir", required=True, type=Path)
    parser.add_argument("--name", default="clean_rq_measurements")
    parser.add_argument("--top-n", type=int, default=20)
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    args = parse_args(argv)
    result = run_clean_rq_measurements(
        timeline_dir=args.timeline_dir,
        quality_check_dir=args.quality_check_dir,
        output_dir=args.output_dir,
        top_n=args.top_n,
        name=args.name,
    )
    payload = {
        "output_dir": str(result.output_dir),
        "summary": str(result.summary_path),
        "csv": {key: str(path) for key, path in result.csv_paths.items()},
        "latex": {key: str(path) for key, path in result.latex_paths.items()},
        "figures": {key: str(path) for key, path in result.figure_paths.items()},
    }
    print(json.dumps(payload, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
