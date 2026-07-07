#!/usr/bin/env python3
"""Generate date-quality sensitivity tables for FIRMTRACE RQ3/RQ4."""

from __future__ import annotations

import argparse
import csv
from collections import defaultdict
from datetime import datetime
import json
from pathlib import Path
from statistics import mean, median
from typing import Any, Dict, Iterable, List, Sequence


PATCHED_STATUSES = {"PATCHED_CLEAN_VERSION", "PATCHED_REMOVED_COMPONENT", "PATCHED_UNKNOWN_DATE"}
UNKNOWN_STATUSES = {"UNKNOWN_VERSION_AFTER_AFFECTED"}

PROFILES = [
    "all_dates",
    "confidence_ge_0_7",
    "conservative_no_embedded_pre2010",
]


def generate_date_quality_sensitivity(
    *,
    timeline_dir: Path,
    metadata_records: Path,
    output_dir: Path,
    top_n: int = 20,
) -> Dict[str, Any]:
    timeline_dir = Path(timeline_dir)
    metadata_records = Path(metadata_records)
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    metadata = _load_metadata(metadata_records)
    timeline_release_rows = _read_csv(timeline_dir / "timeline_releases.csv") if (timeline_dir / "timeline_releases.csv").exists() else []
    metadata = _merge_timeline_release_metadata(metadata, timeline_release_rows)
    survival_rows = _read_csv(timeline_dir / "vulnerability_survival.csv")
    patch_rows = _read_csv(timeline_dir / "patch_delays.csv")

    summary_rows: List[Dict[str, Any]] = []
    survival_top_rows: List[Dict[str, Any]] = []
    vendor_patch_rows: List[Dict[str, Any]] = []
    raw_vendor_rows: List[Dict[str, Any]] = []

    for profile in PROFILES:
        profile_survival = [
            row
            for row in survival_rows
            if _has_number(row.get("survival_days"))
            and _record_passes(metadata, row.get("first_affected_record_id"), profile)
            and _record_passes(metadata, row.get("last_affected_record_id"), profile)
        ]
        profile_survival.sort(
            key=lambda row: (
                -_int(row.get("survival_days")),
                -_int(row.get("affected_firmware_count")),
                str(row.get("vulnerability_id") or ""),
            )
        )
        for rank, row in enumerate(profile_survival[:top_n], start=1):
            survival_top_rows.append(
                {
                    "profile": profile,
                    "rank": rank,
                    "vulnerability_id": row.get("vulnerability_id") or "",
                    "vendor": row.get("vendor") or "",
                    "product": row.get("product") or "",
                    "model": row.get("model") or "",
                    "canonical_component": row.get("canonical_component") or "",
                    "first_seen": row.get("first_seen") or "",
                    "last_seen": row.get("last_seen") or "",
                    "survival_days": row.get("survival_days") or "",
                    "affected_firmware_count": row.get("affected_firmware_count") or "",
                    "still_present_latest": row.get("still_present_latest") or "",
                }
            )

        profile_patch_rows = [
            row
            for row in patch_rows
            if _record_passes(metadata, row.get("first_affected_record_id"), profile)
        ]
        vendor_summary = _vendor_patch_summary(profile_patch_rows, metadata, profile)
        for row in vendor_summary:
            row = {"profile": profile, **row}
            vendor_patch_rows.append(row)
            if profile == "all_dates":
                raw_vendor_rows.append(row)

        summary_rows.append(
            {
                "profile": profile,
                "survival_observation_count": len(profile_survival),
                "survival_max_days": _max_numeric(profile_survival, "survival_days"),
                "survival_median_days": _median_numeric(profile_survival, "survival_days"),
                "survival_mean_days": _mean_numeric(profile_survival, "survival_days"),
                "patch_delay_rows": len(profile_patch_rows),
                "patched_vulnerability_count": sum(_int(row["patched_vulnerability_count"]) for row in vendor_summary),
                "unknown_vulnerability_count": sum(_int(row["unknown_vulnerability_count"]) for row in vendor_summary),
                "unpatched_vulnerability_count": sum(_int(row["unpatched_vulnerability_count"]) for row in vendor_summary),
                "patch_delay_observation_count": sum(_int(row["patch_delay_observation_count"]) for row in vendor_summary),
                "patch_delay_median_days": _median_flat_vendor_delays(profile_patch_rows, metadata, profile, "patch_delay_days"),
                "patch_delay_mean_days": _mean_flat_vendor_delays(profile_patch_rows, metadata, profile, "patch_delay_days"),
                "published_delay_observation_count": sum(_int(row["published_delay_observation_count"]) for row in vendor_summary),
                "published_patch_delay_median_days": _median_flat_vendor_delays(
                    profile_patch_rows,
                    metadata,
                    profile,
                    "published_patch_delay_days",
                ),
                "published_patch_delay_mean_days": _mean_flat_vendor_delays(
                    profile_patch_rows,
                    metadata,
                    profile,
                    "published_patch_delay_days",
                ),
            }
        )

    rq4_delta_rows = _rq4_delta_rows(vendor_patch_rows, baseline_profile="all_dates")

    outputs = {
        "summary_json": str(output_dir / "date_quality_sensitivity_summary.json"),
        "summary_csv": str(output_dir / "date_quality_sensitivity_summary.csv"),
        "survival_top_csv": str(output_dir / "date_quality_survival_top.csv"),
        "vendor_patch_delay_csv": str(output_dir / "date_quality_vendor_patch_delay.csv"),
        "rq4_delta_csv": str(output_dir / "date_quality_rq4_delta.csv"),
        "summary_tex": str(output_dir / "date_quality_sensitivity_summary.tex"),
        "rq4_delta_tex": str(output_dir / "date_quality_rq4_delta.tex"),
        "markdown": str(output_dir / "date_quality_sensitivity.md"),
    }
    _write_csv(Path(outputs["summary_csv"]), summary_rows)
    _write_csv(Path(outputs["survival_top_csv"]), survival_top_rows)
    _write_csv(Path(outputs["vendor_patch_delay_csv"]), vendor_patch_rows)
    _write_csv(Path(outputs["rq4_delta_csv"]), rq4_delta_rows)
    _write_latex_table(
        Path(outputs["summary_tex"]),
        summary_rows,
        [
            ("profile", "Profile"),
            ("survival_observation_count", "Survival rows"),
            ("survival_max_days", "Max survival"),
            ("survival_median_days", "Median survival"),
            ("patch_delay_observation_count", "Patch observations"),
            ("patch_delay_median_days", "Median patch delay"),
        ],
        "Date-quality sensitivity for survival and patch-delay measurements.",
        "tab:date-quality-sensitivity",
    )
    _write_latex_table(
        Path(outputs["rq4_delta_tex"]),
        rq4_delta_rows[:18],
        [
            ("profile", "Profile"),
            ("vendor", "Vendor"),
            ("baseline_median_patch_delay_days", "Baseline median"),
            ("variant_median_patch_delay_days", "Variant median"),
            ("delta_median_patch_delay_days", "Delta"),
            ("delta_unpatched_vulnerability_count", "Delta unpatched"),
        ],
        "Per-vendor RQ4 sensitivity to date-quality policies.",
        "tab:date-quality-rq4-delta",
    )

    summary = {
        "generated_at": datetime.utcnow().isoformat(timespec="seconds") + "Z",
        "inputs": {
            "timeline_dir": str(timeline_dir),
            "metadata_records": str(metadata_records),
        },
        "profiles": {
            "all_dates": "Use every row with a date in the timeline artifact.",
            "confidence_ge_0_7": "Require date_confidence >= 0.7 for record dates used by the metric.",
            "conservative_no_embedded_pre2010": (
                "Require confidence >= 0.7, release_date >= 2010-01-01, and exclude embedded text dates."
            ),
        },
        "input_counts": {
            "metadata_records": len(metadata),
            "timeline_release_rows": len(timeline_release_rows),
            "timeline_release_rows_with_date_confidence": sum(
                1 for row in timeline_release_rows if str(row.get("date_confidence") or "")
            ),
            "survival_rows": len(survival_rows),
            "patch_delay_rows": len(patch_rows),
        },
        "summary_rows": summary_rows,
        "outputs": outputs,
    }
    Path(outputs["summary_json"]).write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    Path(outputs["markdown"]).write_text(_markdown(summary_rows, rq4_delta_rows), encoding="utf-8")
    return summary


def _load_metadata(path: Path) -> Dict[str, Dict[str, Any]]:
    rows: Dict[str, Dict[str, Any]] = {}
    if path.suffix.casefold() == ".csv":
        with Path(path).open(newline="", encoding="utf-8") as handle:
            iterable = list(csv.DictReader(handle))
    else:
        iterable = []
        with Path(path).open(encoding="utf-8") as handle:
            for line in handle:
                if line.strip():
                    iterable.append(json.loads(line))
    for row in iterable:
        record_id = str(row.get("record_id") or "")
        if record_id and record_id not in rows:
            rows[record_id] = row
    return rows


def _merge_timeline_release_metadata(
    metadata: Dict[str, Dict[str, Any]],
    timeline_release_rows: Sequence[Dict[str, Any]],
) -> Dict[str, Dict[str, Any]]:
    """Prefer timeline-propagated date provenance while keeping manifest fields."""

    merged = {key: dict(value) for key, value in metadata.items()}
    for release in timeline_release_rows:
        record_id = str(release.get("record_id") or "")
        if not record_id:
            continue
        row = merged.setdefault(record_id, {})
        for field in ("release_date", "date_source", "date_confidence", "date_evidence"):
            value = release.get(field)
            if value not in (None, ""):
                row[field] = value
        if row.get("release_date") and row.get("date_confidence") in (None, ""):
            row["date_confidence"] = 1.0
            row.setdefault("date_source", "existing_metadata")
            row.setdefault("date_evidence", "timeline release_date without explicit confidence")
    for row in merged.values():
        if row.get("release_date") and row.get("date_confidence") in (None, ""):
            row["date_confidence"] = 1.0
            row.setdefault("date_source", "existing_metadata")
            row.setdefault("date_evidence", "metadata release_date without explicit confidence")
    return merged


def _record_passes(metadata: Dict[str, Dict[str, Any]], record_id: Any, profile: str) -> bool:
    row = metadata.get(str(record_id or ""), {})
    release_date = str(row.get("release_date") or "")
    if not release_date:
        return False
    if profile == "all_dates":
        return True
    confidence = _float(row.get("date_confidence"))
    if confidence < 0.7:
        return False
    if profile == "confidence_ge_0_7":
        return True
    if profile == "conservative_no_embedded_pre2010":
        if release_date < "2010-01-01":
            return False
        if str(row.get("date_source") or "") == "extracted_text_date":
            return False
        if "LAST-UPDATED" in str(row.get("date_evidence") or ""):
            return False
        return True
    raise ValueError(f"unknown date-quality profile: {profile}")


def _vendor_patch_summary(
    rows: Sequence[Dict[str, Any]],
    metadata: Dict[str, Dict[str, Any]],
    profile: str,
) -> List[Dict[str, Any]]:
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
            if _record_passes(metadata, row.get("first_clean_record_id"), profile):
                patch_delay = _int_or_none(row.get("patch_delay_days"))
                if patch_delay is not None:
                    stats["delays"].append(patch_delay)
                published_delay = _int_or_none(row.get("published_patch_delay_days"))
                if published_delay is not None:
                    stats["published_delays"].append(published_delay)
        elif status in UNKNOWN_STATUSES:
            stats["unknown"] += 1
        else:
            stats["unpatched"] += 1

    output = []
    for vendor, stats in grouped.items():
        delays = stats["delays"]
        published_delays = stats["published_delays"]
        output.append(
            {
                "vendor": vendor,
                "patched_vulnerability_count": stats["patched"],
                "unknown_vulnerability_count": stats["unknown"],
                "unpatched_vulnerability_count": stats["unpatched"],
                "patch_delay_observation_count": len(delays),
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
            -_float_or_negative(row.get("median_published_patch_delay_days") or row.get("median_patch_delay_days")),
            -_int(row.get("unpatched_vulnerability_count")),
            str(row.get("vendor") or ""),
        ),
    )


def _flat_delays(
    rows: Sequence[Dict[str, Any]],
    metadata: Dict[str, Dict[str, Any]],
    profile: str,
    field: str,
) -> List[int]:
    delays = []
    for row in rows:
        if str(row.get("patch_status") or "") not in PATCHED_STATUSES:
            continue
        if not _record_passes(metadata, row.get("first_clean_record_id"), profile):
            continue
        value = _int_or_none(row.get(field))
        if value is not None:
            delays.append(value)
    return delays


def _median_flat_vendor_delays(
    rows: Sequence[Dict[str, Any]],
    metadata: Dict[str, Dict[str, Any]],
    profile: str,
    field: str,
) -> float | None:
    delays = _flat_delays(rows, metadata, profile, field)
    return round(median(delays), 2) if delays else None


def _mean_flat_vendor_delays(
    rows: Sequence[Dict[str, Any]],
    metadata: Dict[str, Dict[str, Any]],
    profile: str,
    field: str,
) -> float | None:
    delays = _flat_delays(rows, metadata, profile, field)
    return round(mean(delays), 2) if delays else None


def _rq4_delta_rows(rows: Sequence[Dict[str, Any]], *, baseline_profile: str) -> List[Dict[str, Any]]:
    baseline = {
        str(row.get("vendor") or ""): row
        for row in rows
        if row.get("profile") == baseline_profile
    }
    output = []
    for row in rows:
        profile = str(row.get("profile") or "")
        if profile == baseline_profile:
            continue
        vendor = str(row.get("vendor") or "")
        base = baseline.get(vendor, {})
        output.append(
            {
                "profile": profile,
                "vendor": vendor,
                "baseline_median_patch_delay_days": base.get("median_patch_delay_days"),
                "variant_median_patch_delay_days": row.get("median_patch_delay_days"),
                "delta_median_patch_delay_days": _delta(row.get("median_patch_delay_days"), base.get("median_patch_delay_days")),
                "baseline_median_published_patch_delay_days": base.get("median_published_patch_delay_days"),
                "variant_median_published_patch_delay_days": row.get("median_published_patch_delay_days"),
                "delta_median_published_patch_delay_days": _delta(
                    row.get("median_published_patch_delay_days"),
                    base.get("median_published_patch_delay_days"),
                ),
                "baseline_unpatched_vulnerability_count": base.get("unpatched_vulnerability_count"),
                "variant_unpatched_vulnerability_count": row.get("unpatched_vulnerability_count"),
                "delta_unpatched_vulnerability_count": _delta(
                    row.get("unpatched_vulnerability_count"),
                    base.get("unpatched_vulnerability_count"),
                ),
            }
        )
    return sorted(output, key=lambda row: (row["profile"], row["vendor"]))


def _delta(value: Any, baseline: Any) -> float | None:
    if value in (None, "") or baseline in (None, ""):
        return None
    return round(float(value) - float(baseline), 2)


def _read_csv(path: Path) -> List[Dict[str, Any]]:
    with Path(path).open(newline="", encoding="utf-8") as handle:
        return [dict(row) for row in csv.DictReader(handle)]


def _write_csv(path: Path, rows: Sequence[Dict[str, Any]]) -> None:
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


def _write_latex_table(
    path: Path,
    rows: Sequence[Dict[str, Any]],
    columns: Sequence[tuple[str, str]],
    caption: str,
    label: str,
) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    align = "".join("r" if any(token in key for token in ("count", "days", "delta")) else "l" for key, _ in columns)
    lines = [
        r"\begin{table}[t]",
        r"\centering",
        r"\small",
        f"\\caption{{{_latex_escape(caption)}}}",
        f"\\label{{{_latex_escape(label)}}}",
        f"\\begin{{tabular}}{{{align}}}",
        r"\toprule",
        " & ".join(_latex_escape(header) for _, header in columns) + r" \\",
        r"\midrule",
    ]
    for row in rows:
        lines.append(" & ".join(_latex_escape(_format_cell(row.get(key))) for key, _ in columns) + r" \\")
    lines.extend([r"\bottomrule", r"\end{tabular}", r"\end{table}", ""])
    path.write_text("\n".join(lines), encoding="utf-8")


def _markdown(summary_rows: Sequence[Dict[str, Any]], rq4_delta_rows: Sequence[Dict[str, Any]]) -> str:
    lines = [
        "# Date Quality Sensitivity",
        "",
        "| Profile | Survival rows | Max survival | Median survival | Patch observations | Median patch delay |",
        "|---|---:|---:|---:|---:|---:|",
    ]
    for row in summary_rows:
        lines.append(
            "| {profile} | {survival_observation_count} | {survival_max_days} | {survival_median_days} | "
            "{patch_delay_observation_count} | {patch_delay_median_days} |".format(**{key: _format_cell(value) for key, value in row.items()})
        )
    lines.extend(
        [
            "",
            "## RQ4 Delta From all_dates",
            "",
            "| Profile | Vendor | Median patch delta | Median published delta | Unpatched delta |",
            "|---|---|---:|---:|---:|",
        ]
    )
    for row in rq4_delta_rows:
        lines.append(
            "| {profile} | {vendor} | {delta_median_patch_delay_days} | "
            "{delta_median_published_patch_delay_days} | {delta_unpatched_vulnerability_count} |".format(
                **{key: _format_cell(value) for key, value in row.items()}
            )
        )
    return "\n".join(lines) + "\n"


def _format_cell(value: Any) -> str:
    return "" if value is None else str(value)


def _latex_escape(value: str) -> str:
    replacements = {
        "\\": r"\textbackslash{}",
        "&": r"\&",
        "%": r"\%",
        "$": r"\$",
        "#": r"\#",
        "_": r"\_",
        "{": r"\{",
        "}": r"\}",
        "~": r"\textasciitilde{}",
        "^": r"\textasciicircum{}",
    }
    return "".join(replacements.get(character, character) for character in value)


def _numeric_values(rows: Sequence[Dict[str, Any]], field: str) -> List[float]:
    values = []
    for row in rows:
        value = row.get(field)
        if not _has_number(value):
            continue
        values.append(float(value))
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


def _has_number(value: Any) -> bool:
    if value in (None, ""):
        return False
    try:
        float(value)
        return True
    except (TypeError, ValueError):
        return False


def _int(value: Any) -> int:
    if value in (None, ""):
        return 0
    return int(float(value))


def _int_or_none(value: Any) -> int | None:
    if value in (None, ""):
        return None
    return int(float(value))


def _float_or_negative(value: Any) -> float:
    if value in (None, ""):
        return -1.0
    return float(value)


def _float(value: Any) -> float:
    if value in (None, ""):
        return 0.0
    try:
        return float(value)
    except (TypeError, ValueError):
        return 0.0


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--timeline-dir", required=True, type=Path)
    parser.add_argument("--metadata-records", required=True, type=Path)
    parser.add_argument("--output-dir", required=True, type=Path)
    parser.add_argument("--top-n", type=int, default=20)
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    args = parse_args(argv)
    summary = generate_date_quality_sensitivity(
        timeline_dir=args.timeline_dir,
        metadata_records=args.metadata_records,
        output_dir=args.output_dir,
        top_n=args.top_n,
    )
    print(json.dumps(summary["outputs"], sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
