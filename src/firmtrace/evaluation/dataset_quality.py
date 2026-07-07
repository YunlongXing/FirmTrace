"""Artifact-backed dataset quality and coverage table generation."""

from __future__ import annotations

import csv
import json
from collections import Counter, defaultdict
from pathlib import Path
from statistics import median
from typing import Any, Dict, Iterable, List, Optional, Sequence, Union

from firmtrace.measurements.io import write_csv_report
from firmtrace.measurements.records import MeasurementResult


QUALITY_COLUMNS = [
    "vendor",
    "analysis_firmware",
    "product_timelines",
    "release_date_coverage_pct",
    "extraction_total",
    "extraction_usable_pct",
    "component_firmware",
    "component_coverage_pct",
    "identification_rows",
    "normalized_rows",
    "versioned_normalized_rows",
    "canonical_components",
    "confirmed_cves",
    "firmware_cve_rows",
    "patch_delay_rows",
    "patch_delay_computed_pct",
    "median_patch_delay_days",
]


def generate_dataset_quality_artifacts(
    *,
    output_dir: Union[str, Path],
    timeline_releases: Union[str, Path],
    patch_delays: Union[str, Path],
    vendor_patch_delay_summary: Union[str, Path],
    firmware_cve_index: Union[str, Path],
    extraction_by_vendor: Union[str, Path],
    component_coverage_by_vendor: Union[str, Path],
    normalization_coverage_by_vendor: Union[str, Path],
    normalized_top1_components: Union[str, Path],
    name: str = "dataset_quality",
    component_quality_by_vendor: Optional[Union[str, Path]] = None,
) -> Dict[str, Any]:
    """Generate vendor-level dataset quality artifacts from frozen run outputs."""

    output = Path(output_dir)
    output.mkdir(parents=True, exist_ok=True)

    paths = {
        "timeline_releases": Path(timeline_releases),
        "patch_delays": Path(patch_delays),
        "vendor_patch_delay_summary": Path(vendor_patch_delay_summary),
        "firmware_cve_index": Path(firmware_cve_index),
        "extraction_by_vendor": Path(extraction_by_vendor),
        "component_coverage_by_vendor": Path(component_coverage_by_vendor),
        "normalization_coverage_by_vendor": Path(normalization_coverage_by_vendor),
        "normalized_top1_components": Path(normalized_top1_components),
    }
    if component_quality_by_vendor:
        paths["component_quality_by_vendor"] = Path(component_quality_by_vendor)
    missing = [str(path) for path in paths.values() if not path.exists()]
    if missing:
        raise FileNotFoundError("missing dataset quality inputs: " + ", ".join(missing))

    inputs = {key: _load_csv(path) for key, path in paths.items() if path.suffix == ".csv"}
    rows, summary = build_dataset_quality_rows(
        timeline_releases=inputs["timeline_releases"],
        patch_delays=inputs["patch_delays"],
        vendor_patch_delay_summary=inputs["vendor_patch_delay_summary"],
        firmware_cve_index=inputs["firmware_cve_index"],
        extraction_by_vendor=inputs["extraction_by_vendor"],
        component_coverage_by_vendor=inputs["component_coverage_by_vendor"],
        normalization_coverage_by_vendor=inputs["normalization_coverage_by_vendor"],
        normalized_top1_components=inputs["normalized_top1_components"],
    )

    result = MeasurementResult(
        rq="Dataset",
        name="dataset_quality_by_vendor",
        title="Dataset Quality by Vendor",
        caption=(
            "Vendor-level coverage for the FIRMTRACE metadata, extraction, "
            "component, normalization, vulnerability, and patch-delay pipeline."
        ),
        label="tab:dataset-quality",
        columns=QUALITY_COLUMNS,
        rows=rows,
        figure_x="vendor",
        figure_y="analysis_firmware",
        figure_title="Dataset quality by vendor",
    )
    csv_path = write_csv_report(result, output / "dataset_quality_by_vendor.csv")
    latex_path = _write_latex_quality_table(result, output / "dataset_quality_by_vendor.tex")
    markdown_path = _write_markdown_table(result, output / "dataset_quality_by_vendor.md")
    summary_path = output / "dataset_quality_summary.json"
    summary_data = {
        "name": name,
        "output_dir": str(output),
        "inputs": {key: str(path) for key, path in paths.items()},
        "columns": QUALITY_COLUMNS,
        "vendor_count": len(rows),
        "summary": summary,
        "outputs": {
            "csv": str(csv_path),
            "latex": str(latex_path),
            "markdown": str(markdown_path),
            "summary_json": str(summary_path),
        },
    }
    summary_path.write_text(json.dumps(summary_data, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return summary_data


def build_dataset_quality_rows(
    *,
    timeline_releases: Sequence[Dict[str, Any]],
    patch_delays: Sequence[Dict[str, Any]],
    vendor_patch_delay_summary: Sequence[Dict[str, Any]],
    firmware_cve_index: Sequence[Dict[str, Any]],
    extraction_by_vendor: Sequence[Dict[str, Any]],
    component_coverage_by_vendor: Sequence[Dict[str, Any]],
    normalization_coverage_by_vendor: Sequence[Dict[str, Any]],
    normalized_top1_components: Sequence[Dict[str, Any]],
) -> tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """Return per-vendor quality rows plus aggregate summary statistics."""

    release_stats: Dict[str, Dict[str, Any]] = defaultdict(lambda: {"records": set(), "timelines": set(), "dated": 0})
    for row in timeline_releases:
        vendor = _vendor(row)
        if not vendor:
            continue
        release_stats[vendor]["records"].add(row.get("record_id") or "")
        release_stats[vendor]["timelines"].add(row.get("timeline_key") or _timeline_key(row))
        if row.get("release_date"):
            release_stats[vendor]["dated"] += 1

    patch_stats: Dict[str, Dict[str, int]] = defaultdict(lambda: {"rows": 0, "computed": 0})
    patch_delay_values: List[float] = []
    for row in patch_delays:
        vendor = _vendor(row)
        if not vendor:
            continue
        patch_stats[vendor]["rows"] += 1
        value = _float(row.get("patch_delay_days"))
        if value is not None:
            patch_stats[vendor]["computed"] += 1
            patch_delay_values.append(value)

    cve_stats: Dict[str, Dict[str, Any]] = defaultdict(lambda: {"rows": 0, "cves": set()})
    for row in firmware_cve_index:
        vendor = _vendor(row)
        cve = row.get("vulnerability_id")
        if not vendor or not cve:
            continue
        cve_stats[vendor]["rows"] += 1
        cve_stats[vendor]["cves"].add(cve)

    normalized_stats: Dict[str, Dict[str, Any]] = defaultdict(
        lambda: {"rows": 0, "versioned": 0, "canonical_components": set()}
    )
    for row in normalized_top1_components:
        vendor = _vendor(row)
        if not vendor:
            continue
        normalized_stats[vendor]["rows"] += 1
        version = str(row.get("raw_version") or row.get("version") or "").strip()
        if version and version.casefold() != "unknown":
            normalized_stats[vendor]["versioned"] += 1
        component = row.get("canonical_component") or row.get("canonical_id")
        if component:
            normalized_stats[vendor]["canonical_components"].add(component)

    extraction_rows = {_vendor(row): row for row in extraction_by_vendor if _vendor(row)}
    component_rows = {_vendor(row): row for row in component_coverage_by_vendor if _vendor(row)}
    normalization_rows = {_vendor(row): row for row in normalization_coverage_by_vendor if _vendor(row)}
    patch_summary_rows = {_vendor(row): row for row in vendor_patch_delay_summary if _vendor(row)}

    analysis_vendors = sorted(release_stats)
    rows: List[Dict[str, Any]] = []
    for vendor in analysis_vendors:
        releases = release_stats[vendor]
        analysis_firmware = len(_nonempty(releases["records"]))
        dated = int(releases["dated"])
        patch = patch_stats[vendor]
        extraction = extraction_rows.get(vendor, {})
        component = component_rows.get(vendor, {})
        normalization = normalization_rows.get(vendor, {})
        normalized = normalized_stats[vendor]
        cves = cve_stats[vendor]
        patch_summary = patch_summary_rows.get(vendor, {})

        identification_rows = _int(component.get("components_detected"))
        if identification_rows == 0:
            identification_rows = _int(component.get("identification_rows"))
        normalized_rows = _int(normalization.get("top1_rows")) or int(normalized["rows"])

        rows.append(
            {
                "vendor": vendor,
                "analysis_firmware": analysis_firmware,
                "product_timelines": len(_nonempty(releases["timelines"])),
                "release_date_coverage_pct": _pct(dated, analysis_firmware),
                "extraction_total": _int(extraction.get("total")),
                "extraction_usable_pct": _rate_to_pct(extraction.get("usable_rate")),
                "component_firmware": _int(component.get("firmware_total")),
                "component_coverage_pct": _rate_to_pct(component.get("coverage_rate")),
                "identification_rows": identification_rows,
                "normalized_rows": normalized_rows,
                "versioned_normalized_rows": int(normalized["versioned"]),
                "canonical_components": len(normalized["canonical_components"]),
                "confirmed_cves": len(cves["cves"]),
                "firmware_cve_rows": int(cves["rows"]),
                "patch_delay_rows": int(patch["rows"]),
                "patch_delay_computed_pct": _pct(patch["computed"], patch["rows"]),
                "median_patch_delay_days": _none_if_empty(patch_summary.get("median_patch_delay_days")),
            }
        )

    observed_vendors = set(extraction_rows) | set(component_rows) | set(normalization_rows) | set(normalized_stats) | set(cve_stats)
    excluded_vendors = sorted(observed_vendors - set(analysis_vendors))
    summary = {
        "analysis_vendor_count": len(analysis_vendors),
        "analysis_vendors": analysis_vendors,
        "excluded_nonanalysis_vendors": excluded_vendors,
        "analysis_firmware": sum(_int(row["analysis_firmware"]) for row in rows),
        "product_timelines": sum(_int(row["product_timelines"]) for row in rows),
        "release_date_coverage_pct": _pct(
            sum(1 for row in timeline_releases if row.get("vendor") in analysis_vendors and row.get("release_date")),
            sum(1 for row in timeline_releases if row.get("vendor") in analysis_vendors),
        ),
        "extraction_total": sum(_int(row["extraction_total"]) for row in rows),
        "component_firmware": sum(_int(row["component_firmware"]) for row in rows),
        "identification_rows": sum(_int(row["identification_rows"]) for row in rows),
        "normalized_rows": sum(_int(row["normalized_rows"]) for row in rows),
        "versioned_normalized_rows": sum(_int(row["versioned_normalized_rows"]) for row in rows),
        "confirmed_cves": len({row.get("vulnerability_id") for row in firmware_cve_index if row.get("vulnerability_id")}),
        "firmware_cve_rows": sum(_int(row["firmware_cve_rows"]) for row in rows),
        "patch_delay_rows": sum(_int(row["patch_delay_rows"]) for row in rows),
        "patch_delay_computed_pct": _pct(
            sum(patch_stats[vendor]["computed"] for vendor in analysis_vendors),
            sum(patch_stats[vendor]["rows"] for vendor in analysis_vendors),
        ),
        "global_median_patch_delay_days": _round(median(patch_delay_values)) if patch_delay_values else None,
    }
    return rows, summary


def _write_markdown_table(result: MeasurementResult, path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    headings = [_heading(column) for column in result.columns]
    lines = [
        "# Dataset Quality by Vendor",
        "",
        result.caption,
        "",
        "| " + " | ".join(headings) + " |",
        "| " + " | ".join("---" for _ in headings) + " |",
    ]
    for row in result.rows:
        lines.append("| " + " | ".join(_format_cell(row.get(column)) for column in result.columns) + " |")
    lines.append("")
    path.write_text("\n".join(lines), encoding="utf-8")
    return path


def _write_latex_quality_table(result: MeasurementResult, path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    headers = {
        "vendor": "Vendor",
        "analysis_firmware": "Analysis FW",
        "product_timelines": "Products",
        "release_date_coverage_pct": "Date \\%",
        "extraction_total": "Extracted FW",
        "extraction_usable_pct": "Usable \\%",
        "component_firmware": "Component FW",
        "component_coverage_pct": "Component \\%",
        "identification_rows": "ID rows",
        "normalized_rows": "Norm. rows",
        "versioned_normalized_rows": "Versioned rows",
        "canonical_components": "Components",
        "confirmed_cves": "CVEs",
        "firmware_cve_rows": "FW--CVE rows",
        "patch_delay_rows": "Patch rows",
        "patch_delay_computed_pct": "Delay \\%",
        "median_patch_delay_days": "Median delay",
    }
    align = "l" + "r" * (len(result.columns) - 1)
    lines = [
        "\\begin{table*}[t]",
        "\\centering",
        "\\scriptsize",
        f"\\caption{{{_latex_escape(result.caption)}}}",
        f"\\label{{{_latex_escape(result.label)}}}",
        "\\resizebox{\\linewidth}{!}{%",
        f"\\begin{{tabular}}{{{align}}}",
        "\\toprule",
        " & ".join(headers[column] for column in result.columns) + " \\\\",
        "\\midrule",
    ]
    for row in result.rows:
        values = [_latex_escape(_format_cell(row.get(column))) for column in result.columns]
        lines.append(" & ".join(values) + " \\\\")
    lines.extend(["\\bottomrule", "\\end{tabular}%", "}", "\\end{table*}", ""])
    path.write_text("\n".join(lines), encoding="utf-8")
    return path


def _load_csv(path: Path) -> List[Dict[str, str]]:
    with Path(path).open(newline="", encoding="utf-8") as handle:
        return [dict(row) for row in csv.DictReader(handle)]


def _vendor(row: Dict[str, Any]) -> str:
    return str(row.get("vendor") or row.get("Vendor") or "").strip()


def _timeline_key(row: Dict[str, Any]) -> str:
    return "::".join(str(row.get(key) or "") for key in ["vendor", "product", "model"])


def _nonempty(values: Iterable[str]) -> set[str]:
    return {value for value in values if value}


def _int(value: object) -> int:
    if value in (None, ""):
        return 0
    try:
        return int(float(str(value)))
    except (TypeError, ValueError):
        return 0


def _float(value: object) -> Optional[float]:
    if value in (None, ""):
        return None
    try:
        return float(str(value))
    except (TypeError, ValueError):
        return None


def _pct(numerator: int, denominator: int) -> Optional[float]:
    if not denominator:
        return None
    return _round((numerator / denominator) * 100.0)


def _rate_to_pct(value: object) -> Optional[float]:
    number = _float(value)
    if number is None:
        return None
    return _round(number * 100.0)


def _round(value: float) -> float:
    return round(float(value), 2)


def _none_if_empty(value: object) -> object:
    if value in (None, ""):
        return None
    number = _float(value)
    return _round(number) if number is not None else value


def _format_cell(value: object) -> str:
    if value is None:
        return ""
    if isinstance(value, float):
        return f"{value:.2f}".rstrip("0").rstrip(".")
    return str(value)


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


def _heading(column: str) -> str:
    headings = {
        "release_date_coverage_pct": "Release date %",
        "extraction_usable_pct": "Extraction usable %",
        "component_coverage_pct": "Component coverage %",
        "patch_delay_computed_pct": "Patch delay computed %",
    }
    return headings.get(column, column.replace("_", " ").title())
