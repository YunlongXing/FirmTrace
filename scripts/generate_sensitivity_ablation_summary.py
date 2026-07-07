#!/usr/bin/env python3
"""Generate sensitivity and ablation summary tables."""

from __future__ import annotations

import argparse
import csv
import json
from pathlib import Path
from typing import Any, Dict, List, Mapping, Sequence


def generate_sensitivity_ablation_summary(
    *,
    output_dir: Path,
    name: str,
    date_quality_summary: Path,
    rq2_variant_dirs: Sequence[Path],
    vulnerability_summary: Path,
    normalization_summary: Path,
    measurement_dir: Path,
) -> Dict[str, Any]:
    output = Path(output_dir)
    output.mkdir(parents=True, exist_ok=True)

    rows: List[Dict[str, str]] = []
    rows.extend(_date_quality_rows(date_quality_summary))
    rows.extend(_rq2_rows(rq2_variant_dirs))
    rows.extend(_mapping_rows(vulnerability_summary))
    rows.extend(_normalization_rows(normalization_summary))
    rows.extend(_rq5_rows(measurement_dir))

    outputs = {
        "csv": output / "sensitivity_ablation_summary.csv",
        "latex": output / "sensitivity_ablation_summary.tex",
        "markdown": output / "sensitivity_ablation_summary.md",
        "summary_json": output / "sensitivity_ablation_summary.json",
    }
    columns = ["analysis", "variant", "population", "top_result", "key_numbers", "interpretation"]
    _write_csv(outputs["csv"], rows, columns)
    _write_latex(outputs["latex"], rows, columns)
    outputs["markdown"].write_text(_markdown(rows, columns, name), encoding="utf-8")
    summary = {
        "name": name,
        "output_dir": str(output),
        "rows": len(rows),
        "outputs": {key: str(path) for key, path in outputs.items()},
        "inputs": {
            "date_quality_summary": str(date_quality_summary),
            "rq2_variant_dirs": [str(path) for path in rq2_variant_dirs],
            "vulnerability_summary": str(vulnerability_summary),
            "normalization_summary": str(normalization_summary),
            "measurement_dir": str(measurement_dir),
        },
    }
    outputs["summary_json"].write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return summary


def _date_quality_rows(path: Path) -> List[Dict[str, str]]:
    rows = []
    for row in _load_csv(path):
        rows.append(
            {
                "analysis": "Date quality",
                "variant": row.get("profile", ""),
                "population": row.get("survival_observation_count", ""),
                "top_result": f"max survival {row.get('survival_max_days', '')} days",
                "key_numbers": (
                    f"patch rows {row.get('patch_delay_rows', '')}; "
                    f"median patch delay {row.get('patch_delay_median_days', '')}"
                ),
                "interpretation": "Survival and patch-delay sensitivity to release-date confidence.",
            }
        )
    return rows


def _rq2_rows(dirs: Sequence[Path]) -> List[Dict[str, str]]:
    rows = []
    for directory in dirs:
        summary = _load_json(Path(directory) / "summary.json")
        csv_path = Path(directory) / "csv" / "rq2_vulnerability_propagation_clean_date_bounded.csv"
        top = _first_csv_row(csv_path)
        filters = summary.get("filters", {})
        rows.append(
            {
                "analysis": "RQ2 propagation",
                "variant": Path(directory).name,
                "population": str(summary.get("clean_counts", {}).get("firmware_cve_rows", "")),
                "top_result": top.get("vulnerability_id", ""),
                "key_numbers": (
                    f"{top.get('vendor_count', '')} vendors; {top.get('product_count', '')} products; "
                    f"{top.get('firmware_count', '')} firmware; min_conf={filters.get('min_date_confidence', '')}; "
                    f"max_published={filters.get('max_published_date', '') or 'none'}"
                ),
                "interpretation": "Date-confidence and CVE-publication cutoff sensitivity for propagation rankings.",
            }
        )
    return rows


def _mapping_rows(path: Path) -> List[Dict[str, str]]:
    summary = _load_json(path)
    status = summary.get("mapping_status_counts", {})
    rows = [
        {
            "analysis": "Vulnerability mapping",
            "variant": "confirmed_only",
            "population": str(status.get("CONFIRMED", "")),
            "top_result": "CONFIRMED",
            "key_numbers": f"potential rows retained separately: {status.get('POTENTIAL', '')}; unique vulnerabilities: {summary.get('unique_vulnerabilities', '')}",
            "interpretation": "Main RQ graph uses confirmed mappings; potential rows are available for appendix/sensitivity.",
        }
    ]
    if "removed_mapping_rows" in summary or "source_mapping_rows" in summary:
        rows.append(
            {
                "analysis": "Vulnerability mapping",
                "variant": "precision_filter_delta",
                "population": str(summary.get("mapping_rows", "")),
                "top_result": "filtered Phase 5",
                "key_numbers": f"removed mapping rows: {summary.get('removed_mapping_rows', '')}; source rows: {summary.get('source_mapping_rows', '')}",
                "interpretation": "Rows depending on demoted component versions are removed without re-querying live sources.",
            }
        )
    else:
        rows.append(
            {
                "analysis": "Vulnerability mapping",
                "variant": "combined_precision_filtered_inputs",
                "population": str(summary.get("mapping_rows", "")),
                "top_result": "combined Phase 5",
                "key_numbers": f"selected rows {summary.get('selected_rows', '')}; skipped unknown-version rows {summary.get('skipped_unknown_version_rows', '')}",
                "interpretation": "The combined run already consumes the precision-filtered normalized top1 artifact and skips unknown versions.",
            }
        )
    return rows


def _normalization_rows(path: Path) -> List[Dict[str, str]]:
    summary = _load_json(path)
    return [
        {
            "analysis": "Component normalization",
            "variant": "versioned_vs_unknown",
            "population": str(summary.get("top1_rows", "")),
            "top_result": "top-1 normalized rows",
            "key_numbers": f"versioned {summary.get('versioned_top1_rows', '')}; unknown-version {summary.get('unknown_version_top1_rows', '')}",
            "interpretation": "Unknown versions remain in reuse analysis but are skipped for precision-oriented CVE mapping.",
        }
    ]


def _rq5_rows(measurement_dir: Path) -> List[Dict[str, str]]:
    top = _first_csv_row(Path(measurement_dir) / "csv" / "rq5_dominant_components.csv")
    return [
        {
            "analysis": "RQ5 dominance",
            "variant": "userspace_only",
            "population": top.get("firmware_count", ""),
            "top_result": top.get("canonical_component", ""),
            "key_numbers": f"{top.get('vendor_count', '')} vendors; {top.get('product_count', '')} products; {top.get('vulnerability_count', '')} vulnerabilities",
            "interpretation": "Main RQ5 excludes kernel-space dominance to focus on userspace/library supply-chain components.",
        }
    ]


def _load_json(path: Path) -> Dict[str, Any]:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def _load_csv(path: Path) -> List[Dict[str, str]]:
    with Path(path).open(newline="", encoding="utf-8") as handle:
        return [dict(row) for row in csv.DictReader(handle)]


def _first_csv_row(path: Path) -> Dict[str, str]:
    with Path(path).open(newline="", encoding="utf-8") as handle:
        return next(csv.DictReader(handle), {})


def _write_csv(path: Path, rows: Sequence[Mapping[str, str]], columns: Sequence[str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(columns))
        writer.writeheader()
        writer.writerows(rows)


def _write_latex(path: Path, rows: Sequence[Mapping[str, str]], columns: Sequence[str]) -> None:
    lines = [
        r"\begin{table*}[t]",
        r"\centering",
        r"\small",
        r"\caption{Sensitivity and ablation checks for the FIRMTRACE evaluation run.}",
        r"\label{tab:sensitivity-ablation}",
        r"\begin{tabular}{lllll}",
        r"\toprule",
        r"Analysis & Variant & Population & Top Result & Key Numbers \\",
        r"\midrule",
    ]
    for row in rows:
        lines.append(" & ".join(_latex_escape(row[column]) for column in columns[:-1]) + r" \\")
    lines.extend([r"\bottomrule", r"\end{tabular}", r"\end{table*}", ""])
    path.write_text("\n".join(lines), encoding="utf-8")


def _markdown(rows: Sequence[Mapping[str, str]], columns: Sequence[str], name: str) -> str:
    lines = [
        f"# {name}",
        "",
        "| " + " | ".join(column.replace("_", " ").title() for column in columns) + " |",
        "| " + " | ".join("---" for _ in columns) + " |",
    ]
    for row in rows:
        lines.append("| " + " | ".join(row[column] for column in columns) + " |")
    lines.append("")
    return "\n".join(lines)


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
    return "".join(replacements.get(character, character) for character in str(value))


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", required=True, type=Path)
    parser.add_argument("--name", default="sensitivity_ablation_summary")
    parser.add_argument("--date-quality-summary", required=True, type=Path)
    parser.add_argument("--rq2-variant-dir", action="append", required=True, type=Path)
    parser.add_argument("--vulnerability-summary", required=True, type=Path)
    parser.add_argument("--normalization-summary", required=True, type=Path)
    parser.add_argument("--measurement-dir", required=True, type=Path)
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    summary = generate_sensitivity_ablation_summary(
        output_dir=args.output_dir,
        name=args.name,
        date_quality_summary=args.date_quality_summary,
        rq2_variant_dirs=args.rq2_variant_dir,
        vulnerability_summary=args.vulnerability_summary,
        normalization_summary=args.normalization_summary,
        measurement_dir=args.measurement_dir,
    )
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
