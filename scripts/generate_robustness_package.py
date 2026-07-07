#!/usr/bin/env python3
"""Generate a robustness and sensitivity package."""

from __future__ import annotations

import argparse
import csv
import json
from pathlib import Path
from typing import Any, Mapping, Sequence


def generate_robustness_package(
    *,
    output_dir: Path,
    name: str,
    raw_measurement_dir: Path,
    primary_measurement_dir: Path,
    date_quality_dir: Path,
    vendor_sensitivity_dir: Path,
    confirmed_potential_measurement_dir: Path | None = None,
    vulnerability_summary: Path | None = None,
    normalization_summary: Path | None = None,
) -> dict[str, Any]:
    """Write robustness tables summarizing baseline sensitivity checks."""

    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    raw_measurement_dir = Path(raw_measurement_dir)
    primary_measurement_dir = Path(primary_measurement_dir)
    date_quality_dir = Path(date_quality_dir)
    vendor_sensitivity_dir = Path(vendor_sensitivity_dir)
    confirmed_potential_measurement_dir = (
        Path(confirmed_potential_measurement_dir) if confirmed_potential_measurement_dir else None
    )

    raw = _measurement_snapshot(raw_measurement_dir)
    primary = _measurement_snapshot(primary_measurement_dir)
    confirmed_potential = (
        _measurement_snapshot(confirmed_potential_measurement_dir)
        if confirmed_potential_measurement_dir
        else {}
    )
    date_rows = _read_csv(date_quality_dir / "date_quality_sensitivity_summary.csv")
    leave_one_rows = _read_csv(vendor_sensitivity_dir / "leave_one_vendor_out.csv")
    dominance_rows = _read_csv(vendor_sensitivity_dir / "vendor_dominance_summary.csv")
    balanced_components = _read_csv(vendor_sensitivity_dir / "vendor_balanced_component_reuse.csv")
    balanced_vulnerabilities = _read_csv(
        vendor_sensitivity_dir / "vendor_balanced_vulnerability_propagation.csv"
    )
    vulnerability = _load_json(Path(vulnerability_summary)) if vulnerability_summary else {}
    normalization = _load_json(Path(normalization_summary)) if normalization_summary else {}

    overview_rows = _overview_rows(
        raw=raw,
        primary=primary,
        confirmed_potential=confirmed_potential,
        date_rows=date_rows,
        leave_one_rows=leave_one_rows,
        dominance_rows=dominance_rows,
        vulnerability=vulnerability,
        normalization=normalization,
    )
    rq_delta_rows = _rq_delta_rows(raw, primary, confirmed_potential)
    userspace_rows = _userspace_delta_rows(raw, primary)
    vendor_stability_rows = _vendor_stability_rows(leave_one_rows)
    date_summary_rows = _date_summary_rows(date_rows)

    outputs = {
        "summary_json": output_dir / "robustness_package_summary.json",
        "overview_csv": output_dir / "robustness_overview.csv",
        "overview_tex": output_dir / "robustness_overview.tex",
        "overview_md": output_dir / "robustness_overview.md",
        "rq_delta_csv": output_dir / "rq_delta_summary.csv",
        "userspace_delta_csv": output_dir / "userspace_vs_all_components.csv",
        "vendor_stability_csv": output_dir / "vendor_leave_one_out_stability.csv",
        "date_quality_csv": output_dir / "date_quality_profile_summary.csv",
        "readme_md": output_dir / "ROBUSTNESS_PACKAGE.md",
    }
    _write_csv(outputs["overview_csv"], overview_rows, _OVERVIEW_FIELDS)
    _write_csv(outputs["rq_delta_csv"], rq_delta_rows, _RQ_DELTA_FIELDS)
    _write_csv(outputs["userspace_delta_csv"], userspace_rows, _USERSPACE_FIELDS)
    _write_csv(outputs["vendor_stability_csv"], vendor_stability_rows, _VENDOR_STABILITY_FIELDS)
    _write_csv(outputs["date_quality_csv"], date_summary_rows, _DATE_FIELDS)
    _write_latex(outputs["overview_tex"], overview_rows)
    _write_markdown(outputs["overview_md"], overview_rows, _OVERVIEW_FIELDS, f"{name} Robustness Overview")
    outputs["readme_md"].write_text(
        _readme(
            name=name,
            overview_rows=overview_rows,
            raw_measurement_dir=raw_measurement_dir,
            primary_measurement_dir=primary_measurement_dir,
            confirmed_potential_measurement_dir=confirmed_potential_measurement_dir,
            date_quality_dir=date_quality_dir,
            vendor_sensitivity_dir=vendor_sensitivity_dir,
        ),
        encoding="utf-8",
    )

    summary = {
        "name": name,
        "output_dir": str(output_dir),
        "inputs": {
            "raw_measurement_dir": str(raw_measurement_dir),
            "primary_measurement_dir": str(primary_measurement_dir),
            "confirmed_potential_measurement_dir": str(confirmed_potential_measurement_dir or ""),
            "date_quality_dir": str(date_quality_dir),
            "vendor_sensitivity_dir": str(vendor_sensitivity_dir),
            "vulnerability_summary": str(vulnerability_summary or ""),
            "normalization_summary": str(normalization_summary or ""),
        },
        "input_counts": {
            "date_quality_profiles": len(date_rows),
            "vendor_leave_one_out_rows": len(leave_one_rows),
            "vendor_dominance_rows": len(dominance_rows),
            "balanced_component_rows": len(balanced_components),
            "balanced_vulnerability_rows": len(balanced_vulnerabilities),
        },
        "overview_rows": len(overview_rows),
        "outputs": {key: str(path) for key, path in outputs.items()},
    }
    outputs["summary_json"].write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return summary


_OVERVIEW_FIELDS = ["analysis", "baseline", "variant", "baseline_result", "variant_result", "interpretation"]
_RQ_DELTA_FIELDS = ["rq", "baseline_profile", "variant_profile", "baseline_top", "variant_top", "baseline_key_numbers", "variant_key_numbers"]
_USERSPACE_FIELDS = ["profile", "rank", "component", "vendor_count", "product_count", "firmware_count", "vulnerability_count", "interpretation"]
_VENDOR_STABILITY_FIELDS = ["metric", "baseline", "stable_rows", "total_rows", "stability_pct", "changed_rows"]
_DATE_FIELDS = ["profile", "survival_rows", "max_survival_days", "median_survival_days", "patch_rows", "median_patch_delay_days", "published_median_patch_delay_days"]


def _measurement_snapshot(directory: Path) -> dict[str, Any]:
    if not directory:
        return {}
    csv_dir = Path(directory) / "csv"
    summary = _load_json(Path(directory) / "summary.json")
    return {
        "dir": str(directory),
        "summary": summary,
        "rq1": _first_csv_row(csv_dir / "rq1_component_reuse.csv"),
        "rq2": _first_csv_row(csv_dir / "rq2_vulnerability_propagation.csv"),
        "rq3": _first_csv_row(csv_dir / "rq3_vulnerability_survival.csv"),
        "rq4": _first_csv_row(csv_dir / "rq4_vendor_patch_delay.csv"),
        "rq5": _read_csv(csv_dir / "rq5_dominant_components.csv"),
    }


def _overview_rows(
    *,
    raw: Mapping[str, Any],
    primary: Mapping[str, Any],
    confirmed_potential: Mapping[str, Any],
    date_rows: Sequence[Mapping[str, str]],
    leave_one_rows: Sequence[Mapping[str, str]],
    dominance_rows: Sequence[Mapping[str, str]],
    vulnerability: Mapping[str, Any],
    normalization: Mapping[str, Any],
) -> list[dict[str, str]]:
    rows = [
        {
            "analysis": "RQ2 date bounding",
            "baseline": "raw confirmed",
            "variant": "strict/date-bounded",
            "baseline_result": _rq2_text(raw.get("rq2", {})),
            "variant_result": _rq2_text(primary.get("rq2", {})),
            "interpretation": "Propagation ranking is reported after release-date confidence and CVE-publication cutoffs.",
        },
        {
            "analysis": "RQ3/RQ4 outlier audit",
            "baseline": "raw timeline",
            "variant": "clean timeline",
            "baseline_result": _rq3_rq4_text(raw),
            "variant_result": _rq3_rq4_text(primary),
            "interpretation": "Survival and patch-delay claims use the audited clean profile.",
        },
        {
            "analysis": "RQ5 userspace focus",
            "baseline": "all components",
            "variant": "userspace-only",
            "baseline_result": _rq5_text(_first(raw.get("rq5", []))),
            "variant_result": _rq5_text(_first(primary.get("rq5", []))),
            "interpretation": "Kernel-space dominance is retained in appendix but excluded from main ecosystem library ranking.",
        },
        {
            "analysis": "Version availability",
            "baseline": "all normalized top1 rows",
            "variant": "versioned rows eligible for CVE mapping",
            "baseline_result": str(normalization.get("top1_rows", "")),
            "variant_result": str(normalization.get("versioned_top1_rows", "")),
            "interpretation": "Unknown-version rows remain in reuse measurements but are skipped for precision-oriented vulnerability mapping.",
        },
        {
            "analysis": "Potential mappings",
            "baseline": "CONFIRMED",
            "variant": "CONFIRMED+POTENTIAL",
            "baseline_result": _status_text(vulnerability),
            "variant_result": _rq2_text(confirmed_potential.get("rq2", {})) if confirmed_potential else "not generated",
            "interpretation": "The main graph is precision-oriented; potential mappings bound the upper sensitivity view.",
        },
        {
            "analysis": "Vendor dominance",
            "baseline": "all vendors",
            "variant": "leave-one-vendor-out",
            "baseline_result": _dominance_text(dominance_rows),
            "variant_result": _stability_text(_vendor_stability_rows(leave_one_rows)),
            "interpretation": "Leave-one-out checks whether top components and top CVEs are driven by a single vendor.",
        },
        {
            "analysis": "Date confidence",
            "baseline": "all dates",
            "variant": "confidence/conservative profiles",
            "baseline_result": _date_profile_text(date_rows, "all_dates"),
            "variant_result": "; ".join(_date_profile_text(date_rows, profile) for profile in ["confidence_ge_0_7", "conservative_no_embedded_pre2010"]),
            "interpretation": "Date-confidence profiles quantify sensitivity of survival and patch-delay measurements.",
        },
    ]
    return rows


def _rq_delta_rows(raw: Mapping[str, Any], primary: Mapping[str, Any], confirmed_potential: Mapping[str, Any]) -> list[dict[str, str]]:
    rows = []
    for rq in ["rq1", "rq2", "rq3", "rq4"]:
        rows.append(
            {
                "rq": rq.upper(),
                "baseline_profile": "raw confirmed",
                "variant_profile": "quality-filtered",
                "baseline_top": _top_text(rq, raw.get(rq, {})),
                "variant_top": _top_text(rq, primary.get(rq, {})),
                "baseline_key_numbers": _key_numbers(rq, raw.get(rq, {})),
                "variant_key_numbers": _key_numbers(rq, primary.get(rq, {})),
            }
        )
    if confirmed_potential:
        rows.append(
            {
                "rq": "RQ2",
                "baseline_profile": "quality-filtered confirmed",
                "variant_profile": "confirmed+potential",
                "baseline_top": _top_text("rq2", primary.get("rq2", {})),
                "variant_top": _top_text("rq2", confirmed_potential.get("rq2", {})),
                "baseline_key_numbers": _key_numbers("rq2", primary.get("rq2", {})),
                "variant_key_numbers": _key_numbers("rq2", confirmed_potential.get("rq2", {})),
            }
        )
    return rows


def _userspace_delta_rows(raw: Mapping[str, Any], primary: Mapping[str, Any]) -> list[dict[str, str]]:
    rows = []
    for profile, values in [("all_components", raw.get("rq5", [])), ("userspace_only", primary.get("rq5", []))]:
        for rank, row in enumerate(values[:10], start=1):
            rows.append(
                {
                    "profile": profile,
                    "rank": str(rank),
                    "component": row.get("canonical_component", ""),
                    "vendor_count": row.get("vendor_count", ""),
                    "product_count": row.get("product_count", ""),
                    "firmware_count": row.get("firmware_count", ""),
                    "vulnerability_count": row.get("vulnerability_count", ""),
                    "interpretation": "userspace-focused RQ5" if profile == "userspace_only" else "all-component RQ5",
                }
            )
    return rows


def _vendor_stability_rows(rows: Sequence[Mapping[str, str]]) -> list[dict[str, str]]:
    if not rows:
        return []
    baseline = next((row for row in rows if row.get("excluded_vendor") == "ALL"), rows[0])
    baseline_component = baseline.get("top_component", "")
    baseline_vuln = baseline.get("top_vulnerability", "")
    variants = [row for row in rows if row.get("excluded_vendor") != "ALL"]
    component_stable = [row for row in variants if row.get("top_component") == baseline_component]
    vuln_stable = [row for row in variants if row.get("top_vulnerability") == baseline_vuln]
    return [
        {
            "metric": "top_component",
            "baseline": baseline_component,
            "stable_rows": str(len(component_stable)),
            "total_rows": str(len(variants)),
            "stability_pct": _pct(len(component_stable), len(variants)),
            "changed_rows": "; ".join(row.get("excluded_vendor", "") for row in variants if row.get("top_component") != baseline_component),
        },
        {
            "metric": "top_vulnerability",
            "baseline": baseline_vuln,
            "stable_rows": str(len(vuln_stable)),
            "total_rows": str(len(variants)),
            "stability_pct": _pct(len(vuln_stable), len(variants)),
            "changed_rows": "; ".join(row.get("excluded_vendor", "") for row in variants if row.get("top_vulnerability") != baseline_vuln),
        },
    ]


def _date_summary_rows(rows: Sequence[Mapping[str, str]]) -> list[dict[str, str]]:
    out = []
    for row in rows:
        out.append(
            {
                "profile": row.get("profile", ""),
                "survival_rows": row.get("survival_observation_count", ""),
                "max_survival_days": row.get("survival_max_days", ""),
                "median_survival_days": row.get("survival_median_days", ""),
                "patch_rows": row.get("patch_delay_rows", ""),
                "median_patch_delay_days": row.get("patch_delay_median_days", ""),
                "published_median_patch_delay_days": row.get("published_patch_delay_median_days", ""),
            }
        )
    return out


def _rq2_text(row: Mapping[str, Any]) -> str:
    if not row:
        return ""
    return (
        f"{row.get('vulnerability_id', '')}: {row.get('vendor_count', '')} vendors, "
        f"{row.get('firmware_count', '')} firmware, {row.get('propagation_span_days', '')} days"
    )


def _rq3_rq4_text(snapshot: Mapping[str, Any]) -> str:
    rq3 = snapshot.get("rq3", {})
    rq4 = snapshot.get("rq4", {})
    return (
        f"RQ3 {rq3.get('vulnerability_id', '')} {rq3.get('survival_days', '')} days; "
        f"RQ4 {rq4.get('vendor', '')} median {rq4.get('median_patch_delay_days', '')} days"
    )


def _rq5_text(row: Mapping[str, Any]) -> str:
    if not row:
        return ""
    return f"{row.get('canonical_component', '')}: {row.get('vendor_count', '')} vendors, {row.get('firmware_count', '')} firmware"


def _status_text(summary: Mapping[str, Any]) -> str:
    counts = summary.get("mapping_status_counts", {})
    return (
        f"{counts.get('CONFIRMED', '')} confirmed; {counts.get('POTENTIAL', '')} potential; "
        f"{summary.get('unique_vulnerabilities', '')} unique CVEs"
    )


def _dominance_text(rows: Sequence[Mapping[str, str]]) -> str:
    if not rows:
        return ""
    top = rows[0]
    return f"{top.get('vendor', '')}: {top.get('firmware_count', '')} firmware, {top.get('firmware_cve_share_pct', '')}% firmware-CVE rows"


def _stability_text(rows: Sequence[Mapping[str, str]]) -> str:
    return "; ".join(f"{row['metric']} stable {row['stable_rows']}/{row['total_rows']}" for row in rows)


def _date_profile_text(rows: Sequence[Mapping[str, str]], profile: str) -> str:
    row = next((item for item in rows if item.get("profile") == profile), {})
    if not row:
        return f"{profile}: missing"
    return (
        f"{profile}: max survival {row.get('survival_max_days', '')}, "
        f"median patch {row.get('patch_delay_median_days', '')}"
    )


def _top_text(rq: str, row: Mapping[str, Any]) -> str:
    if rq == "rq1":
        return row.get("canonical_component", "")
    if rq == "rq2":
        return row.get("vulnerability_id", "")
    if rq == "rq3":
        return row.get("vulnerability_id", "")
    if rq == "rq4":
        return row.get("vendor", "")
    return ""


def _key_numbers(rq: str, row: Mapping[str, Any]) -> str:
    if rq == "rq1":
        return f"{row.get('vendor_count', '')} vendors; {row.get('firmware_count', '')} firmware"
    if rq == "rq2":
        return f"{row.get('vendor_count', '')} vendors; {row.get('firmware_count', '')} firmware; {row.get('propagation_span_days', '')} days"
    if rq == "rq3":
        return f"{row.get('survival_days', '')} days; {row.get('affected_firmware_count', '')} firmware"
    if rq == "rq4":
        return f"median {row.get('median_patch_delay_days', '')}; unpatched {row.get('unpatched_vulnerability_count', '')}"
    return ""


def _first(rows: Sequence[Mapping[str, Any]]) -> Mapping[str, Any]:
    return rows[0] if rows else {}


def _first_csv_row(path: Path) -> dict[str, str]:
    rows = _read_csv(path)
    return rows[0] if rows else {}


def _read_csv(path: Path) -> list[dict[str, str]]:
    if not Path(path).exists():
        return []
    with Path(path).open(newline="", encoding="utf-8") as handle:
        return [dict(row) for row in csv.DictReader(handle)]


def _load_json(path: Path) -> dict[str, Any]:
    if not Path(path).exists():
        return {}
    return json.loads(Path(path).read_text(encoding="utf-8"))


def _write_csv(path: Path, rows: Sequence[Mapping[str, Any]], fields: Sequence[str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(fields))
        writer.writeheader()
        writer.writerows(rows)


def _write_markdown(path: Path, rows: Sequence[Mapping[str, str]], fields: Sequence[str], title: str) -> None:
    lines = [
        f"# {title}",
        "",
        "| " + " | ".join(field.replace("_", " ").title() for field in fields) + " |",
        "| " + " | ".join("---" for _ in fields) + " |",
    ]
    for row in rows:
        lines.append("| " + " | ".join(str(row.get(field, "")) for field in fields) + " |")
    lines.append("")
    path.write_text("\n".join(lines), encoding="utf-8")


def _write_latex(path: Path, rows: Sequence[Mapping[str, str]]) -> None:
    lines = [
        r"\begin{table*}[t]",
        r"\centering",
        r"\small",
        r"\caption{Robustness and sensitivity checks for the FIRMTRACE quality-filtered baseline.}",
        r"\label{tab:robustness-sensitivity}",
        r"\begin{tabular}{lllll}",
        r"\toprule",
        r"Analysis & Baseline & Variant & Baseline Result & Variant Result \\",
        r"\midrule",
    ]
    for row in rows:
        lines.append(
            " & ".join(
                _latex_escape(row.get(field, ""))
                for field in ["analysis", "baseline", "variant", "baseline_result", "variant_result"]
            )
            + r" \\"
        )
    lines.extend([r"\bottomrule", r"\end{tabular}", r"\end{table*}", ""])
    path.write_text("\n".join(lines), encoding="utf-8")


def _readme(
    *,
    name: str,
    overview_rows: Sequence[Mapping[str, str]],
    raw_measurement_dir: Path,
    primary_measurement_dir: Path,
    confirmed_potential_measurement_dir: Path | None,
    date_quality_dir: Path,
    vendor_sensitivity_dir: Path,
) -> str:
    lines = [
        f"# Robustness Package: {name}",
        "",
        "This package collects sensitivity checks for the quality-filtered FIRMTRACE baseline.",
        "",
        "## Inputs",
        "",
        f"- Raw confirmed measurements: `{raw_measurement_dir}`",
        f"- Primary measurements: `{primary_measurement_dir}`",
        f"- Confirmed+potential measurements: `{confirmed_potential_measurement_dir or ''}`",
        f"- Date-quality sensitivity: `{date_quality_dir}`",
        f"- Vendor sensitivity: `{vendor_sensitivity_dir}`",
        "",
        "## Checks",
        "",
    ]
    for row in overview_rows:
        lines.append(
            f"- {row['analysis']}: {row['baseline_result']} -> {row['variant_result']}. {row['interpretation']}"
        )
    lines.append("")
    return "\n".join(lines)


def _pct(part: int, whole: int) -> str:
    if whole <= 0:
        return "0.00"
    return f"{(part / whole) * 100:.2f}"


def _latex_escape(value: Any) -> str:
    text = str(value)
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
    return "".join(replacements.get(character, character) for character in text)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", required=True, type=Path)
    parser.add_argument("--name", default="robustness_package")
    parser.add_argument("--raw-measurement-dir", required=True, type=Path)
    parser.add_argument("--primary-measurement-dir", required=True, type=Path)
    parser.add_argument("--date-quality-dir", required=True, type=Path)
    parser.add_argument("--vendor-sensitivity-dir", required=True, type=Path)
    parser.add_argument("--confirmed-potential-measurement-dir", type=Path)
    parser.add_argument("--vulnerability-summary", type=Path)
    parser.add_argument("--normalization-summary", type=Path)
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    summary = generate_robustness_package(
        output_dir=args.output_dir,
        name=args.name,
        raw_measurement_dir=args.raw_measurement_dir,
        primary_measurement_dir=args.primary_measurement_dir,
        date_quality_dir=args.date_quality_dir,
        vendor_sensitivity_dir=args.vendor_sensitivity_dir,
        confirmed_potential_measurement_dir=args.confirmed_potential_measurement_dir,
        vulnerability_summary=args.vulnerability_summary,
        normalization_summary=args.normalization_summary,
    )
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
