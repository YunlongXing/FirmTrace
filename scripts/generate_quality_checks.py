#!/usr/bin/env python3
"""Generate FIRMTRACE survival-outlier and NVD-error quality checks."""

from __future__ import annotations

import argparse
import csv
from collections import Counter, defaultdict
from datetime import datetime
import json
from pathlib import Path
from typing import Any, Dict, Iterable, List, Sequence


UNKNOWN = {"", "UNKNOWN", "N/A", "NONE", "NULL"}


def read_csv(path: Path) -> List[Dict[str, str]]:
    with path.open(newline="", encoding="utf-8") as handle:
        return list(csv.DictReader(handle))


def write_csv(path: Path, rows: Sequence[Dict[str, Any]], fields: Sequence[str] | None = None) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if fields is None:
        field_list: List[str] = []
        for row in rows:
            for key in row:
                if key not in field_list:
                    field_list.append(key)
    else:
        field_list = list(fields)
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=field_list)
        writer.writeheader()
        writer.writerows(rows)


def write_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, sort_keys=True), encoding="utf-8")


def latex_escape(value: Any) -> str:
    text = str(value if value is not None else "")
    replacements = [
        ("\\", r"\textbackslash{}"),
        ("&", r"\&"),
        ("%", r"\%"),
        ("$", r"\$"),
        ("#", r"\#"),
        ("_", r"\_"),
        ("{", r"\{"),
        ("}", r"\}"),
        ("~", r"\textasciitilde{}"),
        ("^", r"\textasciicircum{}"),
    ]
    for old, new in replacements:
        text = text.replace(old, new)
    return text


def write_latex_table(
    path: Path,
    rows: Sequence[Dict[str, Any]],
    columns: Sequence[tuple[str, str]],
    caption: str,
    label: str,
) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    lines = [
        r"\begin{table}[t]",
        r"\centering",
        r"\small",
        r"\begin{tabular}{" + "l" * len(columns) + "}",
        r"\toprule",
        " & ".join(latex_escape(header) for _, header in columns) + r" \\",
        r"\midrule",
    ]
    for row in rows:
        lines.append(" & ".join(latex_escape(row.get(key, "")) for key, _ in columns) + r" \\")
    lines.extend(
        [
            r"\bottomrule",
            r"\end{tabular}",
            f"\\caption{{{latex_escape(caption)}}}",
            f"\\label{{{latex_escape(label)}}}",
            r"\end{table}",
            "",
        ]
    )
    path.write_text("\n".join(lines), encoding="utf-8")


def load_metadata(path: Path) -> Dict[str, Dict[str, Any]]:
    metadata: Dict[str, Dict[str, Any]] = {}
    with path.open(encoding="utf-8") as handle:
        for line in handle:
            if not line.strip():
                continue
            row = json.loads(line)
            record_id = row.get("record_id")
            if record_id and record_id not in metadata:
                metadata[record_id] = row
    return metadata


def is_suspicious_first_date(row: Dict[str, str], metadata: Dict[str, Dict[str, Any]]) -> bool:
    first = metadata.get(row.get("first_affected_record_id", ""), {})
    source = str(first.get("date_source") or "")
    confidence = float(first.get("date_confidence") or 0.0)
    evidence = str(first.get("date_evidence") or "")
    release_date = str(first.get("release_date") or "")
    return (
        source == "extracted_text_date"
        or (0.0 < confidence < 0.7)
        or bool(release_date and release_date < "2010-01-01")
        or "LAST-UPDATED" in evidence
    )


def build_survival_audit(
    *,
    timeline_dir: Path,
    metadata: Dict[str, Dict[str, Any]],
    output_dir: Path,
    threshold_days: int,
) -> Dict[str, Any]:
    survival_rows = read_csv(timeline_dir / "vulnerability_survival.csv")
    dated_rows: List[Dict[str, str]] = []
    for row in survival_rows:
        if row.get("survival_days") in UNKNOWN:
            continue
        row = dict(row)
        row["survival_days_int"] = str(int(float(row["survival_days"])))
        dated_rows.append(row)

    outliers = [
        row for row in dated_rows if int(row["survival_days_int"]) >= threshold_days
    ]
    outliers.sort(
        key=lambda row: (
            -int(row["survival_days_int"]),
            row.get("vendor", ""),
            row.get("product", ""),
            row.get("vulnerability_id", ""),
        )
    )

    audit_rows: List[Dict[str, Any]] = []
    for row in outliers:
        first = metadata.get(row.get("first_affected_record_id", ""), {})
        last = metadata.get(row.get("last_affected_record_id", ""), {})
        flags: List[str] = []
        first_source = str(first.get("date_source") or "")
        first_confidence = float(first.get("date_confidence") or 0.0)
        first_evidence = str(first.get("date_evidence") or "")
        first_release_date = str(first.get("release_date") or row.get("first_seen") or "")
        if first_source == "extracted_text_date":
            flags.append("embedded_text_date")
        if 0.0 < first_confidence < 0.7:
            flags.append("low_date_confidence")
        if first_release_date and first_release_date < "2010-01-01":
            flags.append("pre_2010_date")
        if "LAST-UPDATED" in first_evidence:
            flags.append("snmp_mib_last_updated_not_release")

        audit_rows.append(
            {
                "vendor": row.get("vendor"),
                "product": row.get("product"),
                "model": row.get("model"),
                "component": row.get("canonical_component"),
                "vulnerability_id": row.get("vulnerability_id"),
                "survival_days": row.get("survival_days"),
                "affected_firmware_count": row.get("affected_firmware_count"),
                "still_present_latest": row.get("still_present_latest"),
                "first_record_id": row.get("first_affected_record_id"),
                "first_firmware_version": first.get("firmware_version", row.get("first_affected_firmware_version")),
                "first_release_date": first_release_date,
                "first_date_source": first_source,
                "first_date_confidence": first.get("date_confidence", ""),
                "first_date_evidence": first_evidence,
                "last_record_id": row.get("last_affected_record_id"),
                "last_firmware_version": last.get("firmware_version", row.get("last_affected_firmware_version")),
                "last_release_date": last.get("release_date", row.get("last_seen")),
                "last_date_source": last.get("date_source", ""),
                "last_date_confidence": last.get("date_confidence", ""),
                "audit_flags": ";".join(flags),
                "recommendation": "exclude_or_recompute_without_first_date" if flags else "keep",
            }
        )

    grouped: Dict[tuple[Any, ...], List[Dict[str, Any]]] = defaultdict(list)
    for row in audit_rows:
        key = (
            row["vendor"],
            row["product"],
            row["model"],
            row["first_record_id"],
            row["last_record_id"],
            row["survival_days"],
            row["audit_flags"],
            row["recommendation"],
        )
        grouped[key].append(row)

    group_rows: List[Dict[str, Any]] = []
    for key, rows in grouped.items():
        vendor, product, model, first_id, last_id, days, flags, recommendation = key
        first = metadata.get(str(first_id), {})
        last = metadata.get(str(last_id), {})
        components = sorted({str(row["component"]) for row in rows})
        cves = sorted({str(row["vulnerability_id"]) for row in rows})
        group_rows.append(
            {
                "vendor": vendor,
                "product": product,
                "model": model,
                "survival_days": days,
                "row_count": len(rows),
                "component_count": len(components),
                "cve_count": len(cves),
                "components": ", ".join(components[:8]) + (" ..." if len(components) > 8 else ""),
                "first_version": first.get("firmware_version", ""),
                "first_release_date": first.get("release_date", ""),
                "first_date_source": first.get("date_source", ""),
                "first_date_confidence": first.get("date_confidence", ""),
                "first_date_evidence": first.get("date_evidence", ""),
                "last_version": last.get("firmware_version", ""),
                "last_release_date": last.get("release_date", ""),
                "last_date_source": last.get("date_source", ""),
                "audit_flags": flags,
                "recommendation": recommendation,
            }
        )
    group_rows.sort(key=lambda row: (-int(float(row["survival_days"])), str(row["vendor"]), str(row["product"])))

    implicated = {(row["vendor"], row["product"]) for row in audit_rows}
    context_rows: List[Dict[str, Any]] = []
    for row in metadata.values():
        if (row.get("vendor"), row.get("product")) not in implicated:
            continue
        context_rows.append(
            {
                "vendor": row.get("vendor"),
                "product": row.get("product"),
                "model": row.get("model"),
                "firmware_version": row.get("firmware_version"),
                "record_id": row.get("record_id"),
                "release_date": row.get("release_date"),
                "date_source": row.get("date_source"),
                "date_confidence": row.get("date_confidence"),
                "date_evidence": row.get("date_evidence"),
                "download_url": row.get("download_url"),
            }
        )
    context_rows.sort(
        key=lambda row: (
            str(row.get("vendor") or ""),
            str(row.get("product") or ""),
            str(row.get("release_date") or ""),
            str(row.get("firmware_version") or ""),
        )
    )

    clean_rows = [row for row in dated_rows if not is_suspicious_first_date(row, metadata)]
    clean_rows.sort(key=lambda row: int(float(row["survival_days"])), reverse=True)
    clean_top20 = [
        {
            "vendor": row.get("vendor"),
            "product": row.get("product"),
            "model": row.get("model"),
            "component": row.get("canonical_component"),
            "vulnerability_id": row.get("vulnerability_id"),
            "survival_days": row.get("survival_days"),
            "first_seen": row.get("first_seen"),
            "last_seen": row.get("last_seen"),
            "first_record_id": row.get("first_affected_record_id"),
            "last_record_id": row.get("last_affected_record_id"),
        }
        for row in clean_rows[:20]
    ]

    write_csv(output_dir / "survival_outlier_audit.csv", audit_rows)
    write_csv(output_dir / "survival_outlier_group_summary.csv", group_rows)
    write_csv(output_dir / "survival_outlier_release_context.csv", context_rows)
    write_csv(output_dir / "survival_outlier_clean_top20.csv", clean_top20)
    write_latex_table(
        output_dir / "survival_outlier_group_summary.tex",
        group_rows[:8],
        [
            ("vendor", "Vendor"),
            ("model", "Model"),
            ("survival_days", "Days"),
            ("row_count", "Rows"),
            ("components", "Components"),
            ("first_release_date", "First date"),
            ("first_date_source", "First source"),
            ("recommendation", "Audit action"),
        ],
        "Manual audit of survival outliers (>=10 years).",
        "tab:survival-outlier-audit",
    )

    max_before = max((int(float(row["survival_days"])) for row in dated_rows), default=None)
    max_after = int(float(clean_top20[0]["survival_days"])) if clean_top20 else None
    flagged_count = sum(1 for row in audit_rows if row["recommendation"] != "keep")
    return {
        "threshold_days": threshold_days,
        "dated_survival_rows": len(dated_rows),
        "outlier_rows": len(outliers),
        "outlier_groups": len(group_rows),
        "outlier_rows_flagged_exclude_or_recompute": flagged_count,
        "max_survival_days_before_audit": max_before,
        "max_survival_days_after_suspicious_first_date_filter": max_after,
        "top_outlier_diagnosis": survival_outlier_diagnosis(
            outliers=outliers,
            audit_rows=audit_rows,
            flagged_count=flagged_count,
            max_before=max_before,
            max_after=max_after,
            threshold_days=threshold_days,
        ),
    }


def survival_outlier_diagnosis(
    *,
    outliers: Sequence[Dict[str, Any]],
    audit_rows: Sequence[Dict[str, Any]],
    flagged_count: int,
    max_before: int | None,
    max_after: int | None,
    threshold_days: int,
) -> str:
    """Summarize the current survival-outlier audit without run-specific text."""

    if max_before is None:
        return "No dated vulnerability survival rows were available for audit."
    if not outliers:
        return f"No vulnerability survival rows exceed the {threshold_days}-day audit threshold."
    if flagged_count:
        return (
            f"The maximum survival before audit is {max_before} days; "
            f"{flagged_count} threshold outlier rows have suspicious first-date evidence. "
            f"After filtering those rows, the maximum survival is {max_after} days."
        )
    top = outliers[0]
    return (
        f"The maximum audited survival is {max_before} days "
        f"({top.get('vendor', '')} {top.get('model', '')}, "
        f"{top.get('canonical_component', '')}, {top.get('vulnerability_id', '')}); "
        "no threshold outliers were flagged for suspicious first-date evidence."
    )


def classify_error(error: str) -> str:
    if "HTTPError:503" in error:
        return "NVD_HTTP_503"
    if "HTTPError:404" in error:
        return "NVD_HTTP_404"
    if "ReadTimeout" in error:
        return "NVD_READ_TIMEOUT"
    if "ConnectionError" in error:
        return "NVD_CONNECTION_ERROR"
    return (error.split(":", 1)[0] or "OTHER").strip()


def aggregate_errors(rows: Iterable[Dict[str, Any]], keys: Sequence[str]) -> List[Dict[str, Any]]:
    groups: Dict[tuple[Any, ...], Dict[str, Any]] = defaultdict(
        lambda: {
            "failed_query_count": 0,
            "affected_normalized_rows": 0,
            "versions": set(),
            "components": set(),
            "vendors": set(),
            "error_classes": Counter(),
        }
    )
    for row in rows:
        key = tuple(row.get(key_name, "") for key_name in keys)
        group = groups[key]
        group["failed_query_count"] += 1
        group["affected_normalized_rows"] += int(row.get("row_count") or 0)
        group["versions"].add(row.get("version") or "")
        group["components"].add(row.get("component") or "")
        group["vendors"].add(row.get("vendor") or "")
        group["error_classes"][row.get("error_class") or "OTHER"] += 1

    output: List[Dict[str, Any]] = []
    for key, group in groups.items():
        row = {key_name: value for key_name, value in zip(keys, key)}
        row.update(
            {
                "failed_query_count": group["failed_query_count"],
                "affected_normalized_rows": group["affected_normalized_rows"],
                "version_count": len({value for value in group["versions"] if value}),
                "component_count": len({value for value in group["components"] if value}),
                "vendor_count": len({value for value in group["vendors"] if value}),
                "dominant_error_class": group["error_classes"].most_common(1)[0][0]
                if group["error_classes"]
                else "",
                "error_class_breakdown": json.dumps(dict(group["error_classes"]), sort_keys=True),
            }
        )
        output.append(row)
    output.sort(
        key=lambda row: (
            -int(row["failed_query_count"]),
            -int(row["affected_normalized_rows"]),
            json.dumps(row, sort_keys=True),
        )
    )
    return output


def load_nvd_error_rows(vulnerability_mapping_dir: Path) -> List[Dict[str, Any]]:
    error_rows: List[Dict[str, Any]] = []
    flat_errors = vulnerability_mapping_dir / "vulnerability_query_errors.csv"
    if flat_errors.exists():
        with flat_errors.open(newline="", encoding="utf-8") as handle:
            for row in csv.DictReader(handle):
                error = row.get("error") or ""
                if not error:
                    continue
                error_rows.append(
                    {
                        "source_run": row.get("source_run") or "",
                        "component": row.get("canonical_component") or row.get("batch_component") or "",
                        "canonical_id": row.get("canonical_id") or "",
                        "vendor": str(row.get("batch_vendor") or row.get("vendor") or "").upper(),
                        "version": row.get("version") or "",
                        "purl": row.get("purl") or "",
                        "cpe": row.get("cpe") or "",
                        "error_class": classify_error(error),
                        "row_count": int(float(row.get("row_count") or 0)),
                        "error": error,
                    }
                )
        return error_rows

    for path in vulnerability_mapping_dir.glob("batches/component=*/vendor=*/vulnerability_mapping_errors.csv"):
        component_slug = ""
        vendor_slug = ""
        for part in path.parts:
            if part.startswith("component="):
                component_slug = part.split("=", 1)[1]
            if part.startswith("vendor="):
                vendor_slug = part.split("=", 1)[1]
        with path.open(newline="", encoding="utf-8") as handle:
            for row in csv.DictReader(handle):
                error = row.get("error") or ""
                if not error:
                    continue
                error_rows.append(
                    {
                        "source_run": "",
                        "component": row.get("canonical_component") or component_slug,
                        "canonical_id": row.get("canonical_id") or "",
                        "vendor": vendor_slug.upper(),
                        "version": row.get("version"),
                        "purl": row.get("purl"),
                        "cpe": row.get("cpe"),
                        "error_class": classify_error(error),
                        "row_count": int(float(row.get("row_count") or 0)),
                        "error": error,
                    }
                )
    return error_rows


def build_retry_rows(error_rows: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
    retry_rows: List[Dict[str, Any]] = []
    for index, row in enumerate(
        sorted(
            error_rows,
            key=lambda item: (
                retry_priority(item.get("error_class") or ""),
                str(item.get("component") or "").casefold(),
                str(item.get("vendor") or ""),
                str(item.get("version") or ""),
            ),
        ),
        start=1,
    ):
        error_class = row.get("error_class") or "OTHER"
        retry_rows.append(
            {
                "retry_rank": index,
                "retry_priority": retry_priority(error_class),
                "error_class": error_class,
                "component": row.get("component") or "",
                "canonical_id": row.get("canonical_id") or "",
                "vendor": row.get("vendor") or "",
                "version": row.get("version") or "",
                "affected_normalized_rows": int(row.get("row_count") or 0),
                "cpe": row.get("cpe") or "",
                "purl": row.get("purl") or "",
                "recommended_action": retry_action(error_class),
                "error": row.get("error") or "",
            }
        )
    return retry_rows


def retry_priority(error_class: str) -> str:
    if error_class in {"NVD_HTTP_503", "NVD_READ_TIMEOUT", "NVD_CONNECTION_ERROR"}:
        return "P1"
    if error_class.startswith("NVD_HTTP_"):
        return "P2"
    return "P3"


def retry_action(error_class: str) -> str:
    if error_class in {"NVD_HTTP_503", "NVD_READ_TIMEOUT", "NVD_CONNECTION_ERROR"}:
        return "retry_nvd_cpe_query_with_longer_delay"
    if error_class == "NVD_HTTP_404":
        return "manual_cpe_or_version_check"
    return "manual_source_check_before_retry"


def build_nvd_error_tables(vulnerability_mapping_dir: Path, output_dir: Path) -> Dict[str, Any]:
    error_rows = load_nvd_error_rows(vulnerability_mapping_dir)
    by_error = aggregate_errors(error_rows, ["error_class"])
    by_component = aggregate_errors(error_rows, ["component"])
    by_vendor = aggregate_errors(error_rows, ["vendor"])
    by_component_vendor = aggregate_errors(error_rows, ["component", "vendor"])
    retry_rows = build_retry_rows(error_rows)

    write_csv(output_dir / "nvd_query_errors_raw.csv", error_rows)
    write_csv(output_dir / "nvd_query_errors_by_error_class.csv", by_error)
    write_csv(output_dir / "nvd_query_errors_by_component.csv", by_component)
    write_csv(output_dir / "nvd_query_errors_by_vendor.csv", by_vendor)
    write_csv(output_dir / "nvd_query_errors_by_component_vendor.csv", by_component_vendor)
    write_csv(output_dir / "nvd_query_error_retry_table.csv", retry_rows)

    write_latex_table(
        output_dir / "nvd_query_error_limitation_by_component.tex",
        by_component[:12],
        [
            ("component", "Component"),
            ("failed_query_count", "Failed queries"),
            ("affected_normalized_rows", "Affected rows"),
            ("version_count", "Versions"),
            ("dominant_error_class", "Dominant error"),
        ],
        "NVD query-level failures observed during vulnerability mapping.",
        "tab:nvd-query-errors",
    )
    write_latex_table(
        output_dir / "nvd_query_error_limitation_by_error_class.tex",
        by_error,
        [
            ("error_class", "Error class"),
            ("failed_query_count", "Failed queries"),
            ("affected_normalized_rows", "Affected rows"),
            ("component_count", "Components"),
            ("vendor_count", "Vendors"),
        ],
        "Breakdown of transient NVD query errors.",
        "tab:nvd-query-error-classes",
    )
    write_latex_table(
        output_dir / "nvd_query_error_retry_table.tex",
        retry_rows[:20],
        [
            ("retry_rank", "Rank"),
            ("retry_priority", "Priority"),
            ("error_class", "Error"),
            ("component", "Component"),
            ("vendor", "Vendor"),
            ("version", "Version"),
            ("affected_normalized_rows", "Affected rows"),
            ("recommended_action", "Action"),
        ],
        "Retry candidates for NVD query-level failures.",
        "tab:nvd-query-error-retry",
    )

    return {
        "failed_unique_query_rows": len(error_rows),
        "affected_normalized_component_rows_sum": sum(row["row_count"] for row in error_rows),
        "error_class_counts": {row["error_class"]: int(row["failed_query_count"]) for row in by_error},
        "retry_rows": len(retry_rows),
        "retry_priority_counts": dict(Counter(row["retry_priority"] for row in retry_rows)),
        "top_components_by_failed_queries": by_component[:10],
        "top_vendors_by_failed_queries": by_vendor[:10],
    }


def write_markdown_report(output_dir: Path, summary: Dict[str, Any]) -> None:
    group_rows = read_csv(output_dir / "survival_outlier_group_summary.csv")
    by_error = read_csv(output_dir / "nvd_query_errors_by_error_class.csv")
    by_component = read_csv(output_dir / "nvd_query_errors_by_component.csv")
    lines = [
        "# FIRMTRACE Quality Checks",
        "",
        "## Survival Outlier Audit",
        f"- Threshold: survival_days >= {summary['survival_audit']['threshold_days']}",
        f"- Outlier rows: {summary['survival_audit']['outlier_rows']} across {summary['survival_audit']['outlier_groups']} groups",
        f"- Max before audit: {summary['survival_audit']['max_survival_days_before_audit']} days",
        f"- Max after suspicious first-date filter: {summary['survival_audit']['max_survival_days_after_suspicious_first_date_filter']} days",
        f"- Diagnosis: {summary['survival_audit']['top_outlier_diagnosis']}",
        "",
        "| Vendor | Model | Days | Rows | First date | Source | Recommendation |",
        "|---|---:|---:|---:|---|---|---|",
    ]
    for row in group_rows[:12]:
        lines.append(
            f"| {row['vendor']} | {row['model']} | {row['survival_days']} | {row['row_count']} | "
            f"{row['first_release_date']} | {row['first_date_source']} | {row['recommendation']} |"
        )
    lines.extend(
        [
            "",
            "## NVD Query-Error Limitation",
            f"- Failed unique query rows: {summary['nvd_query_errors']['failed_unique_query_rows']}",
            f"- Sum of affected normalized component rows: {summary['nvd_query_errors']['affected_normalized_component_rows_sum']}",
            f"- Retry rows: {summary['nvd_query_errors']['retry_rows']} "
            f"({json.dumps(summary['nvd_query_errors']['retry_priority_counts'], sort_keys=True)})",
            "",
            "| Error class | Failed queries | Affected rows | Components | Vendors |",
            "|---|---:|---:|---:|---:|",
        ]
    )
    for row in by_error:
        lines.append(
            f"| {row['error_class']} | {row['failed_query_count']} | {row['affected_normalized_rows']} | "
            f"{row['component_count']} | {row['vendor_count']} |"
        )
    lines.extend(
        [
            "",
            "| Component | Failed queries | Affected rows | Versions | Dominant error |",
            "|---|---:|---:|---:|---|",
        ]
    )
    for row in by_component[:12]:
        lines.append(
            f"| {row['component']} | {row['failed_query_count']} | {row['affected_normalized_rows']} | "
            f"{row['version_count']} | {row['dominant_error_class']} |"
        )
    (output_dir / "quality_check_report.md").write_text("\n".join(lines) + "\n", encoding="utf-8")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--timeline-dir", required=True, type=Path)
    parser.add_argument("--vulnerability-mapping-dir", required=True, type=Path)
    parser.add_argument("--metadata-records", required=True, type=Path)
    parser.add_argument("--output-dir", required=True, type=Path)
    parser.add_argument("--survival-threshold-days", type=int, default=3650)
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    args.output_dir.mkdir(parents=True, exist_ok=True)
    metadata = load_metadata(args.metadata_records)
    survival_summary = build_survival_audit(
        timeline_dir=args.timeline_dir,
        metadata=metadata,
        output_dir=args.output_dir,
        threshold_days=args.survival_threshold_days,
    )
    nvd_summary = build_nvd_error_tables(args.vulnerability_mapping_dir, args.output_dir)
    summary = {
        "generated_at": datetime.utcnow().isoformat(timespec="seconds") + "Z",
        "inputs": {
            "timeline_dir": str(args.timeline_dir),
            "vulnerability_mapping_dir": str(args.vulnerability_mapping_dir),
            "metadata_records": str(args.metadata_records),
        },
        "survival_audit": survival_summary,
        "nvd_query_errors": nvd_summary,
        "outputs": {
            "quality_check_report_md": str(args.output_dir / "quality_check_report.md"),
            "quality_check_summary_json": str(args.output_dir / "quality_check_summary.json"),
            "survival_outlier_audit_csv": str(args.output_dir / "survival_outlier_audit.csv"),
            "survival_outlier_group_summary_csv": str(args.output_dir / "survival_outlier_group_summary.csv"),
            "survival_outlier_release_context_csv": str(args.output_dir / "survival_outlier_release_context.csv"),
            "survival_outlier_clean_top20_csv": str(args.output_dir / "survival_outlier_clean_top20.csv"),
            "nvd_query_errors_raw_csv": str(args.output_dir / "nvd_query_errors_raw.csv"),
            "nvd_query_errors_by_error_class_csv": str(args.output_dir / "nvd_query_errors_by_error_class.csv"),
            "nvd_query_errors_by_component_csv": str(args.output_dir / "nvd_query_errors_by_component.csv"),
            "nvd_query_errors_by_vendor_csv": str(args.output_dir / "nvd_query_errors_by_vendor.csv"),
            "nvd_query_errors_by_component_vendor_csv": str(args.output_dir / "nvd_query_errors_by_component_vendor.csv"),
            "nvd_query_error_retry_table_csv": str(args.output_dir / "nvd_query_error_retry_table.csv"),
            "nvd_query_error_retry_table_tex": str(args.output_dir / "nvd_query_error_retry_table.tex"),
        },
    }
    write_json(args.output_dir / "quality_check_summary.json", summary)
    write_markdown_report(args.output_dir, summary)
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
