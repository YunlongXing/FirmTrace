"""QA reports for component identification runs."""

from __future__ import annotations

import json
import re
from pathlib import Path
from statistics import mean
from typing import Any, Dict, Iterable, List, Optional

from firmtrace.collection.download_runs import write_csv, write_json
from firmtrace.collection.records import utc_now_iso


SHORT_NUMERIC_VERSION_RE = re.compile(r"^\d{1,2}$")
UNDERSCORE_VERSION_RE = re.compile(r"^\d+(?:_\d+)+[A-Za-z]?$")
LONG_HEX_RE = re.compile(r"^[A-Fa-f0-9]{12,}$")
LONG_NUMERIC_RE = re.compile(r"^\d{6,}$")


def audit_component_run(
    *,
    run_dir: str,
    output_dir: Optional[str] = None,
    name: str = "component_run_audit",
) -> Dict[str, Any]:
    """Audit a component-identification run for review-heavy cases."""

    run_path = Path(run_dir)
    out = Path(output_dir) if output_dir else run_path / "audit"
    out.mkdir(parents=True, exist_ok=True)

    identifications = _load_jsonl(run_path / "component_identifications.jsonl")
    firmware_rows = _load_jsonl(run_path / "component_firmware_summary.jsonl")
    selected_manifest = _load_jsonl(run_path / "selected_component_manifest.jsonl")
    manifest_by_record = {str(row.get("record_id") or ""): row for row in selected_manifest}

    suspicious_rows: List[Dict[str, Any]] = []
    unknown_rows: List[Dict[str, Any]] = []
    for row in identifications:
        audit_row = _identification_audit_row(row)
        reasons = audit_row["reasons"].split(";") if audit_row["reasons"] else []
        if audit_row["version"] == "unknown":
            unknown_rows.append(audit_row)
        elif reasons:
            suspicious_rows.append(audit_row)

    no_component_rows = [
        _no_component_row(row, manifest_by_record.get(str(row.get("record_id") or ""), {}))
        for row in firmware_rows
        if int(row.get("component_count") or 0) == 0
    ]
    no_component_group_rows = _group_no_component(no_component_rows)
    vendor_rows = _vendor_quality_rows(firmware_rows, identifications, suspicious_rows, unknown_rows)

    outputs = {
        "summary_json": str(out / "component_run_audit_summary.json"),
        "summary_markdown": str(out / "component_run_audit.md"),
        "suspicious_versions_csv": str(out / "suspicious_component_versions.csv"),
        "unknown_versions_csv": str(out / "unknown_component_versions.csv"),
        "no_component_firmware_csv": str(out / "no_component_firmware.csv"),
        "no_component_by_vendor_filesystem_csv": str(out / "no_component_by_vendor_filesystem.csv"),
        "vendor_quality_csv": str(out / "component_quality_by_vendor.csv"),
    }
    summary = {
        "name": name,
        "generated_at": utc_now_iso(),
        "run_dir": str(run_path),
        "output_dir": str(out),
        "input": {
            "firmware_rows": len(firmware_rows),
            "identification_rows": len(identifications),
            "selected_manifest_rows": len(selected_manifest),
        },
        "firmware_with_components": sum(1 for row in firmware_rows if int(row.get("component_count") or 0) > 0),
        "firmware_without_components": len(no_component_rows),
        "suspicious_version_rows": len(suspicious_rows),
        "unknown_version_rows": len(unknown_rows),
        "suspicious_reason_counts": _reason_counts(suspicious_rows),
        "no_component_reason_counts": _counts(no_component_rows, "audit_reason"),
        "vendor_quality": vendor_rows,
        "outputs": outputs,
    }

    write_json(Path(outputs["summary_json"]), summary)
    write_csv(Path(outputs["suspicious_versions_csv"]), suspicious_rows)
    write_csv(Path(outputs["unknown_versions_csv"]), unknown_rows)
    write_csv(Path(outputs["no_component_firmware_csv"]), no_component_rows)
    write_csv(Path(outputs["no_component_by_vendor_filesystem_csv"]), no_component_group_rows)
    write_csv(Path(outputs["vendor_quality_csv"]), vendor_rows)
    Path(outputs["summary_markdown"]).write_text(_markdown(summary), encoding="utf-8")
    return summary


def _identification_audit_row(row: Dict[str, Any]) -> Dict[str, Any]:
    evidence = _load_evidence(row.get("evidence_json"))
    reasons = _suspicious_reasons(row, evidence)
    first_evidence = evidence[0] if evidence else {}
    return {
        "vendor": row.get("vendor") or "UNKNOWN",
        "product": row.get("product") or "",
        "model": row.get("model") or "",
        "record_id": row.get("record_id") or "",
        "component_name": row.get("component_name") or "",
        "version": row.get("version") or "",
        "confidence": row.get("confidence") or 0.0,
        "evidence_count": row.get("evidence_count") or 0,
        "evidence_types": row.get("evidence_types") or "",
        "reasons": ";".join(reasons),
        "first_evidence_type": first_evidence.get("source_type") or "",
        "first_evidence_path": first_evidence.get("file_path") or "",
        "first_evidence_matched_text": first_evidence.get("matched_text") or "",
        "source_root": row.get("source_root") or "",
    }


def _suspicious_reasons(row: Dict[str, Any], evidence: List[Dict[str, Any]]) -> List[str]:
    reasons: List[str] = []
    component = str(row.get("component_name") or "")
    version = str(row.get("version") or "")
    confidence = float(row.get("confidence") or 0.0)
    evidence_types = {str(item.get("source_type") or "") for item in evidence}
    matched_texts = " ".join(str(item.get("matched_text") or "") for item in evidence)
    evidence_paths = " ".join(str(item.get("file_path") or "") for item in evidence).casefold()

    if version == "unknown":
        reasons.append("unknown_version")
    if SHORT_NUMERIC_VERSION_RE.fullmatch(version):
        reasons.append("short_numeric_version")
    if UNDERSCORE_VERSION_RE.fullmatch(version):
        reasons.append("underscore_numeric_version")
    if LONG_HEX_RE.fullmatch(version):
        reasons.append("long_hex_version")
    if LONG_NUMERIC_RE.fullmatch(version):
        reasons.append("long_numeric_version")
    if confidence < 0.6:
        reasons.append("low_confidence")
    if evidence_types == {"binary_string"}:
        reasons.append("single_binary_string_source")
    if component == "uClibc" and re.search(r"\buclibc-[34]\.\d+\.\d+\b", matched_texts, re.I):
        if "/libc" not in evidence_paths:
            reasons.append("possible_toolchain_uclibc_string")
    return sorted(set(reasons))


def _no_component_row(row: Dict[str, Any], manifest_row: Dict[str, Any]) -> Dict[str, Any]:
    filesystem_type = str(row.get("filesystem_type") or "UNKNOWN")
    extraction_status = str(row.get("extraction_status") or "")
    audit_reason = _no_component_reason(filesystem_type, extraction_status)
    return {
        "vendor": row.get("vendor") or "UNKNOWN",
        "product": row.get("product") or "",
        "model": row.get("model") or "",
        "record_id": row.get("record_id") or "",
        "extraction_status": extraction_status,
        "filesystem_type": filesystem_type,
        "audit_reason": audit_reason,
        "firmware_version": row.get("firmware_version") or "",
        "number_of_files": manifest_row.get("number_of_files") or "",
        "extracted_size": manifest_row.get("extracted_size") or "",
        "source_root": row.get("source_root") or "",
    }


def _no_component_reason(filesystem_type: str, extraction_status: str) -> str:
    if extraction_status == "PARTIAL":
        return "partial_extraction"
    if filesystem_type == "ZIP":
        return "zip_wrapper_or_non_rootfs"
    if filesystem_type in {"UNKNOWN", "GZIP", "CPIO"}:
        return "non_rootfs_or_unsupported_layout"
    return "no_known_component_evidence"


def _group_no_component(rows: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    grouped: Dict[tuple[str, str, str, str], List[Dict[str, Any]]] = {}
    for row in rows:
        key = (
            str(row.get("vendor") or "UNKNOWN"),
            str(row.get("filesystem_type") or "UNKNOWN"),
            str(row.get("extraction_status") or ""),
            str(row.get("audit_reason") or ""),
        )
        grouped.setdefault(key, []).append(row)
    output = []
    for (vendor, filesystem_type, extraction_status, audit_reason), items in grouped.items():
        output.append(
            {
                "vendor": vendor,
                "filesystem_type": filesystem_type,
                "extraction_status": extraction_status,
                "audit_reason": audit_reason,
                "firmware_count": len(items),
            }
        )
    return sorted(output, key=lambda row: (-row["firmware_count"], row["vendor"], row["filesystem_type"]))


def _vendor_quality_rows(
    firmware_rows: List[Dict[str, Any]],
    identifications: List[Dict[str, Any]],
    suspicious_rows: List[Dict[str, Any]],
    unknown_rows: List[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    vendors = sorted({str(row.get("vendor") or "UNKNOWN") for row in firmware_rows})
    output = []
    for vendor in vendors:
        vendor_firmware = [row for row in firmware_rows if str(row.get("vendor") or "UNKNOWN") == vendor]
        vendor_identifications = [row for row in identifications if str(row.get("vendor") or "UNKNOWN") == vendor]
        vendor_suspicious = [row for row in suspicious_rows if str(row.get("vendor") or "UNKNOWN") == vendor]
        vendor_unknown = [row for row in unknown_rows if str(row.get("vendor") or "UNKNOWN") == vendor]
        counts = [int(row.get("component_count") or 0) for row in vendor_firmware]
        output.append(
            {
                "vendor": vendor,
                "firmware_total": len(vendor_firmware),
                "firmware_with_components": sum(1 for value in counts if value > 0),
                "firmware_without_components": sum(1 for value in counts if value == 0),
                "identification_rows": len(vendor_identifications),
                "suspicious_version_rows": len(vendor_suspicious),
                "unknown_version_rows": len(vendor_unknown),
                "avg_components_per_firmware": round(mean(counts), 6) if counts else 0.0,
            }
        )
    return output


def _reason_counts(rows: Iterable[Dict[str, Any]]) -> Dict[str, int]:
    counts: Dict[str, int] = {}
    for row in rows:
        for reason in str(row.get("reasons") or "").split(";"):
            if reason:
                counts[reason] = counts.get(reason, 0) + 1
    return dict(sorted(counts.items()))


def _counts(rows: Iterable[Dict[str, Any]], field: str) -> Dict[str, int]:
    counts: Dict[str, int] = {}
    for row in rows:
        value = str(row.get(field) or "UNKNOWN")
        counts[value] = counts.get(value, 0) + 1
    return dict(sorted(counts.items()))


def _load_evidence(value: Any) -> List[Dict[str, Any]]:
    if not value:
        return []
    try:
        parsed = json.loads(str(value))
    except json.JSONDecodeError:
        return []
    return parsed if isinstance(parsed, list) else []


def _load_jsonl(path: Path) -> List[Dict[str, Any]]:
    if not path.exists():
        return []
    rows = []
    with path.open("r", encoding="utf-8") as handle:
        for line in handle:
            if line.strip():
                rows.append(json.loads(line))
    return rows


def _markdown(summary: Dict[str, Any]) -> str:
    lines = [
        f"# Component Run Audit: {summary['name']}",
        "",
        f"- Generated at: `{summary['generated_at']}`",
        f"- Run directory: `{summary['run_dir']}`",
        f"- Firmware rows: `{summary['input']['firmware_rows']}`",
        f"- Identification rows: `{summary['input']['identification_rows']}`",
        f"- Firmware without components: `{summary['firmware_without_components']}`",
        f"- Suspicious version rows: `{summary['suspicious_version_rows']}`",
        f"- Unknown version rows: `{summary['unknown_version_rows']}`",
        "",
        "## No-Component Reasons",
        "",
        "| Reason | Count |",
        "|---|---:|",
    ]
    for reason, count in summary["no_component_reason_counts"].items():
        lines.append(f"| {reason} | {count} |")
    lines.extend(["", "## Suspicious Version Reasons", "", "| Reason | Count |", "|---|---:|"])
    for reason, count in summary["suspicious_reason_counts"].items():
        lines.append(f"| {reason} | {count} |")
    lines.extend(["", "## Outputs", ""])
    for label, path in summary["outputs"].items():
        lines.append(f"- `{label}`: `{path}`")
    lines.append("")
    return "\n".join(lines)
