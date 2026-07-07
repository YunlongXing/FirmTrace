#!/usr/bin/env python3
"""Audit LLM validation rejects/uncertain rows for FIRMTRACE."""

from __future__ import annotations

import argparse
import csv
from collections import Counter
from datetime import datetime
import json
from pathlib import Path
import re
from typing import Any, Dict, Iterable, List, Sequence


COMPONENT_OUTPUT_FIELDS = [
    "sample_id",
    "record_id",
    "vendor",
    "component_name",
    "version",
    "llm_decision",
    "llm_confidence",
    "error_category",
    "suggested_filter_action",
    "suggested_filter_rule",
    "llm_rationale",
]

VULNERABILITY_OUTPUT_FIELDS = [
    "sample_id",
    "record_id",
    "vendor",
    "canonical_component",
    "version",
    "vulnerability_id",
    "mapping_status",
    "match_method",
    "mapping_confidence",
    "llm_gold_decision",
    "llm_gold_affected",
    "llm_confidence",
    "error_category",
    "measurement_impact",
    "llm_rationale",
    "llm_evidence_assessment",
]

SUMMARY_FIELDS = ["stage", "error_category", "rows"]


def audit_validation_errors(
    *,
    validation_dir: Path,
    output_dir: Path,
    component_annotations: Path | None = None,
    vulnerability_annotations: Path | None = None,
) -> Dict[str, Any]:
    validation_dir = Path(validation_dir)
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    component_annotations = component_annotations or (
        validation_dir / "component_identification_ubiquiti_openai_full80" / "component_identification_llm_annotations.csv"
    )
    vulnerability_annotations = vulnerability_annotations or (
        validation_dir / "vulnerability_openai_full120" / "vulnerability_llm_annotations.csv"
    )

    component_rows = _component_error_rows(_read_csv(Path(component_annotations)))
    vulnerability_rows = _vulnerability_error_rows(_read_csv(Path(vulnerability_annotations)))
    summary_rows = _summary_rows(component_rows, vulnerability_rows)

    outputs = {
        "summary_json": str(output_dir / "validation_error_audit_summary.json"),
        "summary_csv": str(output_dir / "validation_error_reason_counts.csv"),
        "component_errors_csv": str(output_dir / "phase3_component_identification_errors.csv"),
        "vulnerability_errors_csv": str(output_dir / "phase5_vulnerability_mapping_errors.csv"),
        "markdown": str(output_dir / "validation_error_audit.md"),
    }
    _write_csv(Path(outputs["component_errors_csv"]), component_rows, COMPONENT_OUTPUT_FIELDS)
    _write_csv(Path(outputs["vulnerability_errors_csv"]), vulnerability_rows, VULNERABILITY_OUTPUT_FIELDS)
    _write_csv(Path(outputs["summary_csv"]), summary_rows, SUMMARY_FIELDS)

    summary = {
        "generated_at": datetime.utcnow().isoformat(timespec="seconds") + "Z",
        "validation_dir": str(validation_dir),
        "output_dir": str(output_dir),
        "component_annotations": str(component_annotations),
        "vulnerability_annotations": str(vulnerability_annotations),
        "component_error_rows": len(component_rows),
        "vulnerability_error_rows": len(vulnerability_rows),
        "component_error_counts": dict(Counter(row["error_category"] for row in component_rows)),
        "vulnerability_error_counts": dict(Counter(row["error_category"] for row in vulnerability_rows)),
        "outputs": outputs,
    }
    Path(outputs["summary_json"]).write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    Path(outputs["markdown"]).write_text(_markdown(summary, component_rows, vulnerability_rows), encoding="utf-8")
    return summary


def _component_error_rows(rows: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
    output = []
    for row in rows:
        if str(row.get("llm_decision") or "") == "accept":
            continue
        category, action, rule = _classify_component_error(row)
        output.append(
            {
                "sample_id": row.get("sample_id") or "",
                "record_id": row.get("record_id") or "",
                "vendor": row.get("vendor") or "",
                "component_name": row.get("component_name") or "",
                "version": row.get("version") or "",
                "llm_decision": row.get("llm_decision") or "",
                "llm_confidence": row.get("llm_confidence") or "",
                "error_category": category,
                "suggested_filter_action": action,
                "suggested_filter_rule": rule,
                "llm_rationale": row.get("llm_rationale") or "",
            }
        )
    return output


def _vulnerability_error_rows(rows: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
    output = []
    for row in rows:
        if str(row.get("llm_gold_decision") or "") == "accept_mapping":
            continue
        category, impact = _classify_vulnerability_error(row)
        output.append(
            {
                "sample_id": row.get("sample_id") or "",
                "record_id": row.get("record_id") or "",
                "vendor": row.get("vendor") or "",
                "canonical_component": row.get("canonical_component") or "",
                "version": row.get("version") or "",
                "vulnerability_id": row.get("vulnerability_id") or "",
                "mapping_status": row.get("mapping_status") or "",
                "match_method": row.get("match_method") or "",
                "mapping_confidence": row.get("mapping_confidence") or "",
                "llm_gold_decision": row.get("llm_gold_decision") or "",
                "llm_gold_affected": row.get("llm_gold_affected") or "",
                "llm_confidence": row.get("llm_confidence") or "",
                "error_category": category,
                "measurement_impact": impact,
                "llm_rationale": row.get("llm_rationale") or "",
                "llm_evidence_assessment": row.get("llm_evidence_assessment") or "",
            }
        )
    return output


def _classify_component_error(row: Dict[str, Any]) -> tuple[str, str, str]:
    version = str(row.get("version") or "")
    text = " ".join(
        str(row.get(key) or "")
        for key in ("llm_rationale", "llm_evidence_assessment", "component_name", "version")
    ).casefold()
    if _malformed_version(version):
        return "version_string_noise", "demote_version", "version_token_not_package_version"
    if "libssl.so.1.1" in text or "libcrypto.so.1.1" in text or "file path" in text and "contradict" in text:
        return "soname_version_conflict", "demote_version", "shared_library_soname_disagrees_with_claimed_version"
    if any(token in version.casefold() for token in ("fc", "x86", "beta", "fipps", "fips")):
        return "package_or_distro_suffix_ambiguity", "demote_version", "package_suffix_or_firmware_build_suffix"
    if "firmware version" in text:
        return "firmware_version_mixed_into_component_version", "demote_version", "firmware_version_not_component_version"
    if "multiple" in text or "mixed" in text or "conflict" in text or "contradict" in text:
        return "multi_version_firmware_evidence", "demote_version", "conflicting_version_evidence"
    return "unsupported_component_version", "demote_version", "llm_reviewer_rejected_version"


def _classify_vulnerability_error(row: Dict[str, Any]) -> tuple[str, str]:
    version = str(row.get("version") or "")
    method = str(row.get("match_method") or "").casefold()
    status = str(row.get("mapping_status") or "").casefold()
    rationale = str(row.get("llm_rationale") or "").casefold()
    evidence = str(row.get("llm_evidence_assessment") or "").casefold()
    text = f"{method} {status} {rationale} {evidence}"
    if _malformed_version(version):
        return "invalid_component_version", "demote_component_version_before_mapping"
    if "potential" in method or status == "potential":
        if "no explicit affected" in text or "lacks" in text or "without confirmed" in text:
            return "unresolved_cpe_potential_without_ranges", "exclude_from_confirmed_main_results"
        return "unresolved_cpe_potential", "exclude_from_confirmed_main_results"
    if re.search(r"(?:pre|dev|rc)\d*", version, re.I):
        return "pre_release_range_boundary", "manual_review_or_version_semantics_fix"
    if "affected range" in text or "affected versions" in text or "outside this range" in text:
        return "version_range_boundary", "version_comparison_review"
    if "backport" in text or "package suffix" in text:
        return "backport_or_package_suffix_ambiguity", "manual_review"
    if "no explicit affected" in text or "no specific affected" in text:
        return "missing_affected_range", "exclude_from_confirmed_main_results"
    return "insufficient_advisory_evidence", "manual_review"


def _malformed_version(version: str) -> bool:
    text = str(version or "").strip()
    lowered = text.casefold()
    if not text or lowered in {"unknown", "n/a", "none", "null"}:
        return False
    if any(marker in lowered for marker in (".default.", ".constants", "default.constants")):
        return True
    if re.fullmatch(r"\d+(?:\.[A-Za-z][A-Za-z0-9-]*){2,}", text):
        return True
    return any(token in lowered for token in ("://", "www.", ".com", ".org", ".net", ".gov"))


def _summary_rows(component_rows: Sequence[Dict[str, Any]], vulnerability_rows: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
    output = []
    for stage, rows in (("phase3_component_identification", component_rows), ("phase5_vulnerability_mapping", vulnerability_rows)):
        counts = Counter(row["error_category"] for row in rows)
        for category, count in sorted(counts.items()):
            output.append({"stage": stage, "error_category": category, "rows": count})
    return output


def _read_csv(path: Path) -> List[Dict[str, Any]]:
    with Path(path).open(newline="", encoding="utf-8") as handle:
        return [dict(row) for row in csv.DictReader(handle)]


def _write_csv(path: Path, rows: Sequence[Dict[str, Any]], fieldnames: Sequence[str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)


def _markdown(summary: Dict[str, Any], component_rows: Sequence[Dict[str, Any]], vulnerability_rows: Sequence[Dict[str, Any]]) -> str:
    lines = [
        "# Validation Error Audit",
        "",
        f"- component_error_rows: {summary['component_error_rows']}",
        f"- vulnerability_error_rows: {summary['vulnerability_error_rows']}",
        f"- component_error_counts: `{json.dumps(summary['component_error_counts'], sort_keys=True)}`",
        f"- vulnerability_error_counts: `{json.dumps(summary['vulnerability_error_counts'], sort_keys=True)}`",
        "",
        "## Phase 3 Component Identification",
        "",
        "| Category | Rows | Suggested action |",
        "|---|---:|---|",
    ]
    component_counts = Counter(row["error_category"] for row in component_rows)
    component_actions = {row["error_category"]: row["suggested_filter_action"] for row in component_rows}
    for category, count in sorted(component_counts.items()):
        lines.append(f"| {category} | {count} | {component_actions.get(category, '')} |")
    lines.extend(["", "## Phase 5 Vulnerability Mapping", "", "| Category | Rows | Impact |", "|---|---:|---|"])
    vuln_counts = Counter(row["error_category"] for row in vulnerability_rows)
    vuln_impacts = {row["error_category"]: row["measurement_impact"] for row in vulnerability_rows}
    for category, count in sorted(vuln_counts.items()):
        lines.append(f"| {category} | {count} | {vuln_impacts.get(category, '')} |")
    lines.append("")
    return "\n".join(lines)


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--validation-dir", required=True, type=Path)
    parser.add_argument("--output-dir", required=True, type=Path)
    parser.add_argument("--component-annotations", type=Path)
    parser.add_argument("--vulnerability-annotations", type=Path)
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    args = parse_args(argv)
    summary = audit_validation_errors(
        validation_dir=args.validation_dir,
        output_dir=args.output_dir,
        component_annotations=args.component_annotations,
        vulnerability_annotations=args.vulnerability_annotations,
    )
    print(json.dumps(summary["outputs"], sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
