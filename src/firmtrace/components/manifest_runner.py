"""Batch runner for component identification manifests."""

from __future__ import annotations

import json
from pathlib import Path
from statistics import mean
from typing import Any, Dict, Iterable, List, Optional, Sequence

from firmtrace.collection.download_runs import write_csv, write_json, write_jsonl
from firmtrace.collection.records import utc_now_iso
from firmtrace.components.extractors import ComponentEvidenceExtractor
from firmtrace.components.identifier import ComponentIdentifier
from firmtrace.components.records import (
    EVIDENCE_BINARY_STRING,
    EVIDENCE_ELF_METADATA,
    EVIDENCE_FILE_PATH,
    EVIDENCE_PACKAGE_METADATA,
    EVIDENCE_SYMBOL_SIGNATURE,
)


EVIDENCE_TYPE_FIELDS = {
    EVIDENCE_PACKAGE_METADATA: "package_metadata_evidence",
    EVIDENCE_BINARY_STRING: "binary_string_evidence",
    EVIDENCE_ELF_METADATA: "elf_metadata_evidence",
    EVIDENCE_SYMBOL_SIGNATURE: "symbol_signature_evidence",
    EVIDENCE_FILE_PATH: "file_path_evidence",
}

IDENTIFICATION_FIELDS = [
    "identification_index",
    "identification_id",
    "record_id",
    "extraction_id",
    "vendor",
    "product",
    "model",
    "firmware_version",
    "extraction_status",
    "filesystem_type",
    "component_name",
    "version",
    "confidence",
    "evidence_count",
    "evidence_types",
    "source_root",
    "source_relative_path",
    "run_name",
    "detected_at",
    "evidence_json",
    "metadata_json",
]

FIRMWARE_SUMMARY_FIELDS = [
    "manifest_index",
    "record_id",
    "extraction_id",
    "vendor",
    "product",
    "model",
    "firmware_version",
    "extraction_status",
    "filesystem_type",
    "source_root",
    "identification_status",
    "component_count",
    "evidence_count",
    "highest_confidence",
    "error",
    *EVIDENCE_TYPE_FIELDS.values(),
]


def run_component_identification_manifest(
    *,
    manifest_path: str,
    output_dir: str,
    name: str = "component_identification_run",
    min_confidence: float = 0.0,
    vendor: Optional[str] = None,
    record_ids: Optional[Sequence[str]] = None,
    limit: Optional[int] = None,
    max_file_size: int = 20 * 1024 * 1024,
    max_string_files: int = 50000,
    db_path: Optional[str] = None,
    store: bool = False,
) -> Dict[str, Any]:
    """Run confidence-aware component identification over a manifest."""

    if limit is not None and limit < 0:
        raise ValueError("limit must be non-negative")
    if min_confidence < 0.0 or min_confidence > 1.0:
        raise ValueError("min_confidence must be in [0, 1]")

    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    all_rows = _load_jsonl(Path(manifest_path))
    selected = _select_rows(all_rows, vendor=vendor, record_ids=set(record_ids or []), limit=limit)

    outputs = {
        "summary_json": str(out / "component_run_summary.json"),
        "identifications_jsonl": str(out / "component_identifications.jsonl"),
        "identifications_csv": str(out / "component_identifications.csv"),
        "firmware_summary_jsonl": str(out / "component_firmware_summary.jsonl"),
        "firmware_summary_csv": str(out / "component_firmware_summary.csv"),
        "selected_manifest_jsonl": str(out / "selected_component_manifest.jsonl"),
        "selected_manifest_csv": str(out / "selected_component_manifest.csv"),
        "vendor_coverage_csv": str(out / "component_coverage_by_vendor.csv"),
        "evidence_type_coverage_csv": str(out / "component_coverage_by_evidence_type.csv"),
        "top_components_csv": str(out / "component_top_components.csv"),
        "errors_csv": str(out / "component_identification_errors.csv"),
        "markdown": str(out / "component_identification_run.md"),
    }

    repository = None
    if store:
        if not db_path:
            raise ValueError("db_path is required when store=True")
        from firmtrace.storage import FirmwareRepository

        repository = FirmwareRepository(db_path)
        repository.init_schema()

    identifier = ComponentIdentifier(
        extractor=ComponentEvidenceExtractor(max_file_size=max_file_size, max_string_files=max_string_files)
    )

    started_at = utc_now_iso()
    firmware_rows: List[Dict[str, Any]] = []
    identification_rows: List[Dict[str, Any]] = []
    error_rows: List[Dict[str, Any]] = []

    with (
        Path(outputs["identifications_jsonl"]).open("w", encoding="utf-8") as ident_handle,
        Path(outputs["firmware_summary_jsonl"]).open("w", encoding="utf-8") as firmware_handle,
    ):
        for row in selected:
            source_root = Path(str(row.get("source_root") or ""))
            try:
                if not source_root.exists():
                    raise FileNotFoundError(f"missing extracted source root: {source_root}")
                results = identifier.identify(
                    source_root,
                    record_id=str(row.get("record_id") or ""),
                    extraction_id=str(row.get("extraction_id") or "") or None,
                    min_confidence=min_confidence,
                )
                ids = repository.store_component_identifications(results) if repository is not None else [""] * len(results)
                for identification_id, result in zip(ids, results):
                    identification_row = _identification_row(len(identification_rows) + 1, row, result, identification_id)
                    identification_rows.append(identification_row)
                    ident_handle.write(json.dumps(identification_row, sort_keys=True) + "\n")
                    ident_handle.flush()
                firmware_row = _firmware_summary_row(row, results=results, status="OK" if results else "NO_COMPONENTS")
                firmware_rows.append(firmware_row)
                firmware_handle.write(json.dumps(firmware_row, sort_keys=True) + "\n")
                firmware_handle.flush()
            except Exception as exc:
                error = f"{type(exc).__name__}:{exc}"
                error_row = _error_row(row, error)
                error_rows.append(error_row)
                firmware_row = _firmware_summary_row(row, results=[], status=_error_status(exc), error=error)
                firmware_rows.append(firmware_row)
                firmware_handle.write(json.dumps(firmware_row, sort_keys=True) + "\n")
                firmware_handle.flush()

    finished_at = utc_now_iso()
    vendor_rows = _vendor_coverage(firmware_rows)
    evidence_rows = _evidence_type_coverage(firmware_rows, identification_rows)
    top_rows = _top_components(identification_rows)
    summary = {
        "name": name,
        "generated_at": finished_at,
        "started_at": started_at,
        "finished_at": finished_at,
        "manifest_path": str(Path(manifest_path)),
        "output_dir": str(out),
        "filters": {
            "vendor": vendor,
            "record_ids": list(record_ids or []),
            "limit": limit,
            "min_confidence": min_confidence,
        },
        "execution": {
            "max_file_size": max_file_size,
            "max_string_files": max_string_files,
            "store": store,
            "db_path": db_path,
        },
        "input_manifest_rows": len(all_rows),
        "selected_manifest_rows": len(selected),
        "attempted_firmware": len(firmware_rows),
        "firmware_with_components": sum(1 for row in firmware_rows if int(row["component_count"]) > 0),
        "missing_source": sum(1 for row in firmware_rows if row["identification_status"] == "MISSING_SOURCE"),
        "errors": sum(1 for row in firmware_rows if row["identification_status"] == "ERROR"),
        "issue_rows": len(error_rows),
        "total_identifications": len(identification_rows),
        "unique_components": len({row["component_name"] for row in identification_rows}),
        "unique_component_versions": len({(row["component_name"], row["version"]) for row in identification_rows}),
        "coverage_rate": _ratio(sum(1 for row in firmware_rows if int(row["component_count"]) > 0), len(firmware_rows)),
        "vendor_coverage": vendor_rows,
        "evidence_type_coverage": evidence_rows,
        "outputs": outputs,
    }

    write_json(Path(outputs["summary_json"]), summary)
    write_jsonl(Path(outputs["selected_manifest_jsonl"]), selected)
    write_csv(Path(outputs["identifications_csv"]), identification_rows, IDENTIFICATION_FIELDS)
    write_csv(Path(outputs["firmware_summary_csv"]), firmware_rows, FIRMWARE_SUMMARY_FIELDS)
    write_csv(Path(outputs["selected_manifest_csv"]), [_csv_safe(row) for row in selected])
    write_csv(Path(outputs["vendor_coverage_csv"]), vendor_rows)
    write_csv(Path(outputs["evidence_type_coverage_csv"]), evidence_rows)
    write_csv(Path(outputs["top_components_csv"]), top_rows)
    write_csv(Path(outputs["errors_csv"]), error_rows)
    Path(outputs["markdown"]).write_text(_markdown(summary), encoding="utf-8")
    return summary


def _select_rows(
    rows: List[Dict[str, Any]],
    *,
    vendor: Optional[str],
    record_ids: set[str],
    limit: Optional[int],
) -> List[Dict[str, Any]]:
    filtered = [
        row for row in rows
        if (not vendor or row.get("vendor") == vendor)
        and (not record_ids or str(row.get("record_id") or "") in record_ids)
    ]
    if limit is not None:
        return filtered[:limit]
    return filtered


def _identification_row(
    index: int,
    manifest_row: Dict[str, Any],
    identification: Any,
    identification_id: str,
) -> Dict[str, Any]:
    data = identification.to_dict()
    evidence = data["evidence"]
    evidence_types = sorted({item.get("source_type") for item in evidence if item.get("source_type")})
    return {
        "identification_index": index,
        "identification_id": identification_id,
        "record_id": data.get("record_id") or manifest_row.get("record_id") or "",
        "extraction_id": data.get("extraction_id") or manifest_row.get("extraction_id") or "",
        "vendor": manifest_row.get("vendor") or "UNKNOWN",
        "product": manifest_row.get("product") or "",
        "model": manifest_row.get("model") or "",
        "firmware_version": manifest_row.get("firmware_version") or "",
        "extraction_status": manifest_row.get("extraction_status") or "",
        "filesystem_type": manifest_row.get("filesystem_type") or "UNKNOWN",
        "component_name": data["component_name"],
        "version": data["version"],
        "confidence": data["confidence"],
        "evidence_count": len(evidence),
        "evidence_types": ";".join(evidence_types),
        "source_root": data.get("source_root") or manifest_row.get("source_root") or "",
        "source_relative_path": manifest_row.get("source_relative_path") or "",
        "run_name": manifest_row.get("run_name") or "",
        "detected_at": data.get("detected_at") or "",
        "evidence_json": json.dumps(evidence, sort_keys=True),
        "metadata_json": json.dumps(data.get("metadata") or {}, sort_keys=True),
    }


def _firmware_summary_row(
    manifest_row: Dict[str, Any],
    *,
    results: Sequence[Any],
    status: str,
    error: str = "",
) -> Dict[str, Any]:
    evidence_type_counts = {field: 0 for field in EVIDENCE_TYPE_FIELDS.values()}
    evidence_count = 0
    confidences: List[float] = []
    for result in results:
        confidences.append(float(result.confidence))
        for evidence in result.evidence:
            evidence_count += 1
            field = EVIDENCE_TYPE_FIELDS.get(evidence.source_type)
            if field:
                evidence_type_counts[field] += 1
    return {
        "manifest_index": manifest_row.get("manifest_index") or "",
        "record_id": manifest_row.get("record_id") or "",
        "extraction_id": manifest_row.get("extraction_id") or "",
        "vendor": manifest_row.get("vendor") or "UNKNOWN",
        "product": manifest_row.get("product") or "",
        "model": manifest_row.get("model") or "",
        "firmware_version": manifest_row.get("firmware_version") or "",
        "extraction_status": manifest_row.get("extraction_status") or "",
        "filesystem_type": manifest_row.get("filesystem_type") or "UNKNOWN",
        "source_root": manifest_row.get("source_root") or "",
        "identification_status": status,
        "component_count": len(results),
        "evidence_count": evidence_count,
        "highest_confidence": max(confidences) if confidences else 0.0,
        "error": error,
        **evidence_type_counts,
    }


def _vendor_coverage(rows: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    by_vendor: Dict[str, List[Dict[str, Any]]] = {}
    for row in rows:
        by_vendor.setdefault(str(row.get("vendor") or "UNKNOWN"), []).append(row)
    output = []
    for vendor, items in sorted(by_vendor.items()):
        component_counts = [int(item["component_count"]) for item in items]
        output.append(
            {
                "vendor": vendor,
                "firmware_total": len(items),
                "firmware_with_components": sum(1 for count in component_counts if count > 0),
                "missing_source": sum(1 for item in items if item["identification_status"] == "MISSING_SOURCE"),
                "errors": sum(1 for item in items if item["identification_status"] == "ERROR"),
                "components_detected": sum(component_counts),
                "avg_components_per_firmware": round(mean(component_counts), 6) if component_counts else 0.0,
                "coverage_rate": _ratio(sum(1 for count in component_counts if count > 0), len(items)),
            }
        )
    return output


def _evidence_type_coverage(
    firmware_rows: List[Dict[str, Any]],
    identification_rows: List[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    output = []
    for evidence_type, field in EVIDENCE_TYPE_FIELDS.items():
        firmware_count = sum(1 for row in firmware_rows if int(row[field]) > 0)
        evidence_count = sum(int(row[field]) for row in firmware_rows)
        component_count = sum(1 for row in identification_rows if evidence_type in str(row["evidence_types"]).split(";"))
        output.append(
            {
                "evidence_type": evidence_type,
                "firmware_count": firmware_count,
                "firmware_coverage_rate": _ratio(firmware_count, len(firmware_rows)),
                "component_count": component_count,
                "evidence_count": evidence_count,
            }
        )
    return output


def _top_components(rows: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    grouped: Dict[tuple[str, str], List[Dict[str, Any]]] = {}
    for row in rows:
        grouped.setdefault((str(row["component_name"]), str(row["version"])), []).append(row)
    output = []
    for (component_name, version), items in grouped.items():
        confidences = [float(item["confidence"]) for item in items]
        firmware_keys = {(item["vendor"], item["record_id"]) for item in items}
        vendors = {str(item["vendor"]) for item in items}
        output.append(
            {
                "component_name": component_name,
                "version": version,
                "firmware_count": len(firmware_keys),
                "vendor_count": len(vendors),
                "identification_count": len(items),
                "mean_confidence": round(mean(confidences), 6) if confidences else 0.0,
                "max_confidence": max(confidences) if confidences else 0.0,
            }
        )
    return sorted(output, key=lambda row: (-row["firmware_count"], -row["vendor_count"], row["component_name"], row["version"]))


def _error_row(manifest_row: Dict[str, Any], error: str) -> Dict[str, Any]:
    return {
        "manifest_index": manifest_row.get("manifest_index") or "",
        "record_id": manifest_row.get("record_id") or "",
        "vendor": manifest_row.get("vendor") or "UNKNOWN",
        "product": manifest_row.get("product") or "",
        "model": manifest_row.get("model") or "",
        "source_root": manifest_row.get("source_root") or "",
        "extraction_status": manifest_row.get("extraction_status") or "",
        "filesystem_type": manifest_row.get("filesystem_type") or "UNKNOWN",
        "error": error,
    }


def _error_status(exc: Exception) -> str:
    return "MISSING_SOURCE" if isinstance(exc, FileNotFoundError) else "ERROR"


def _ratio(numerator: int, denominator: int) -> float:
    if denominator <= 0:
        return 0.0
    return round(numerator / denominator, 6)


def _load_jsonl(path: Path) -> List[Dict[str, Any]]:
    rows = []
    with path.open("r", encoding="utf-8") as handle:
        for line in handle:
            if line.strip():
                rows.append(json.loads(line))
    return rows


def _csv_safe(row: Dict[str, Any]) -> Dict[str, Any]:
    output = dict(row)
    for key, value in list(output.items()):
        if isinstance(value, (dict, list)):
            output[key] = json.dumps(value, sort_keys=True)
    return output


def _markdown(summary: Dict[str, Any]) -> str:
    lines = [
        f"# Component Identification Run: {summary['name']}",
        "",
        f"- Started at: `{summary['started_at']}`",
        f"- Finished at: `{summary['finished_at']}`",
        f"- Selected firmware: `{summary['selected_manifest_rows']}`",
        f"- Firmware with components: `{summary['firmware_with_components']}`",
        f"- Coverage rate: `{summary['coverage_rate']}`",
        f"- Total identifications: `{summary['total_identifications']}`",
        f"- Unique components: `{summary['unique_components']}`",
        f"- Missing sources: `{summary['missing_source']}`",
        f"- Errors: `{summary['errors']}`",
        "",
        "## Vendor Coverage",
        "",
        "| Vendor | Firmware | With Components | Missing | Errors | Components | Coverage |",
        "|---|---:|---:|---:|---:|---:|---:|",
    ]
    for row in summary["vendor_coverage"]:
        lines.append(
            f"| {row['vendor']} | {row['firmware_total']} | {row['firmware_with_components']} | "
            f"{row['missing_source']} | {row['errors']} | {row['components_detected']} | "
            f"{row['coverage_rate']:.6f} |"
        )
    lines.extend(["", "## Outputs", ""])
    for label, path in summary["outputs"].items():
        lines.append(f"- `{label}`: `{path}`")
    lines.append("")
    return "\n".join(lines)
