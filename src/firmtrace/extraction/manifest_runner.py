"""Batch extraction runner for materialized firmware manifests."""

from __future__ import annotations

import csv
import json
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence

from firmtrace.collection.records import utc_now_iso
from firmtrace.extraction.pipeline import FirmwareExtractionPipeline
from firmtrace.extraction.records import EXTRACTION_FAILED, ExtractionResult
from firmtrace.extraction.stats import success_rate
from firmtrace.storage import FirmwareRepository


RESULT_FIELDS = [
    "record_id",
    "job_id",
    "vendor",
    "product",
    "model",
    "firmware_version",
    "release_date",
    "firmware_path",
    "firmware_sha256",
    "output_dir",
    "extraction_status",
    "failure_reason",
    "filesystem_type",
    "number_of_files",
    "extracted_size",
    "started_at",
    "finished_at",
    "binwalk_used",
    "recursive_depth",
    "extraction_id",
]


def run_extraction_manifest(
    *,
    manifest_path: str,
    output_dir: str,
    extraction_root: str,
    name: str = "extraction_manifest_run",
    vendor: Optional[str] = None,
    record_ids: Optional[Sequence[str]] = None,
    limit: Optional[int] = None,
    sample_strategy: str = "first",
    run_binwalk: bool = True,
    max_depth: int = 4,
    binwalk_timeout: int = 900,
    qnap_pc1_path: Optional[str] = None,
    db_path: Optional[str] = None,
    store: bool = False,
) -> Dict[str, Any]:
    """Extract firmware listed in a manifest and write reproducible run artifacts."""

    if limit is not None and limit < 0:
        raise ValueError("limit must be non-negative")
    if sample_strategy not in {"first", "round-robin"}:
        raise ValueError("sample_strategy must be one of: first, round-robin")

    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    extraction_root_path = Path(extraction_root)
    extraction_root_path.mkdir(parents=True, exist_ok=True)

    all_rows = _load_jsonl(Path(manifest_path))
    selected = _select_rows(
        all_rows,
        vendor=vendor,
        record_ids=set(record_ids or []),
        limit=limit,
        sample_strategy=sample_strategy,
    )
    outputs = {
        "summary_json": str(out / "extraction_manifest_run_summary.json"),
        "results_jsonl": str(out / "extraction_results.jsonl"),
        "results_csv": str(out / "extraction_results.csv"),
        "selected_manifest_jsonl": str(out / "selected_manifest.jsonl"),
        "selected_manifest_csv": str(out / "selected_manifest.csv"),
        "vendor_success_csv": str(out / "extraction_success_by_vendor.csv"),
        "filesystem_success_csv": str(out / "extraction_success_by_filesystem.csv"),
        "failures_csv": str(out / "extraction_failures.csv"),
        "markdown": str(out / "extraction_manifest_run.md"),
    }

    repository = None
    if store:
        if not db_path:
            raise ValueError("db_path is required when store=True")
        repository = FirmwareRepository(db_path)
        repository.init_schema()

    pipeline = FirmwareExtractionPipeline(
        output_root=extraction_root_path,
        run_binwalk=run_binwalk,
        max_depth=max_depth,
        binwalk_timeout=binwalk_timeout,
        qnap_pc1_path=qnap_pc1_path,
    )

    started_at = utc_now_iso()
    result_rows: List[Dict[str, Any]] = []
    with Path(outputs["results_jsonl"]).open("w", encoding="utf-8") as handle:
        for index, manifest_row in enumerate(selected, start=1):
            result = _extract_one(pipeline, manifest_row)
            extraction_id = repository.store_extraction(result) if repository is not None else ""
            row = _result_row(index, manifest_row, result, extraction_id)
            result_rows.append(row)
            handle.write(json.dumps(row, sort_keys=True) + "\n")
            handle.flush()

    finished_at = utc_now_iso()
    vendor_rows = success_rate(result_rows, "vendor")
    filesystem_rows = success_rate(result_rows, "filesystem_type")
    failure_rows = [
        _failure_row(row)
        for row in result_rows
        if row["extraction_status"] == EXTRACTION_FAILED
    ]
    report = {
        "name": name,
        "generated_at": finished_at,
        "started_at": started_at,
        "finished_at": finished_at,
        "manifest_path": str(Path(manifest_path)),
        "output_dir": str(out),
        "extraction_root": str(extraction_root_path),
        "filters": {
            "vendor": vendor,
            "record_ids": list(record_ids or []),
            "limit": limit,
            "sample_strategy": sample_strategy,
        },
        "execution": {
            "run_binwalk": run_binwalk,
            "max_depth": max_depth,
            "binwalk_timeout": binwalk_timeout,
            "qnap_pc1_path": qnap_pc1_path,
            "store": store,
            "db_path": db_path,
        },
        "input_record_rows": len(all_rows),
        "selected_record_rows": len(selected),
        "attempted_record_rows": len(result_rows),
        "full": sum(1 for row in result_rows if row["extraction_status"] == "FULL"),
        "partial": sum(1 for row in result_rows if row["extraction_status"] == "PARTIAL"),
        "failed": sum(1 for row in result_rows if row["extraction_status"] == "FAILED"),
        "success_rate": _success_rate(result_rows),
        "total_number_of_files": sum(int(row["number_of_files"] or 0) for row in result_rows),
        "total_extracted_size": sum(int(row["extracted_size"] or 0) for row in result_rows),
        "vendor_success": vendor_rows,
        "filesystem_success": filesystem_rows,
        "outputs": outputs,
    }

    _write_json(Path(outputs["summary_json"]), report)
    _write_jsonl(Path(outputs["selected_manifest_jsonl"]), selected)
    _write_csv(Path(outputs["selected_manifest_csv"]), selected)
    _write_csv(Path(outputs["results_csv"]), [_csv_safe(row) for row in result_rows], RESULT_FIELDS)
    _write_csv(Path(outputs["vendor_success_csv"]), vendor_rows)
    _write_csv(Path(outputs["filesystem_success_csv"]), filesystem_rows)
    _write_csv(Path(outputs["failures_csv"]), failure_rows)
    Path(outputs["markdown"]).write_text(_markdown(report), encoding="utf-8")
    return report


def _select_rows(
    rows: List[Dict[str, Any]],
    *,
    vendor: Optional[str],
    record_ids: set[str],
    limit: Optional[int],
    sample_strategy: str,
) -> List[Dict[str, Any]]:
    filtered = [
        row for row in rows
        if (not vendor or row.get("vendor") == vendor)
        and (not record_ids or row.get("record_id") in record_ids)
    ]
    if sample_strategy == "round-robin":
        filtered = _round_robin_by_vendor(filtered)
    if limit is not None:
        return filtered[:limit]
    return filtered


def _round_robin_by_vendor(rows: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    by_vendor: Dict[str, List[Dict[str, Any]]] = {}
    for row in rows:
        by_vendor.setdefault(str(row.get("vendor") or "UNKNOWN"), []).append(row)
    ordered = []
    vendors = sorted(by_vendor)
    while any(by_vendor.values()):
        for vendor in vendors:
            if by_vendor[vendor]:
                ordered.append(by_vendor[vendor].pop(0))
    return ordered


def _extract_one(pipeline: FirmwareExtractionPipeline, manifest_row: Dict[str, Any]) -> ExtractionResult:
    try:
        return pipeline.extract(
            Path(manifest_row["target_path"]),
            record_id=str(manifest_row.get("record_id") or ""),
        )
    except Exception as exc:
        return ExtractionResult(
            record_id=str(manifest_row.get("record_id") or ""),
            firmware_path=str(manifest_row.get("target_path") or ""),
            firmware_sha256=None,
            output_dir=None,
            extraction_status=EXTRACTION_FAILED,
            failure_reason=f"extraction_exception:{type(exc).__name__}:{exc}",
            filesystem_type="UNKNOWN",
            number_of_files=0,
            extracted_size=0,
        )


def _result_row(
    index: int,
    manifest_row: Dict[str, Any],
    result: ExtractionResult,
    extraction_id: str,
) -> Dict[str, Any]:
    data = result.to_dict()
    return {
        **data,
        "extraction_index": index,
        "extraction_id": extraction_id,
        "job_id": manifest_row.get("job_id"),
        "vendor": manifest_row.get("vendor"),
        "product": manifest_row.get("product"),
        "model": manifest_row.get("model"),
        "firmware_version": manifest_row.get("firmware_version"),
        "release_date": manifest_row.get("release_date"),
        "download_url": manifest_row.get("download_url"),
        "materialization_status": manifest_row.get("materialization_status"),
        "actual_file_size": manifest_row.get("actual_file_size"),
        "expected_file_size": manifest_row.get("expected_file_size"),
        "source_run_dir": manifest_row.get("source_run_dir"),
    }


def _failure_row(row: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "record_id": row.get("record_id"),
        "job_id": row.get("job_id"),
        "vendor": row.get("vendor"),
        "product": row.get("product"),
        "model": row.get("model"),
        "firmware_version": row.get("firmware_version"),
        "firmware_path": row.get("firmware_path"),
        "filesystem_type": row.get("filesystem_type"),
        "failure_reason": row.get("failure_reason"),
    }


def _success_rate(rows: List[Dict[str, Any]]) -> float:
    if not rows:
        return 0.0
    successes = sum(1 for row in rows if row["extraction_status"] in {"FULL", "PARTIAL"})
    return round(successes / len(rows), 6)


def _markdown(report: Dict[str, Any]) -> str:
    lines = [
        f"# Extraction Manifest Run: {report['name']}",
        "",
        f"- Started at: `{report['started_at']}`",
        f"- Finished at: `{report['finished_at']}`",
        f"- Selected records: `{report['selected_record_rows']}`",
        f"- FULL: `{report['full']}`",
        f"- PARTIAL: `{report['partial']}`",
        f"- FAILED: `{report['failed']}`",
        f"- Success rate: `{report['success_rate']}`",
        f"- Extracted files: `{report['total_number_of_files']}`",
        f"- Extracted bytes: `{report['total_extracted_size']}`",
        "",
        "## Vendor Success",
        "",
        "| Vendor | Total | Full | Partial | Failed | Success Rate |",
        "|---|---:|---:|---:|---:|---:|",
    ]
    for row in report["vendor_success"]:
        lines.append(
            f"| {row['vendor']} | {row['total']} | {row['full']} | {row['partial']} | "
            f"{row['failed']} | {row['success_rate']:.6f} |"
        )
    lines.extend(["", "## Outputs", ""])
    for label, path in report["outputs"].items():
        lines.append(f"- `{label}`: `{path}`")
    lines.append("")
    return "\n".join(lines)


def _csv_safe(row: Dict[str, Any]) -> Dict[str, Any]:
    output = dict(row)
    for key, value in list(output.items()):
        if isinstance(value, (dict, list)):
            output[key] = json.dumps(value, sort_keys=True)
    return output


def _load_jsonl(path: Path) -> List[Dict[str, Any]]:
    rows = []
    with path.open("r", encoding="utf-8") as handle:
        for line in handle:
            if line.strip():
                rows.append(json.loads(line))
    return rows


def _write_json(path: Path, payload: Dict[str, Any]) -> None:
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def _write_jsonl(path: Path, rows: Iterable[Dict[str, Any]]) -> None:
    with path.open("w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, sort_keys=True) + "\n")


def _write_csv(path: Path, rows: List[Dict[str, Any]], fieldnames: Optional[List[str]] = None) -> None:
    names = fieldnames or (list(rows[0].keys()) if rows else [])
    if not names:
        path.write_text("", encoding="utf-8")
        return
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=names, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)
