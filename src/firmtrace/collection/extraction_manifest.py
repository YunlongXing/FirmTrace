"""Build Phase 2 extraction input manifests from materialized downloads."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, Iterable, List

from firmtrace.collection.download_runs import (
    COMPLETED_STATUSES,
    int_or_none,
    is_truthy,
    load_jsonl,
    load_run_results,
    select_final_results,
    write_csv,
    write_json,
    write_jsonl,
)
from firmtrace.collection.records import utc_now_iso


MANIFEST_FIELDS = [
    "record_id",
    "job_id",
    "batch_id",
    "vendor",
    "product",
    "model",
    "firmware_version",
    "release_date",
    "download_url",
    "target_path",
    "actual_sha256",
    "actual_file_size",
    "expected_sha256",
    "expected_file_size",
    "file_size_mismatch",
    "materialization_status",
    "source_run_dir",
    "download_action",
    "source_url",
    "plugin_name",
    "duplicate_of_record_id",
]


def generate_extraction_input_manifest(
    *,
    plan_records_path: str,
    run_dirs: Iterable[str],
    output_dir: str,
    name: str = "extraction_input_manifest",
) -> Dict[str, Any]:
    """Write extraction input manifests for all successfully materialized records."""

    run_dir_list = list(run_dirs)
    if not run_dir_list:
        raise ValueError("at least one run directory is required")

    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)

    plan_records = load_jsonl(Path(plan_records_path))
    final_results = select_final_results(load_run_results(run_dir_list))
    materialized_by_job = {
        job_id: row
        for job_id, row in final_results.items()
        if row.get("status") in COMPLETED_STATUSES
    }
    rows = _manifest_rows(plan_records, materialized_by_job)
    summary_rows = _summary_rows(rows)

    outputs = {
        "summary_json": str(out / "extraction_input_manifest_summary.json"),
        "manifest_jsonl": str(out / "extraction_input_manifest.jsonl"),
        "manifest_csv": str(out / "extraction_input_manifest.csv"),
        "manifest_json": str(out / "extraction_input_manifest.json"),
        "vendor_summary_csv": str(out / "extraction_input_vendor_summary.csv"),
        "markdown": str(out / "extraction_input_manifest.md"),
    }
    report = {
        "name": name,
        "generated_at": utc_now_iso(),
        "plan_records_path": str(Path(plan_records_path)),
        "run_dirs": run_dir_list,
        "planned_record_rows": len(plan_records),
        "materialized_record_rows": len(rows),
        "materialized_unique_jobs": len({row["job_id"] for row in rows}),
        "vendors": len({row["vendor"] for row in rows}),
        "total_materialized_bytes": sum(int(row["actual_file_size"] or 0) for row in rows),
        "vendor_summary": summary_rows,
        "outputs": outputs,
    }

    write_json(Path(outputs["summary_json"]), report)
    write_jsonl(Path(outputs["manifest_jsonl"]), rows)
    write_csv(Path(outputs["manifest_csv"]), rows, MANIFEST_FIELDS)
    write_json(Path(outputs["manifest_json"]), {"records": rows})
    write_csv(Path(outputs["vendor_summary_csv"]), summary_rows)
    Path(outputs["markdown"]).write_text(_markdown(report), encoding="utf-8")
    return report


def _manifest_rows(
    plan_records: List[Dict[str, Any]],
    materialized_by_job: Dict[str, Dict[str, Any]],
) -> List[Dict[str, Any]]:
    rows = []
    for record in plan_records:
        result = materialized_by_job.get(record["job_id"])
        if result is None:
            continue
        expected_size = int_or_none(record.get("expected_file_size"))
        actual_size = int_or_none(result.get("actual_file_size"))
        rows.append(
            {
                "record_id": record.get("record_id"),
                "job_id": record.get("job_id"),
                "batch_id": record.get("batch_id"),
                "vendor": record.get("vendor"),
                "product": record.get("product"),
                "model": record.get("model"),
                "firmware_version": record.get("firmware_version"),
                "release_date": record.get("release_date"),
                "download_url": record.get("download_url"),
                "target_path": result.get("target_path") or record.get("target_path"),
                "actual_sha256": result.get("actual_sha256"),
                "actual_file_size": actual_size,
                "expected_sha256": record.get("expected_sha256") or result.get("expected_sha256"),
                "expected_file_size": expected_size,
                "file_size_mismatch": is_truthy(result.get("file_size_mismatch")),
                "materialization_status": result.get("status"),
                "source_run_dir": result.get("source_run_dir"),
                "download_action": record.get("download_action"),
                "source_url": record.get("source_url"),
                "plugin_name": record.get("plugin_name"),
                "duplicate_of_record_id": record.get("duplicate_of_record_id"),
            }
        )
    return rows


def _summary_rows(rows: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    output = []
    for vendor in sorted({row["vendor"] for row in rows}):
        vendor_rows = [row for row in rows if row["vendor"] == vendor]
        unique_jobs = {row["job_id"] for row in vendor_rows}
        output.append(
            {
                "vendor": vendor,
                "record_rows": len(vendor_rows),
                "unique_jobs": len(unique_jobs),
                "duplicate_record_rows": len(vendor_rows) - len(unique_jobs),
                "file_size_mismatch_rows": sum(1 for row in vendor_rows if row["file_size_mismatch"]),
                "materialized_bytes_record_sum": sum(int(row["actual_file_size"] or 0) for row in vendor_rows),
                "materialized_bytes_unique_jobs": _unique_job_bytes(vendor_rows),
            }
        )
    return output


def _unique_job_bytes(rows: List[Dict[str, Any]]) -> int:
    by_job = {}
    for row in rows:
        by_job[row["job_id"]] = int(row["actual_file_size"] or 0)
    return sum(by_job.values())


def _markdown(report: Dict[str, Any]) -> str:
    lines = [
        f"# Extraction Input Manifest: {report['name']}",
        "",
        f"- Generated at: `{report['generated_at']}`",
        f"- Planned record rows: `{report['planned_record_rows']}`",
        f"- Materialized record rows: `{report['materialized_record_rows']}`",
        f"- Materialized unique jobs: `{report['materialized_unique_jobs']}`",
        f"- Vendors: `{report['vendors']}`",
        f"- Total materialized bytes: `{report['total_materialized_bytes']}`",
        "",
        "## Vendor Summary",
        "",
        "| Vendor | Record Rows | Unique Jobs | Duplicate Rows | Size Mismatch Rows | Unique Bytes |",
        "|---|---:|---:|---:|---:|---:|",
    ]
    for row in report["vendor_summary"]:
        lines.append(
            f"| {row['vendor']} | {row['record_rows']} | {row['unique_jobs']} | "
            f"{row['duplicate_record_rows']} | {row['file_size_mismatch_rows']} | "
            f"{row['materialized_bytes_unique_jobs']} |"
        )
    lines.extend(["", "## Outputs", ""])
    for label, path in report["outputs"].items():
        lines.append(f"- `{label}`: `{path}`")
    lines.append("")
    return "\n".join(lines)
