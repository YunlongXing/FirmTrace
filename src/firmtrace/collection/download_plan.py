"""Firmware download materialization planning."""

from __future__ import annotations

import csv
import hashlib
import json
from pathlib import Path
import re
import sqlite3
from typing import Any, Dict, Iterable, List, Optional
from urllib.parse import unquote, urlparse

from firmtrace.collection.baseline import _db_file_from_arg, _sha256_file
from firmtrace.collection.records import utc_now_iso


KNOWN_FIRMWARE_EXTENSIONS = (
    ".tar.gz",
    ".tar.bz2",
    ".tar.xz",
    ".zip",
    ".bin",
    ".img",
    ".chk",
    ".trx",
    ".rar",
    ".7z",
    ".tar",
    ".tgz",
    ".gz",
    ".bix",
    ".rmt",
    ".w",
    ".up",
    ".npk",
    ".pat",
    ".image",
    ".fw",
    ".all",
    ".rst",
)


def generate_download_materialization_plan(
    *,
    db_path: str,
    output_dir: str,
    blob_root: str,
    name: str = "firmware_download_plan",
    batch_size: int = 100,
    vendor: Optional[str] = None,
    max_records: Optional[int] = None,
) -> Dict[str, Any]:
    """Generate a reproducible download plan without fetching firmware blobs."""

    if batch_size <= 0:
        raise ValueError("batch_size must be positive")

    db_file = _db_file_from_arg(db_path)
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    blob_root_path = Path(blob_root)

    records = _load_firmware_records(db_file, vendor=vendor, max_records=max_records)
    plan_items, jobs = _build_plan_items(records, blob_root=blob_root_path, batch_size=batch_size)
    vendor_summary = _vendor_summary(plan_items, jobs)
    batch_summary = _batch_summary(jobs)

    manifest = {
        "name": name,
        "generated_at": utc_now_iso(),
        "db_path": str(db_file),
        "db_sha256": _sha256_file(db_file),
        "blob_root": str(blob_root_path),
        "batch_size": batch_size,
        "vendor_filter": vendor,
        "max_records": max_records,
        "total_record_rows": len(plan_items),
        "total_download_jobs": len(jobs),
        "reuse_record_rows": sum(1 for item in plan_items if item["download_action"] == "reuse"),
        "known_sha256_records": sum(1 for item in plan_items if item["expected_sha256"]),
        "known_file_size_records": sum(1 for item in plan_items if item["expected_file_size"] is not None),
        "estimated_download_bytes": sum(job["expected_file_size"] or 0 for job in jobs),
        "validation_policy": {
            "compute_sha256": True,
            "require_sha256_match_when_expected": True,
            "record_file_size_mismatch": True,
            "preserve_failed_downloads": True,
            "retry_limit": 3,
            "temp_suffix": ".part",
        },
        "recommended_execution": {
            "global_concurrency": 4,
            "per_vendor_concurrency": 1,
            "request_timeout_seconds": 60,
            "retry_backoff_seconds": [5, 30, 120],
        },
        "vendor_summary": vendor_summary,
        "batch_summary": batch_summary,
    }

    outputs = {
        "manifest": str(out / "download_plan_manifest.json"),
        "records_jsonl": str(out / "download_plan_records.jsonl"),
        "records_csv": str(out / "download_plan_records.csv"),
        "jobs_jsonl": str(out / "download_jobs.jsonl"),
        "jobs_csv": str(out / "download_jobs.csv"),
        "vendor_summary_csv": str(out / "vendor_download_summary.csv"),
        "batch_summary_csv": str(out / "download_batches.csv"),
        "markdown": str(out / "materialization_plan.md"),
    }
    manifest["outputs"] = outputs

    _write_json(Path(outputs["manifest"]), manifest)
    _write_jsonl(Path(outputs["records_jsonl"]), plan_items)
    _write_csv(Path(outputs["records_csv"]), plan_items)
    _write_jsonl(Path(outputs["jobs_jsonl"]), jobs)
    _write_csv(Path(outputs["jobs_csv"]), jobs)
    _write_csv(Path(outputs["vendor_summary_csv"]), vendor_summary)
    _write_csv(Path(outputs["batch_summary_csv"]), batch_summary)
    Path(outputs["markdown"]).write_text(_plan_markdown(manifest), encoding="utf-8")

    return manifest


def _load_firmware_records(
    db_file: Path,
    *,
    vendor: Optional[str],
    max_records: Optional[int],
) -> List[Dict[str, Any]]:
    sql = """
        select record_id, vendor, product, model, firmware_version, release_date,
               download_url, sha256, file_size, collected_at, source_url,
               plugin_name, duplicate_of_record_id
        from firmware_records
    """
    params: List[Any] = []
    if vendor:
        sql += " where vendor = ?"
        params.append(vendor)
    sql += " order by vendor, product, model, release_date, firmware_version, record_id"
    if max_records is not None:
        sql += " limit ?"
        params.append(max_records)
    with sqlite3.connect(db_file) as conn:
        conn.row_factory = sqlite3.Row
        return [dict(row) for row in conn.execute(sql, params)]


def _build_plan_items(
    records: List[Dict[str, Any]],
    *,
    blob_root: Path,
    batch_size: int,
) -> tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    jobs_by_key: Dict[str, Dict[str, Any]] = {}
    jobs: List[Dict[str, Any]] = []
    plan_items: List[Dict[str, Any]] = []
    vendor_job_counts: Dict[str, int] = {}

    for record in records:
        dedup_key = _dedup_key(record)
        target_path = _target_path(blob_root, record, dedup_key)
        job = jobs_by_key.get(dedup_key)
        action = "reuse" if job else "download"
        if job is None:
            vendor = record["vendor"]
            vendor_job_counts[vendor] = vendor_job_counts.get(vendor, 0) + 1
            batch_index = ((vendor_job_counts[vendor] - 1) // batch_size) + 1
            batch_id = f"{_slug(vendor)}-{batch_index:04d}"
            job = {
                "job_id": f"job_{len(jobs) + 1:08d}",
                "dedup_key": dedup_key,
                "batch_id": batch_id,
                "vendor": vendor,
                "primary_record_id": record["record_id"],
                "download_url": record["download_url"],
                "target_path": str(target_path),
                "temp_path": f"{target_path}.part",
                "expected_sha256": record.get("sha256"),
                "expected_file_size": record.get("file_size"),
                "status": "PENDING",
                "retry_limit": 3,
                "validation": _validation_policy(record),
            }
            jobs_by_key[dedup_key] = job
            jobs.append(job)
        plan_items.append(
            {
                "record_id": record["record_id"],
                "vendor": record["vendor"],
                "product": record["product"],
                "model": record["model"],
                "firmware_version": record["firmware_version"],
                "release_date": record["release_date"],
                "download_url": record["download_url"],
                "expected_sha256": record.get("sha256"),
                "expected_file_size": record.get("file_size"),
                "source_url": record.get("source_url"),
                "plugin_name": record.get("plugin_name"),
                "duplicate_of_record_id": record.get("duplicate_of_record_id"),
                "dedup_key": dedup_key,
                "job_id": job["job_id"],
                "batch_id": job["batch_id"],
                "download_action": action,
                "target_path": job["target_path"],
                "temp_path": job["temp_path"],
                "planned_status": "PENDING",
                "validation": job["validation"],
            }
        )
    return plan_items, jobs


def _dedup_key(record: Dict[str, Any]) -> str:
    sha256 = (record.get("sha256") or "").lower()
    if sha256:
        return f"sha256:{sha256}"
    return f"record:{record['record_id']}"


def _target_path(blob_root: Path, record: Dict[str, Any], dedup_key: str) -> Path:
    ext = _firmware_extension(record["download_url"])
    sha256 = (record.get("sha256") or "").lower()
    if sha256:
        return blob_root / "sha256" / sha256[:2] / f"{sha256}{ext}"
    vendor = _slug(record["vendor"])
    model = _slug(record["model"])
    record_id = _slug(record["record_id"])
    short_key = hashlib.sha1(dedup_key.encode("utf-8")).hexdigest()[:12]
    return blob_root / "by-record" / vendor / model / f"{record_id}-{short_key}{ext}"


def _firmware_extension(url: str) -> str:
    path = unquote(urlparse(url).path).lower()
    for ext in KNOWN_FIRMWARE_EXTENSIONS:
        if path.endswith(ext):
            return ext
    return ".bin"


def _validation_policy(record: Dict[str, Any]) -> str:
    checks = ["compute_sha256"]
    if record.get("sha256"):
        checks.append("require_expected_sha256")
    if record.get("file_size") is not None:
        checks.append("record_file_size_mismatch")
    checks.append("preserve_failure")
    return ";".join(checks)


def _vendor_summary(plan_items: List[Dict[str, Any]], jobs: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    vendors = sorted({item["vendor"] for item in plan_items})
    rows = []
    for vendor in vendors:
        records = [item for item in plan_items if item["vendor"] == vendor]
        vendor_jobs = [job for job in jobs if job["vendor"] == vendor]
        rows.append(
            {
                "vendor": vendor,
                "record_rows": len(records),
                "download_jobs": len(vendor_jobs),
                "reuse_record_rows": sum(1 for item in records if item["download_action"] == "reuse"),
                "known_sha256_records": sum(1 for item in records if item["expected_sha256"]),
                "known_file_size_records": sum(1 for item in records if item["expected_file_size"] is not None),
                "estimated_download_bytes": sum(job["expected_file_size"] or 0 for job in vendor_jobs),
                "batches": len({job["batch_id"] for job in vendor_jobs}),
            }
        )
    return rows


def _batch_summary(jobs: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    batches = sorted({job["batch_id"] for job in jobs})
    rows = []
    for batch_id in batches:
        batch_jobs = [job for job in jobs if job["batch_id"] == batch_id]
        rows.append(
            {
                "batch_id": batch_id,
                "vendor": batch_jobs[0]["vendor"] if batch_jobs else "",
                "download_jobs": len(batch_jobs),
                "estimated_download_bytes": sum(job["expected_file_size"] or 0 for job in batch_jobs),
                "first_job_id": batch_jobs[0]["job_id"] if batch_jobs else "",
                "last_job_id": batch_jobs[-1]["job_id"] if batch_jobs else "",
            }
        )
    return rows


def _plan_markdown(manifest: Dict[str, Any]) -> str:
    lines = [
        f"# Firmware Download Materialization Plan: {manifest['name']}",
        "",
        f"- Generated at: `{manifest['generated_at']}`",
        f"- DB: `{manifest['db_path']}`",
        f"- DB SHA256: `{manifest['db_sha256']}`",
        f"- Blob root: `{manifest['blob_root']}`",
        f"- Record rows: `{manifest['total_record_rows']}`",
        f"- Download jobs: `{manifest['total_download_jobs']}`",
        f"- Reuse rows: `{manifest['reuse_record_rows']}`",
        f"- Estimated known-size bytes: `{manifest['estimated_download_bytes']}`",
        "",
        "## Execution Policy",
        "",
        "- Use a `.part` temporary file and atomically rename after validation.",
        "- Always compute SHA-256 and file size after download.",
        "- If expected SHA-256 exists, require an exact digest match.",
        "- If expected file size exists, record mismatches for QA.",
        "- Preserve failed attempts with reason, HTTP status, and retry count.",
        "- Suggested concurrency: 4 global workers, 1 worker per vendor.",
        "",
        "## Vendor Plan",
        "",
        "| Vendor | Records | Download Jobs | Reuse Rows | Batches | Known SHA256 | Known Size | Estimated Bytes |",
        "|---|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for row in manifest["vendor_summary"]:
        lines.append(
            f"| {row['vendor']} | {row['record_rows']} | {row['download_jobs']} | "
            f"{row['reuse_record_rows']} | {row['batches']} | {row['known_sha256_records']} | "
            f"{row['known_file_size_records']} | {row['estimated_download_bytes']} |"
        )
    lines.extend(
        [
            "",
            "## Outputs",
            "",
        ]
    )
    for label, path in manifest["outputs"].items():
        lines.append(f"- `{label}`: `{path}`")
    lines.append("")
    return "\n".join(lines)


def _write_json(path: Path, payload: Dict[str, Any]) -> None:
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def _write_jsonl(path: Path, rows: Iterable[Dict[str, Any]]) -> None:
    with path.open("w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, sort_keys=True) + "\n")


def _write_csv(path: Path, rows: List[Dict[str, Any]]) -> None:
    if not rows:
        path.write_text("", encoding="utf-8")
        return
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)


def _slug(value: str) -> str:
    slug = re.sub(r"[^A-Za-z0-9_.-]+", "_", value or "").strip("._")
    return slug[:120] or "unknown"
