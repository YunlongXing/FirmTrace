"""Baseline freeze and metadata QA helpers."""

from __future__ import annotations

import csv
from datetime import date
import hashlib
import json
from pathlib import Path
import re
import shutil
import sqlite3
from typing import Any, Dict, Iterable, List, Optional

from firmtrace.collection.records import utc_now_iso
from firmtrace.collectors.generic import FIRMWARE_EXTENSIONS, is_firmware_download_url


def freeze_metadata_baseline(
    *,
    db_path: str,
    output_db: str,
    manifest_path: Optional[str] = None,
    name: str = "metadata_baseline",
    source_log: Optional[str] = None,
    code_version: Optional[str] = None,
    notes: Optional[str] = None,
) -> Dict[str, Any]:
    """Copy a SQLite metadata DB and write a machine-readable manifest."""

    source = _db_file_from_arg(db_path)
    target = Path(output_db)
    target.parent.mkdir(parents=True, exist_ok=True)
    if source.resolve() != target.resolve():
        shutil.copy2(source, target)

    manifest_file = Path(manifest_path) if manifest_path else target.with_suffix(".manifest.json")
    manifest_file.parent.mkdir(parents=True, exist_ok=True)

    manifest = {
        "name": name,
        "created_at": utc_now_iso(),
        "source_db": str(source),
        "baseline_db": str(target),
        "baseline_sha256": _sha256_file(target),
        "baseline_file_size": target.stat().st_size,
        "source_log": source_log,
        "source_log_sha256": _sha256_file(Path(source_log)) if source_log and Path(source_log).exists() else None,
        "code_version": code_version,
        "notes": notes,
        "stats": _database_stats(target),
        "vendor_counts": _vendor_counts(target),
        "collection_runs": _collection_runs(target),
    }
    manifest_file.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    manifest["manifest_path"] = str(manifest_file)
    return manifest


def generate_metadata_qa(
    *,
    db_path: str,
    output_dir: str,
    run_log: Optional[str] = None,
    name: str = "metadata_baseline",
) -> Dict[str, Any]:
    """Generate JSON, CSV, and Markdown reports for a metadata baseline."""

    db_file = _db_file_from_arg(db_path)
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    run_log_metrics = _parse_run_log(Path(run_log)) if run_log else {}

    with sqlite3.connect(db_file) as conn:
        conn.row_factory = sqlite3.Row
        stats = _database_stats_from_conn(conn)
        vendor_rows = _vendor_summary_rows(conn, run_log_metrics)
        run_rows = _collection_run_rows(conn, run_log_metrics)
        qa = _qa_findings(conn)

    report = {
        "name": name,
        "generated_at": utc_now_iso(),
        "db_path": str(db_file),
        "db_sha256": _sha256_file(db_file),
        "db_file_size": db_file.stat().st_size,
        "run_log": run_log,
        "stats": stats,
        "qa": qa,
        "vendor_summary": vendor_rows,
        "collection_runs": run_rows,
    }

    json_path = out / "metadata_qa.json"

    vendor_csv = out / "vendor_summary.csv"
    _write_csv(vendor_csv, vendor_rows)

    run_csv = out / "collection_runs.csv"
    _write_csv(run_csv, run_rows)

    findings_csv = out / "qa_findings.csv"
    _write_csv(findings_csv, _finding_rows(qa))

    qa_md = out / "metadata_qa.md"
    qa_md.write_text(_metadata_qa_markdown(report), encoding="utf-8")

    summary_md = out / "collection_summary.md"
    summary_md.write_text(_collection_summary_markdown(report), encoding="utf-8")

    report["outputs"] = {
        "metadata_qa_json": str(json_path),
        "metadata_qa_markdown": str(qa_md),
        "collection_summary_markdown": str(summary_md),
        "vendor_summary_csv": str(vendor_csv),
        "collection_runs_csv": str(run_csv),
        "qa_findings_csv": str(findings_csv),
    }

    json_path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return report


def _db_file_from_arg(value: str) -> Path:
    if value.startswith("sqlite:///"):
        return Path(value.removeprefix("sqlite:///"))
    if "://" in value:
        raise ValueError("baseline QA supports filesystem SQLite paths only")
    return Path(value)


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _database_stats(path: Path) -> Dict[str, int]:
    with sqlite3.connect(path) as conn:
        conn.row_factory = sqlite3.Row
        return _database_stats_from_conn(conn)


def _database_stats_from_conn(conn: sqlite3.Connection) -> Dict[str, int]:
    tables = {
        "records": "firmware_records",
        "sources": "collection_sources",
        "runs": "collection_runs",
        "duplicates": "firmware_duplicates",
        "extractions": "firmware_extractions",
        "component_identifications": "component_identifications",
        "normalized_components": "normalized_components",
        "vulnerability_mappings": "vulnerability_mappings",
        "firmware_timelines": "firmware_timelines",
    }
    stats = {name: _count(conn, table) for name, table in tables.items()}
    stats["vendors_observed"] = conn.execute("select count(distinct vendor) from firmware_records").fetchone()[0]
    return stats


def _vendor_counts(path: Path) -> Dict[str, int]:
    with sqlite3.connect(path) as conn:
        return {
            vendor: count
            for vendor, count in conn.execute(
                "select vendor, count(*) from firmware_records group by vendor order by count(*) desc"
            )
        }


def _collection_runs(path: Path) -> List[Dict[str, Any]]:
    with sqlite3.connect(path) as conn:
        conn.row_factory = sqlite3.Row
        return _collection_run_rows(conn, {})


def _count(conn: sqlite3.Connection, table: str) -> int:
    return int(conn.execute(f"select count(*) from {table}").fetchone()[0])


def _vendor_summary_rows(
    conn: sqlite3.Connection,
    run_log_metrics: Dict[str, Dict[str, Any]],
) -> List[Dict[str, Any]]:
    source_counts = {
        row["vendor"]: row["sources"]
        for row in conn.execute("select vendor, count(*) as sources from collection_sources group by vendor")
    }
    run_counts = {
        row["vendor"]: row
        for row in conn.execute(
            """
            select vendor,
                   count(*) as runs,
                   sum(records_seen) as records_seen,
                   sum(records_inserted) as records_inserted,
                   sum(records_updated) as records_updated,
                   sum(duplicates_detected) as duplicates_detected
            from collection_runs
            group by vendor
            """
        )
    }
    rows = []
    for row in conn.execute(
        """
        select vendor,
               count(*) as records,
               count(distinct product) as products,
               count(distinct model) as models,
               sum(case when release_date is null or release_date = '' then 1 else 0 end) as missing_release_date,
               sum(case when lower(firmware_version) = 'unknown' or firmware_version = '' then 1 else 0 end) as unknown_firmware_version,
               sum(case when sha256 is not null and sha256 != '' then 1 else 0 end) as with_sha256,
               sum(case when file_size is not null then 1 else 0 end) as with_file_size,
               sum(case when source_url is null or source_url = '' then 1 else 0 end) as missing_source_url,
               min(release_date) as first_release_date,
               max(release_date) as last_release_date
        from firmware_records
        group by vendor
        order by records desc
        """
    ):
        vendor = row["vendor"]
        run_row = run_counts.get(vendor)
        plugin = _plugin_name_for_vendor(conn, vendor)
        log_metrics = run_log_metrics.get(plugin, {})
        seed_count = log_metrics.get("discovered_seed_urls")
        records = int(row["records"] or 0)
        rows.append(
            {
                "vendor": vendor,
                "records": records,
                "products": int(row["products"] or 0),
                "models": int(row["models"] or 0),
                "sources": int(source_counts.get(vendor, 0) or 0),
                "runs": int(run_row["runs"] if run_row else 0),
                "records_seen": int(run_row["records_seen"] if run_row else 0),
                "records_inserted": int(run_row["records_inserted"] if run_row else 0),
                "records_updated": int(run_row["records_updated"] if run_row else 0),
                "duplicates_detected": int(run_row["duplicates_detected"] if run_row else 0),
                "discovered_seed_urls": seed_count,
                "elapsed_seconds": log_metrics.get("elapsed_seconds"),
                "records_per_seed": round(records / seed_count, 4) if seed_count else None,
                "missing_release_date": int(row["missing_release_date"] or 0),
                "unknown_firmware_version": int(row["unknown_firmware_version"] or 0),
                "with_sha256": int(row["with_sha256"] or 0),
                "with_file_size": int(row["with_file_size"] or 0),
                "missing_source_url": int(row["missing_source_url"] or 0),
                "first_release_date": row["first_release_date"],
                "last_release_date": row["last_release_date"],
            }
        )
    return rows


def _plugin_name_for_vendor(conn: sqlite3.Connection, vendor: str) -> Optional[str]:
    row = conn.execute(
        "select plugin_name from collection_runs where vendor = ? order by started_at desc limit 1",
        (vendor,),
    ).fetchone()
    return row["plugin_name"] if row else None


def _collection_run_rows(
    conn: sqlite3.Connection,
    run_log_metrics: Dict[str, Dict[str, Any]],
) -> List[Dict[str, Any]]:
    rows = []
    for row in conn.execute(
        """
        select plugin_name, vendor, started_at, finished_at, status, records_seen,
               records_inserted, records_updated, duplicates_detected
        from collection_runs
        order by started_at
        """
    ):
        metrics = run_log_metrics.get(row["plugin_name"], {})
        rows.append(
            {
                "plugin_name": row["plugin_name"],
                "vendor": row["vendor"],
                "started_at": row["started_at"],
                "finished_at": row["finished_at"],
                "status": row["status"],
                "records_seen": int(row["records_seen"] or 0),
                "records_inserted": int(row["records_inserted"] or 0),
                "records_updated": int(row["records_updated"] or 0),
                "duplicates_detected": int(row["duplicates_detected"] or 0),
                "discovered_seed_urls": metrics.get("discovered_seed_urls"),
                "elapsed_seconds": metrics.get("elapsed_seconds"),
                "log_status": metrics.get("status"),
            }
        )
    return rows


def _qa_findings(conn: sqlite3.Connection) -> Dict[str, Any]:
    today = date.today().isoformat()
    required_fields = ["vendor", "product", "model", "firmware_version", "download_url", "collected_at"]
    missing_required = {
        field: _scalar(
            conn,
            f"select count(*) from firmware_records where {field} is null or {field} = ''",
        )
        for field in required_fields
    }
    invalid_release_date = _scalar(
        conn,
        """
        select count(*) from firmware_records
        where release_date is not null
          and release_date != ''
          and release_date not glob '[12][0-9][0-9][0-9]-[0-1][0-9]-[0-3][0-9]'
        """,
    )
    future_release_date = _scalar(
        conn,
        """
        select count(*) from firmware_records
        where release_date is not null
          and release_date != ''
          and release_date > ?
        """,
        (today,),
    )
    duplicate_download_urls = _scalar(
        conn,
        """
        select count(*) from (
          select download_url from firmware_records group by download_url having count(*) > 1
        )
        """,
    )
    duplicate_sha256_groups = _scalar(
        conn,
        """
        select count(*) from (
          select sha256 from firmware_records
          where sha256 is not null and sha256 != ''
          group by sha256 having count(*) > 1
        )
        """,
    )
    duplicate_sha256_records = _scalar(
        conn,
        """
        select coalesce(sum(cnt), 0) from (
          select count(*) as cnt from firmware_records
          where sha256 is not null and sha256 != ''
          group by sha256 having count(*) > 1
        )
        """,
    )
    invalid_sha256 = _scalar(
        conn,
        """
        select count(*) from firmware_records
        where sha256 is not null
          and sha256 != ''
          and (length(sha256) != 64 or sha256 glob '*[^0-9A-Fa-f]*')
        """,
    )
    unknown_versions = _scalar(
        conn,
        "select count(*) from firmware_records where lower(firmware_version) = 'unknown' or firmware_version = ''",
    )
    missing_optional = {
        "release_date": _scalar(conn, "select count(*) from firmware_records where release_date is null or release_date = ''"),
        "sha256": _scalar(conn, "select count(*) from firmware_records where sha256 is null or sha256 = ''"),
        "file_size": _scalar(conn, "select count(*) from firmware_records where file_size is null"),
        "source_url": _scalar(conn, "select count(*) from firmware_records where source_url is null or source_url = ''"),
    }
    suspect = _suspect_non_firmware_urls(conn)
    source_http_status = {
        str(row["http_status"]): int(row["count"])
        for row in conn.execute(
            "select coalesce(http_status, -1) as http_status, count(*) as count from collection_sources group by http_status"
        )
    }
    run_status = {
        row["status"]: int(row["count"])
        for row in conn.execute("select status, count(*) as count from collection_runs group by status")
    }
    return {
        "missing_required_fields": missing_required,
        "missing_optional_fields": missing_optional,
        "unknown_firmware_version": int(unknown_versions),
        "invalid_release_date": int(invalid_release_date),
        "future_release_date": int(future_release_date),
        "invalid_sha256": int(invalid_sha256),
        "duplicate_download_url_groups": int(duplicate_download_urls),
        "duplicate_sha256_groups": int(duplicate_sha256_groups),
        "duplicate_sha256_records": int(duplicate_sha256_records),
        "suspect_non_firmware_url_count": suspect["count"],
        "suspect_non_firmware_url_examples": suspect["examples"],
        "source_http_status": source_http_status,
        "run_status": run_status,
    }


def _scalar(conn: sqlite3.Connection, sql: str, params: Iterable[Any] = ()) -> int:
    return int(conn.execute(sql, tuple(params)).fetchone()[0] or 0)


def _suspect_non_firmware_urls(conn: sqlite3.Connection) -> Dict[str, Any]:
    examples = []
    count = 0
    for row in conn.execute(
        """
        select vendor, product, model, firmware_version, download_url
        from firmware_records
        order by vendor, product, model, firmware_version
        """
    ):
        context = f"{row['vendor']} {row['product']} {row['model']} {row['firmware_version']}"
        url = row["download_url"]
        lowered = url.casefold()
        path = lowered.split("?", 1)[0].split("#", 1)[0]
        if (
            any(path.endswith(ext) for ext in FIRMWARE_EXTENSIONS)
            or is_firmware_download_url(url, f"firmware download {context}")
            or "/firmware/" in lowered
            or "/support/download" in lowered
        ):
            continue
        count += 1
        if len(examples) < 25:
            examples.append(
                {
                    "vendor": row["vendor"],
                    "product": row["product"],
                    "model": row["model"],
                    "firmware_version": row["firmware_version"],
                    "download_url": url,
                }
            )
    return {"count": count, "examples": examples}


def _parse_run_log(path: Path) -> Dict[str, Dict[str, Any]]:
    metrics: Dict[str, Dict[str, Any]] = {}
    if not path.exists():
        return metrics
    discovered_re = re.compile(r"^([a-z0-9-]+): discovered_seed_urls=(\d+)")
    elapsed_re = re.compile(r"^vendor_elapsed_seconds\s+(\S+)\s+(\d+)\s+status=(\S+)")
    seen_re = re.compile(r"^([a-z0-9-]+): seen=(\d+) inserted=(\d+) updated=(\d+) duplicates=(\d+)")
    for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        if match := discovered_re.match(line):
            metrics.setdefault(match.group(1), {})["discovered_seed_urls"] = int(match.group(2))
        elif match := elapsed_re.match(line):
            metrics.setdefault(match.group(1), {})["elapsed_seconds"] = int(match.group(2))
            metrics.setdefault(match.group(1), {})["status"] = match.group(3)
        elif match := seen_re.match(line):
            item = metrics.setdefault(match.group(1), {})
            item["records_seen_log"] = int(match.group(2))
            item["records_inserted_log"] = int(match.group(3))
            item["records_updated_log"] = int(match.group(4))
            item["duplicates_log"] = int(match.group(5))
    return metrics


def _write_csv(path: Path, rows: List[Dict[str, Any]]) -> None:
    if not rows:
        path.write_text("", encoding="utf-8")
        return
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)


def _finding_rows(qa: Dict[str, Any]) -> List[Dict[str, Any]]:
    rows = []
    for field, count in qa["missing_required_fields"].items():
        rows.append({"category": "missing_required_field", "metric": field, "count": count})
    for field, count in qa["missing_optional_fields"].items():
        rows.append({"category": "missing_optional_field", "metric": field, "count": count})
    for metric in (
        "unknown_firmware_version",
        "invalid_release_date",
        "future_release_date",
        "invalid_sha256",
        "duplicate_download_url_groups",
        "duplicate_sha256_groups",
        "duplicate_sha256_records",
        "suspect_non_firmware_url_count",
    ):
        rows.append({"category": "qa_metric", "metric": metric, "count": qa[metric]})
    return rows


def _metadata_qa_markdown(report: Dict[str, Any]) -> str:
    qa = report["qa"]
    lines = [
        f"# Metadata QA: {report['name']}",
        "",
        f"- Generated at: `{report['generated_at']}`",
        f"- DB: `{report['db_path']}`",
        f"- SHA256: `{report['db_sha256']}`",
        f"- Records: `{report['stats']['records']}`",
        f"- Vendors: `{report['stats']['vendors_observed']}`",
        "",
        "## Required Fields",
        "",
        "| Field | Missing |",
        "|---|---:|",
    ]
    lines.extend(f"| {field} | {count} |" for field, count in qa["missing_required_fields"].items())
    lines.extend(
        [
            "",
            "## QA Metrics",
            "",
            "| Metric | Count |",
            "|---|---:|",
            f"| Unknown firmware version | {qa['unknown_firmware_version']} |",
            f"| Invalid release date | {qa['invalid_release_date']} |",
            f"| Future release date | {qa['future_release_date']} |",
            f"| Invalid SHA256 | {qa['invalid_sha256']} |",
            f"| Duplicate download URL groups | {qa['duplicate_download_url_groups']} |",
            f"| Duplicate SHA256 groups | {qa['duplicate_sha256_groups']} |",
            f"| Suspect non-firmware URLs | {qa['suspect_non_firmware_url_count']} |",
            "",
            "## Vendor Summary",
            "",
            "| Vendor | Records | Products | Models | Seeds | Sources | Unknown Versions | Missing Dates |",
            "|---|---:|---:|---:|---:|---:|---:|---:|",
        ]
    )
    for row in report["vendor_summary"]:
        lines.append(
            f"| {row['vendor']} | {row['records']} | {row['products']} | {row['models']} | "
            f"{row['discovered_seed_urls'] or ''} | {row['sources']} | "
            f"{row['unknown_firmware_version']} | {row['missing_release_date']} |"
        )
    if qa["suspect_non_firmware_url_examples"]:
        lines.extend(["", "## Suspect URL Examples", ""])
        for example in qa["suspect_non_firmware_url_examples"]:
            lines.append(f"- {example['vendor']} `{example['model']}`: {example['download_url']}")
    lines.append("")
    return "\n".join(lines)


def _collection_summary_markdown(report: Dict[str, Any]) -> str:
    lines = [
        f"# Collection Summary: {report['name']}",
        "",
        f"- Generated at: `{report['generated_at']}`",
        f"- DB SHA256: `{report['db_sha256']}`",
        f"- Records: `{report['stats']['records']}`",
        f"- Sources: `{report['stats']['sources']}`",
        f"- Collection runs: `{report['stats']['runs']}`",
        f"- Vendors observed: `{report['stats']['vendors_observed']}`",
        "",
        "## Vendor Coverage",
        "",
        "| Vendor | Seeds | Records | Products | Models | Sources | Seconds | Records/Seed |",
        "|---|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for row in report["vendor_summary"]:
        lines.append(
            f"| {row['vendor']} | {row['discovered_seed_urls'] or ''} | {row['records']} | "
            f"{row['products']} | {row['models']} | {row['sources']} | "
            f"{row['elapsed_seconds'] or ''} | {row['records_per_seed'] or ''} |"
        )
    lines.extend(["", "## Collection Runs", "", "| Plugin | Vendor | Status | Seen | Inserted | Duplicates | Seconds |", "|---|---|---|---:|---:|---:|---:|"])
    for row in report["collection_runs"]:
        lines.append(
            f"| {row['plugin_name']} | {row['vendor']} | {row['status']} | {row['records_seen']} | "
            f"{row['records_inserted']} | {row['duplicates_detected']} | {row['elapsed_seconds'] or ''} |"
        )
    lines.append("")
    return "\n".join(lines)
