"""Quality-assurance reports for firmware download materialization runs."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, Iterable, List

from firmtrace.collection.download_runs import (
    COMPLETED_STATUSES,
    FAILED_STATUSES,
    int_or_none,
    is_auth_or_login_result,
    is_truthy,
    load_jsonl,
    load_run_results,
    ratio,
    select_final_results,
    status_counts,
    write_csv,
    write_json,
    write_jsonl,
)
from firmtrace.collection.downloader import (
    STATUS_CONTENT_REJECTED,
    STATUS_DOWNLOADED,
    STATUS_FAILED,
    STATUS_HASH_MISMATCH,
    STATUS_SKIPPED_EXISTING,
)
from firmtrace.collection.records import utc_now_iso


def generate_download_qa_report(
    *,
    jobs_path: str,
    run_dirs: Iterable[str],
    output_dir: str,
    name: str = "download_qa",
) -> Dict[str, Any]:
    """Generate a reusable QA report across one or more download runs."""

    run_dir_list = list(run_dirs)
    if not run_dir_list:
        raise ValueError("at least one run directory is required")

    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)

    jobs = load_jsonl(Path(jobs_path))
    job_by_id = {job["job_id"]: job for job in jobs}
    observed_rows = load_run_results(run_dir_list)
    final_results = select_final_results(observed_rows)
    final_rows = list(final_results.values())

    vendor_summary = _vendor_summary(jobs, final_rows)
    status_by_vendor = _status_by_vendor(final_rows)
    failure_rows = _failure_rows(final_rows)
    auth_rows = [row for row in failure_rows if is_auth_or_login_result(row)]
    size_mismatch_rows = _size_mismatch_rows(final_rows)
    materialized_rows = _materialized_rows(final_rows)
    strategy_rows = _strategy_rows(jobs, final_rows)

    outputs = {
        "summary_json": str(out / "download_qa_summary.json"),
        "vendor_summary_csv": str(out / "download_qa_vendor_summary.csv"),
        "status_by_vendor_csv": str(out / "download_qa_status_by_vendor.csv"),
        "failures_csv": str(out / "download_qa_failures.csv"),
        "auth_required_csv": str(out / "download_qa_auth_required.csv"),
        "size_mismatches_csv": str(out / "download_qa_size_mismatches.csv"),
        "materialized_jobs_jsonl": str(out / "download_qa_materialized_jobs.jsonl"),
        "strategy_csv": str(out / "download_full_run_strategy.csv"),
        "markdown": str(out / "download_qa.md"),
    }
    report = {
        "name": name,
        "generated_at": utc_now_iso(),
        "jobs_path": str(Path(jobs_path)),
        "run_dirs": run_dir_list,
        "planned_jobs": len(jobs),
        "observed_rows": len(observed_rows),
        "observed_unique_jobs": len(final_results),
        "completed_jobs": sum(1 for row in final_rows if row.get("status") in COMPLETED_STATUSES),
        "failed_jobs": sum(1 for row in final_rows if row.get("status") in FAILED_STATUSES),
        "content_rejected_jobs": sum(1 for row in final_rows if row.get("status") == STATUS_CONTENT_REJECTED),
        "hash_mismatch_jobs": sum(1 for row in final_rows if row.get("status") == STATUS_HASH_MISMATCH),
        "file_size_mismatch_jobs": len(size_mismatch_rows),
        "materialized_bytes": sum(
            int(row.get("actual_file_size") or 0)
            for row in final_rows
            if row.get("status") in COMPLETED_STATUSES
        ),
        "unknown_result_jobs": sorted(set(final_results) - set(job_by_id)),
        "vendor_summary": vendor_summary,
        "strategy": strategy_rows,
        "outputs": outputs,
    }

    write_json(Path(outputs["summary_json"]), report)
    write_csv(Path(outputs["vendor_summary_csv"]), vendor_summary)
    write_csv(Path(outputs["status_by_vendor_csv"]), status_by_vendor)
    write_csv(Path(outputs["failures_csv"]), failure_rows, FAILURE_FIELDS)
    write_csv(Path(outputs["auth_required_csv"]), auth_rows, FAILURE_FIELDS)
    write_csv(Path(outputs["size_mismatches_csv"]), size_mismatch_rows, SIZE_MISMATCH_FIELDS)
    write_jsonl(Path(outputs["materialized_jobs_jsonl"]), materialized_rows)
    write_csv(Path(outputs["strategy_csv"]), strategy_rows)
    Path(outputs["markdown"]).write_text(_markdown(report), encoding="utf-8")
    return report


FAILURE_FIELDS = [
    "source_run_dir",
    "job_id",
    "batch_id",
    "vendor",
    "status",
    "failure_reason",
    "http_status",
    "download_url",
    "final_url",
    "target_path",
    "preserved_path",
    "expected_sha256",
    "actual_sha256",
    "expected_file_size",
    "actual_file_size",
]

SIZE_MISMATCH_FIELDS = [
    "source_run_dir",
    "job_id",
    "batch_id",
    "vendor",
    "status",
    "download_url",
    "target_path",
    "expected_file_size",
    "actual_file_size",
    "size_delta",
    "failure_reason",
]


def _vendor_summary(jobs: List[Dict[str, Any]], final_rows: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    jobs_by_vendor: Dict[str, List[Dict[str, Any]]] = {}
    rows_by_vendor: Dict[str, List[Dict[str, Any]]] = {}
    for job in jobs:
        jobs_by_vendor.setdefault(job["vendor"], []).append(job)
    for row in final_rows:
        rows_by_vendor.setdefault(row["vendor"], []).append(row)

    rows = []
    for vendor in sorted(set(jobs_by_vendor) | set(rows_by_vendor)):
        planned = jobs_by_vendor.get(vendor, [])
        observed = rows_by_vendor.get(vendor, [])
        counts = status_counts(observed)
        completed = counts.get(STATUS_DOWNLOADED, 0) + counts.get(STATUS_SKIPPED_EXISTING, 0)
        failed = sum(counts.get(status, 0) for status in FAILED_STATUSES)
        known_size_observed = [row for row in observed if int_or_none(row.get("expected_file_size")) is not None]
        size_mismatch = [row for row in observed if is_truthy(row.get("file_size_mismatch"))]
        rows.append(
            {
                "vendor": vendor,
                "planned_jobs": len(planned),
                "observed_jobs": len(observed),
                "unobserved_jobs": max(len(planned) - len(observed), 0),
                "completed_jobs": completed,
                "downloaded_jobs": counts.get(STATUS_DOWNLOADED, 0),
                "skipped_existing_jobs": counts.get(STATUS_SKIPPED_EXISTING, 0),
                "failed_jobs": failed,
                "hash_mismatch_jobs": counts.get(STATUS_HASH_MISMATCH, 0),
                "content_rejected_jobs": counts.get(STATUS_CONTENT_REJECTED, 0),
                "generic_failed_jobs": counts.get(STATUS_FAILED, 0),
                "failure_rate_observed": ratio(failed, len(observed)),
                "materialization_rate_observed": ratio(completed, len(observed)),
                "known_file_size_observed_jobs": len(known_size_observed),
                "file_size_mismatch_jobs": len(size_mismatch),
                "size_mismatch_rate_known": ratio(len(size_mismatch), len(known_size_observed)),
                "downloaded_bytes": sum(int(row.get("bytes_written") or 0) for row in observed),
                "materialized_bytes": sum(
                    int(row.get("actual_file_size") or 0)
                    for row in observed
                    if row.get("status") in COMPLETED_STATUSES
                ),
            }
        )
    return rows


def _status_by_vendor(final_rows: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    vendors = sorted({row["vendor"] for row in final_rows})
    statuses = sorted({row.get("status") for row in final_rows})
    rows = []
    for vendor in vendors:
        vendor_rows = [row for row in final_rows if row["vendor"] == vendor]
        counts = status_counts(vendor_rows)
        for status in statuses:
            rows.append({"vendor": vendor, "status": status, "jobs": counts.get(status, 0)})
    return rows


def _failure_rows(final_rows: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    return [
        {field: row.get(field, "") for field in FAILURE_FIELDS}
        for row in final_rows
        if row.get("status") in FAILED_STATUSES
    ]


def _size_mismatch_rows(final_rows: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    rows = []
    for row in final_rows:
        if not is_truthy(row.get("file_size_mismatch")):
            continue
        expected = int_or_none(row.get("expected_file_size"))
        actual = int_or_none(row.get("actual_file_size"))
        item = {field: row.get(field, "") for field in SIZE_MISMATCH_FIELDS if field != "size_delta"}
        item["size_delta"] = "" if expected is None or actual is None else actual - expected
        rows.append(item)
    return rows


def _materialized_rows(final_rows: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    fields = [
        "source_run_dir",
        "job_id",
        "batch_id",
        "vendor",
        "status",
        "download_url",
        "final_url",
        "target_path",
        "expected_sha256",
        "actual_sha256",
        "expected_file_size",
        "actual_file_size",
        "file_size_mismatch",
        "finished_at",
    ]
    return [
        {field: row.get(field, "") for field in fields}
        for row in final_rows
        if row.get("status") in COMPLETED_STATUSES
    ]


def _strategy_rows(jobs: List[Dict[str, Any]], final_rows: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    summary = _vendor_summary(jobs, final_rows)
    rows = []
    for row in summary:
        planned = int(row["planned_jobs"])
        completed = int(row["completed_jobs"])
        content_rejected = int(row["content_rejected_jobs"])
        observed = int(row["observed_jobs"])
        remaining = max(planned - completed, 0)
        rows.append(
            {
                "vendor": row["vendor"],
                "planned_jobs": planned,
                "observed_jobs": observed,
                "completed_jobs": completed,
                "content_rejected_jobs": content_rejected,
                "other_failed_jobs": int(row["failed_jobs"]) - content_rejected,
                "unobserved_jobs": int(row["unobserved_jobs"]),
                "remaining_materialization_jobs": remaining,
                "recommended_next_step": _recommended_next_step(
                    planned=planned,
                    observed=observed,
                    completed=completed,
                    content_rejected=content_rejected,
                ),
            }
        )
    return rows


def _recommended_next_step(
    *,
    planned: int,
    observed: int,
    completed: int,
    content_rejected: int,
) -> str:
    if planned <= completed:
        return "complete"
    if content_rejected and ratio(content_rejected, max(observed, 1)) >= 0.2:
        return "fix_auth_or_signed_url_connector_then_rerun_vendor"
    if planned > 500 and completed < 500:
        return "run_vendor_500_then_full_if_stable"
    if planned > 500:
        return "run_vendor_full_remaining_with_batch_monitoring"
    return "run_vendor_full_remaining"


def _markdown(report: Dict[str, Any]) -> str:
    lines = [
        f"# Download QA: {report['name']}",
        "",
        f"- Generated at: `{report['generated_at']}`",
        f"- Planned jobs: `{report['planned_jobs']}`",
        f"- Observed unique jobs: `{report['observed_unique_jobs']}`",
        f"- Completed jobs: `{report['completed_jobs']}`",
        f"- Failed jobs: `{report['failed_jobs']}`",
        f"- Content rejected jobs: `{report['content_rejected_jobs']}`",
        f"- File-size mismatches: `{report['file_size_mismatch_jobs']}`",
        f"- Materialized bytes: `{report['materialized_bytes']}`",
        "",
        "## Vendor Summary",
        "",
        "| Vendor | Planned | Observed | Completed | Failed | Content Rejected | Size Mismatch | Next Step |",
        "|---|---:|---:|---:|---:|---:|---:|---|",
    ]
    strategy_by_vendor = {row["vendor"]: row["recommended_next_step"] for row in report["strategy"]}
    for row in report["vendor_summary"]:
        lines.append(
            f"| {row['vendor']} | {row['planned_jobs']} | {row['observed_jobs']} | "
            f"{row['completed_jobs']} | {row['failed_jobs']} | {row['content_rejected_jobs']} | "
            f"{row['file_size_mismatch_jobs']} | {strategy_by_vendor[row['vendor']]} |"
        )
    lines.extend(["", "## Outputs", ""])
    for label, path in report["outputs"].items():
        lines.append(f"- `{label}`: `{path}`")
    lines.append("")
    return "\n".join(lines)
