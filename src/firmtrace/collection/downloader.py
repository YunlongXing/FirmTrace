"""Firmware download materialization executor."""

from __future__ import annotations

import csv
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import time
from typing import Any, Callable, Dict, Iterable, List, Optional

from firmtrace.collection.hashing import hash_file
from firmtrace.collection.records import utc_now_iso


STATUS_DOWNLOADED = "DOWNLOADED"
STATUS_SKIPPED_EXISTING = "SKIPPED_EXISTING"
STATUS_FAILED = "FAILED"
STATUS_HASH_MISMATCH = "HASH_MISMATCH"
STATUS_CONTENT_REJECTED = "CONTENT_REJECTED"
STATUS_DRY_RUN = "DRY_RUN"

CONTENT_SAMPLE_BYTES = 4096

RESULT_FIELDS = [
    "job_id",
    "batch_id",
    "vendor",
    "status",
    "download_url",
    "final_url",
    "target_path",
    "temp_path",
    "preserved_path",
    "expected_sha256",
    "actual_sha256",
    "expected_file_size",
    "actual_file_size",
    "bytes_written",
    "file_size_mismatch",
    "attempts",
    "http_status",
    "started_at",
    "finished_at",
    "elapsed_seconds",
    "failure_reason",
]


@dataclass(frozen=True)
class DownloadStream:
    """Streaming HTTP response used by the materializer."""

    final_url: str
    status_code: int
    headers: Dict[str, str]
    chunks: Iterable[bytes]


class RequestsDownloadFetcher:
    """Requests-backed streaming fetcher."""

    def __init__(
        self,
        *,
        timeout: float = 60.0,
        chunk_size: int = 1024 * 1024,
        user_agent: str = "FIRMTRACE/0.1 (+https://example.invalid/firmtrace)",
    ) -> None:
        self.timeout = timeout
        self.chunk_size = chunk_size
        self.session = _requests().Session()
        self.session.headers.update({"User-Agent": user_agent})

    def __call__(self, url: str) -> DownloadStream:
        response = self.session.get(url, stream=True, timeout=self.timeout, allow_redirects=True)

        def chunks() -> Iterable[bytes]:
            try:
                for chunk in response.iter_content(chunk_size=self.chunk_size):
                    if chunk:
                        yield chunk
            finally:
                response.close()

        return DownloadStream(
            final_url=response.url,
            status_code=response.status_code,
            headers=dict(response.headers),
            chunks=chunks(),
        )


def materialize_download_plan(
    *,
    jobs_path: str,
    output_dir: str,
    max_jobs: Optional[int] = None,
    vendor: Optional[str] = None,
    batch_id: Optional[str] = None,
    job_ids: Optional[List[str]] = None,
    retry_limit: Optional[int] = None,
    retry_backoff: Optional[List[float]] = None,
    timeout: float = 60.0,
    chunk_size: int = 1024 * 1024,
    overwrite: bool = False,
    dry_run: bool = False,
    fetcher: Optional[Callable[[str], DownloadStream]] = None,
) -> Dict[str, Any]:
    """Execute a download plan and write reproducible run artifacts."""

    if max_jobs is not None and max_jobs < 0:
        raise ValueError("max_jobs must be non-negative")
    if retry_limit is not None and retry_limit <= 0:
        raise ValueError("retry_limit must be positive")
    if chunk_size <= 0:
        raise ValueError("chunk_size must be positive")

    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)

    jobs_file = Path(jobs_path)
    jobs = _filter_jobs(
        _load_jsonl(jobs_file),
        vendor=vendor,
        batch_id=batch_id,
        job_ids=set(job_ids or []),
        max_jobs=max_jobs,
    )

    run_id = _run_id()
    started_at = utc_now_iso()
    outputs = {
        "summary_json": str(out / "download_run_summary.json"),
        "summary_markdown": str(out / "download_run_summary.md"),
        "results_jsonl": str(out / "download_results.jsonl"),
        "results_csv": str(out / "download_results.csv"),
        "vendor_summary_csv": str(out / "download_vendor_summary.csv"),
    }

    fetch = fetcher or RequestsDownloadFetcher(timeout=timeout, chunk_size=chunk_size)
    backoff = retry_backoff if retry_backoff is not None else [5.0, 30.0, 120.0]
    results: List[Dict[str, Any]] = []

    with Path(outputs["results_jsonl"]).open("w", encoding="utf-8") as handle:
        for job in jobs:
            result = _materialize_job(
                job,
                fetcher=fetch,
                retry_limit=retry_limit or int(job.get("retry_limit") or 3),
                retry_backoff=backoff,
                overwrite=overwrite,
                dry_run=dry_run,
            )
            results.append(result)
            handle.write(json.dumps(result, sort_keys=True) + "\n")
            handle.flush()

    finished_at = utc_now_iso()
    summary = _summary(
        run_id=run_id,
        jobs_path=jobs_file,
        output_dir=out,
        started_at=started_at,
        finished_at=finished_at,
        jobs=jobs,
        results=results,
        filters={
            "vendor": vendor,
            "batch_id": batch_id,
            "job_ids": job_ids or [],
            "max_jobs": max_jobs,
        },
        execution={
            "dry_run": dry_run,
            "overwrite": overwrite,
            "timeout_seconds": timeout,
            "chunk_size": chunk_size,
            "retry_limit_override": retry_limit,
            "retry_backoff_seconds": backoff,
        },
        outputs=outputs,
    )

    _write_json(Path(outputs["summary_json"]), summary)
    _write_csv(Path(outputs["results_csv"]), results, RESULT_FIELDS)
    _write_csv(Path(outputs["vendor_summary_csv"]), summary["vendor_summary"])
    Path(outputs["summary_markdown"]).write_text(_summary_markdown(summary), encoding="utf-8")
    return summary


def _materialize_job(
    job: Dict[str, Any],
    *,
    fetcher: Callable[[str], DownloadStream],
    retry_limit: int,
    retry_backoff: List[float],
    overwrite: bool,
    dry_run: bool,
) -> Dict[str, Any]:
    target = Path(job["target_path"])
    temp = Path(job.get("temp_path") or f"{target}.part")
    expected_sha256 = _optional_sha256(job.get("expected_sha256"))
    expected_file_size = _int_or_none(job.get("expected_file_size"))

    if dry_run:
        return _base_result(
            job,
            status=STATUS_DRY_RUN,
            expected_sha256=expected_sha256,
            expected_file_size=expected_file_size,
            failure_reason="dry_run_no_download",
        )

    if target.exists() and not overwrite:
        return _validate_existing_target(job, target, expected_sha256, expected_file_size)

    last_result: Optional[Dict[str, Any]] = None
    for attempt in range(1, retry_limit + 1):
        result = _download_once(
            job,
            target=target,
            temp=temp,
            expected_sha256=expected_sha256,
            expected_file_size=expected_file_size,
            attempt=attempt,
            overwrite=overwrite,
            fetcher=fetcher,
        )
        last_result = result
        if not _should_retry(result, attempt, retry_limit):
            return result
        _sleep_before_retry(retry_backoff, attempt)
    return last_result or _base_result(
        job,
        status=STATUS_FAILED,
        expected_sha256=expected_sha256,
        expected_file_size=expected_file_size,
        failure_reason="retry_loop_exhausted",
    )


def _download_once(
    job: Dict[str, Any],
    *,
    target: Path,
    temp: Path,
    expected_sha256: Optional[str],
    expected_file_size: Optional[int],
    attempt: int,
    overwrite: bool,
    fetcher: Callable[[str], DownloadStream],
) -> Dict[str, Any]:
    started = utc_now_iso()
    t0 = time.monotonic()
    bytes_written = 0
    digest = hashlib.sha256()
    http_status: Optional[int] = None
    final_url = ""
    response_headers: Dict[str, str] = {}
    content_sample = bytearray()

    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        temp.parent.mkdir(parents=True, exist_ok=True)
        if temp.exists():
            temp.unlink()

        stream = fetcher(job["download_url"])
        http_status = stream.status_code
        final_url = stream.final_url
        response_headers = stream.headers
        if http_status >= 400:
            return _base_result(
                job,
                status=STATUS_FAILED,
                expected_sha256=expected_sha256,
                expected_file_size=expected_file_size,
                http_status=http_status,
                final_url=final_url,
                attempts=attempt,
                started_at=started,
                elapsed_seconds=time.monotonic() - t0,
                failure_reason=f"http_status_{http_status}",
            )

        with temp.open("wb") as handle:
            for chunk in stream.chunks:
                if not chunk:
                    continue
                bytes_written += len(chunk)
                digest.update(chunk)
                if len(content_sample) < CONTENT_SAMPLE_BYTES:
                    content_sample.extend(chunk[: CONTENT_SAMPLE_BYTES - len(content_sample)])
                handle.write(chunk)

        actual_sha256 = digest.hexdigest()
        actual_file_size = bytes_written
        size_mismatch = expected_file_size is not None and actual_file_size != expected_file_size
        content_rejection = _content_rejection_reason(
            headers=response_headers,
            final_url=final_url,
            sample=bytes(content_sample),
        )

        if content_rejection:
            preserved = _preserve_temp(temp, target, job["job_id"], "content_rejected")
            return _base_result(
                job,
                status=STATUS_CONTENT_REJECTED,
                expected_sha256=expected_sha256,
                actual_sha256=actual_sha256,
                expected_file_size=expected_file_size,
                actual_file_size=actual_file_size,
                bytes_written=bytes_written,
                file_size_mismatch=size_mismatch,
                http_status=http_status,
                final_url=final_url,
                preserved_path=preserved,
                attempts=attempt,
                started_at=started,
                elapsed_seconds=time.monotonic() - t0,
                failure_reason=content_rejection,
            )

        if expected_sha256 and actual_sha256 != expected_sha256:
            preserved = _preserve_temp(temp, target, job["job_id"], "sha256_mismatch")
            return _base_result(
                job,
                status=STATUS_HASH_MISMATCH,
                expected_sha256=expected_sha256,
                actual_sha256=actual_sha256,
                expected_file_size=expected_file_size,
                actual_file_size=actual_file_size,
                bytes_written=bytes_written,
                file_size_mismatch=size_mismatch,
                http_status=http_status,
                final_url=final_url,
                preserved_path=preserved,
                attempts=attempt,
                started_at=started,
                elapsed_seconds=time.monotonic() - t0,
                failure_reason="expected_sha256_mismatch",
            )

        if target.exists() and overwrite:
            target.unlink()
        temp.replace(target)
        return _base_result(
            job,
            status=STATUS_DOWNLOADED,
            expected_sha256=expected_sha256,
            actual_sha256=actual_sha256,
            expected_file_size=expected_file_size,
            actual_file_size=actual_file_size,
            bytes_written=bytes_written,
            file_size_mismatch=size_mismatch,
            http_status=http_status,
            final_url=final_url,
            attempts=attempt,
            started_at=started,
            elapsed_seconds=time.monotonic() - t0,
            failure_reason="file_size_mismatch" if size_mismatch else "",
        )
    except Exception as exc:
        preserved = _preserve_temp(temp, target, job["job_id"], "failed") if temp.exists() else ""
        return _base_result(
            job,
            status=STATUS_FAILED,
            expected_sha256=expected_sha256,
            expected_file_size=expected_file_size,
            actual_file_size=bytes_written or None,
            bytes_written=bytes_written,
            http_status=http_status,
            final_url=final_url,
            preserved_path=preserved,
            attempts=attempt,
            started_at=started,
            elapsed_seconds=time.monotonic() - t0,
            failure_reason=f"download_exception:{type(exc).__name__}:{exc}",
        )


def _validate_existing_target(
    job: Dict[str, Any],
    target: Path,
    expected_sha256: Optional[str],
    expected_file_size: Optional[int],
) -> Dict[str, Any]:
    started = utc_now_iso()
    t0 = time.monotonic()
    actual = hash_file(target)
    size_mismatch = expected_file_size is not None and actual.file_size != expected_file_size
    if expected_sha256 and actual.sha256 != expected_sha256:
        return _base_result(
            job,
            status=STATUS_HASH_MISMATCH,
            expected_sha256=expected_sha256,
            actual_sha256=actual.sha256,
            expected_file_size=expected_file_size,
            actual_file_size=actual.file_size,
            file_size_mismatch=size_mismatch,
            preserved_path=str(target),
            started_at=started,
            elapsed_seconds=time.monotonic() - t0,
            failure_reason="existing_target_sha256_mismatch",
        )
    return _base_result(
        job,
        status=STATUS_SKIPPED_EXISTING,
        expected_sha256=expected_sha256,
        actual_sha256=actual.sha256,
        expected_file_size=expected_file_size,
        actual_file_size=actual.file_size,
        file_size_mismatch=size_mismatch,
        preserved_path=str(target),
        started_at=started,
        elapsed_seconds=time.monotonic() - t0,
        failure_reason="file_size_mismatch" if size_mismatch else "",
    )


def _base_result(
    job: Dict[str, Any],
    *,
    status: str,
    expected_sha256: Optional[str],
    expected_file_size: Optional[int],
    actual_sha256: Optional[str] = None,
    actual_file_size: Optional[int] = None,
    bytes_written: int = 0,
    file_size_mismatch: bool = False,
    http_status: Optional[int] = None,
    final_url: str = "",
    preserved_path: str = "",
    attempts: int = 0,
    started_at: Optional[str] = None,
    elapsed_seconds: float = 0.0,
    failure_reason: str = "",
) -> Dict[str, Any]:
    return {
        "job_id": job["job_id"],
        "batch_id": job["batch_id"],
        "vendor": job["vendor"],
        "status": status,
        "download_url": job["download_url"],
        "final_url": final_url,
        "target_path": job["target_path"],
        "temp_path": job.get("temp_path") or f"{job['target_path']}.part",
        "preserved_path": preserved_path,
        "expected_sha256": expected_sha256,
        "actual_sha256": actual_sha256,
        "expected_file_size": expected_file_size,
        "actual_file_size": actual_file_size,
        "bytes_written": bytes_written,
        "file_size_mismatch": file_size_mismatch,
        "attempts": attempts,
        "http_status": http_status,
        "started_at": started_at or utc_now_iso(),
        "finished_at": utc_now_iso(),
        "elapsed_seconds": round(elapsed_seconds, 6),
        "failure_reason": failure_reason,
    }


def _summary(
    *,
    run_id: str,
    jobs_path: Path,
    output_dir: Path,
    started_at: str,
    finished_at: str,
    jobs: List[Dict[str, Any]],
    results: List[Dict[str, Any]],
    filters: Dict[str, Any],
    execution: Dict[str, Any],
    outputs: Dict[str, str],
) -> Dict[str, Any]:
    status_counts = _status_counts(results)
    vendor_summary = _vendor_summary(results)
    return {
        "run_id": run_id,
        "started_at": started_at,
        "finished_at": finished_at,
        "jobs_path": str(jobs_path),
        "output_dir": str(output_dir),
        "selected_jobs": len(jobs),
        "completed_jobs": status_counts.get(STATUS_DOWNLOADED, 0) + status_counts.get(STATUS_SKIPPED_EXISTING, 0),
        "downloaded_jobs": status_counts.get(STATUS_DOWNLOADED, 0),
        "skipped_existing_jobs": status_counts.get(STATUS_SKIPPED_EXISTING, 0),
        "failed_jobs": _failed_status_count(status_counts),
        "hash_mismatch_jobs": status_counts.get(STATUS_HASH_MISMATCH, 0),
        "content_rejected_jobs": status_counts.get(STATUS_CONTENT_REJECTED, 0),
        "dry_run_jobs": status_counts.get(STATUS_DRY_RUN, 0),
        "file_size_mismatch_jobs": sum(1 for row in results if row["file_size_mismatch"]),
        "downloaded_bytes": sum(int(row["bytes_written"] or 0) for row in results),
        "materialized_bytes": sum(
            int(row["actual_file_size"] or 0)
            for row in results
            if row["status"] in {STATUS_DOWNLOADED, STATUS_SKIPPED_EXISTING}
        ),
        "status_counts": status_counts,
        "filters": filters,
        "execution": execution,
        "vendor_summary": vendor_summary,
        "outputs": outputs,
    }


def _vendor_summary(results: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    rows = []
    for vendor in sorted({row["vendor"] for row in results}):
        vendor_rows = [row for row in results if row["vendor"] == vendor]
        status_counts = _status_counts(vendor_rows)
        rows.append(
            {
                "vendor": vendor,
                "selected_jobs": len(vendor_rows),
                "downloaded_jobs": status_counts.get(STATUS_DOWNLOADED, 0),
                "skipped_existing_jobs": status_counts.get(STATUS_SKIPPED_EXISTING, 0),
                "failed_jobs": _failed_status_count(status_counts),
                "hash_mismatch_jobs": status_counts.get(STATUS_HASH_MISMATCH, 0),
                "content_rejected_jobs": status_counts.get(STATUS_CONTENT_REJECTED, 0),
                "file_size_mismatch_jobs": sum(1 for row in vendor_rows if row["file_size_mismatch"]),
                "downloaded_bytes": sum(int(row["bytes_written"] or 0) for row in vendor_rows),
                "materialized_bytes": sum(
                    int(row["actual_file_size"] or 0)
                    for row in vendor_rows
                    if row["status"] in {STATUS_DOWNLOADED, STATUS_SKIPPED_EXISTING}
                ),
            }
        )
    return rows


def _status_counts(results: List[Dict[str, Any]]) -> Dict[str, int]:
    counts: Dict[str, int] = {}
    for row in results:
        status = row["status"]
        counts[status] = counts.get(status, 0) + 1
    return counts


def _failed_status_count(status_counts: Dict[str, int]) -> int:
    return (
        status_counts.get(STATUS_FAILED, 0)
        + status_counts.get(STATUS_HASH_MISMATCH, 0)
        + status_counts.get(STATUS_CONTENT_REJECTED, 0)
    )


def _summary_markdown(summary: Dict[str, Any]) -> str:
    lines = [
        f"# Firmware Download Run: {summary['run_id']}",
        "",
        f"- Started at: `{summary['started_at']}`",
        f"- Finished at: `{summary['finished_at']}`",
        f"- Jobs path: `{summary['jobs_path']}`",
        f"- Selected jobs: `{summary['selected_jobs']}`",
        f"- Completed jobs: `{summary['completed_jobs']}`",
        f"- Failed jobs: `{summary['failed_jobs']}`",
        f"- Hash mismatches: `{summary['hash_mismatch_jobs']}`",
        f"- Content rejected: `{summary['content_rejected_jobs']}`",
        f"- File-size mismatches: `{summary['file_size_mismatch_jobs']}`",
        f"- Downloaded bytes: `{summary['downloaded_bytes']}`",
        f"- Materialized bytes: `{summary['materialized_bytes']}`",
        "",
        "## Vendor Summary",
        "",
        "| Vendor | Selected | Downloaded | Existing | Failed | Hash Mismatch | Content Rejected | Size Mismatch | Downloaded Bytes |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for row in summary["vendor_summary"]:
        lines.append(
            f"| {row['vendor']} | {row['selected_jobs']} | {row['downloaded_jobs']} | "
            f"{row['skipped_existing_jobs']} | {row['failed_jobs']} | {row['hash_mismatch_jobs']} | "
            f"{row['content_rejected_jobs']} | {row['file_size_mismatch_jobs']} | {row['downloaded_bytes']} |"
        )
    lines.extend(["", "## Outputs", ""])
    for label, path in summary["outputs"].items():
        lines.append(f"- `{label}`: `{path}`")
    lines.append("")
    return "\n".join(lines)


def _filter_jobs(
    jobs: List[Dict[str, Any]],
    *,
    vendor: Optional[str],
    batch_id: Optional[str],
    job_ids: set[str],
    max_jobs: Optional[int],
) -> List[Dict[str, Any]]:
    selected = []
    for job in jobs:
        if vendor and job.get("vendor") != vendor:
            continue
        if batch_id and job.get("batch_id") != batch_id:
            continue
        if job_ids and job.get("job_id") not in job_ids:
            continue
        selected.append(job)
        if max_jobs is not None and len(selected) >= max_jobs:
            break
    return selected


def _should_retry(result: Dict[str, Any], attempt: int, retry_limit: int) -> bool:
    if attempt >= retry_limit:
        return False
    if result["status"] != STATUS_FAILED:
        return False
    http_status = result.get("http_status")
    return http_status is None or int(http_status) >= 500


def _sleep_before_retry(backoff: List[float], attempt: int) -> None:
    if not backoff:
        return
    delay = backoff[min(attempt - 1, len(backoff) - 1)]
    if delay > 0:
        time.sleep(delay)


def _preserve_temp(temp: Path, target: Path, job_id: str, suffix: str) -> str:
    preserved = target.with_name(f"{target.name}.{job_id}.{suffix}")
    counter = 1
    while preserved.exists():
        preserved = target.with_name(f"{target.name}.{job_id}.{counter}.{suffix}")
        counter += 1
    temp.replace(preserved)
    return str(preserved)


def _content_rejection_reason(
    *,
    headers: Dict[str, str],
    final_url: str,
    sample: bytes,
) -> str:
    content_type = _header_value(headers, "content-type").casefold()
    text = _sample_text(sample)
    final_url_lower = final_url.casefold()

    if _looks_like_html(text):
        if _looks_like_login_or_oauth(final_url_lower, text):
            return "content_rejected:html_login_or_oauth_payload"
        return "content_rejected:html_payload"
    if "text/html" in content_type and _looks_like_login_or_oauth(final_url_lower, text):
        return "content_rejected:html_login_or_oauth_payload"
    if "text/html" in content_type:
        return "content_rejected:text_html_response"
    return ""


def _header_value(headers: Dict[str, str], name: str) -> str:
    lowered = name.casefold()
    for key, value in headers.items():
        if key.casefold() == lowered:
            return value or ""
    return ""


def _sample_text(sample: bytes) -> str:
    return sample[:CONTENT_SAMPLE_BYTES].decode("utf-8", errors="ignore").casefold()


def _looks_like_html(text: str) -> bool:
    stripped = text.lstrip("\ufeff\x00\r\n\t ")
    return (
        stripped.startswith("<!doctype html")
        or stripped.startswith("<html")
        or stripped.startswith("<head")
        or stripped.startswith("<body")
        or "<html" in stripped[:512]
    )


def _looks_like_login_or_oauth(final_url: str, text: str) -> bool:
    markers = (
        "oauth2/authorize",
        "login",
        "sign in",
        "sign-in",
        "account.",
        "myzyxel",
        "auth",
        "authentication",
    )
    return any(marker in final_url or marker in text for marker in markers)


def _load_jsonl(path: Path) -> List[Dict[str, Any]]:
    rows = []
    with path.open("r", encoding="utf-8") as handle:
        for line in handle:
            if line.strip():
                rows.append(json.loads(line))
    return rows


def _write_json(path: Path, payload: Dict[str, Any]) -> None:
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def _write_csv(path: Path, rows: List[Dict[str, Any]], fieldnames: Optional[List[str]] = None) -> None:
    names = fieldnames or (list(rows[0].keys()) if rows else [])
    if not names:
        path.write_text("", encoding="utf-8")
        return
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=names)
        writer.writeheader()
        writer.writerows(rows)


def _optional_sha256(value: Any) -> Optional[str]:
    text = str(value or "").lower()
    return text if text else None


def _int_or_none(value: Any) -> Optional[int]:
    if value is None or value == "":
        return None
    return int(value)


def _run_id() -> str:
    return "download_run_" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def _requests():
    import requests

    return requests
