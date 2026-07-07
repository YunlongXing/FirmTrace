"""Materialize download-plan jobs for one vendor through curl.

This is an operational fallback for vendor hosts that reset Python requests
streams but behave correctly with curl retry/resume semantics. It writes the
same core artifacts as ``firmtrace download-materialize`` so the run directory
can be passed to download QA and extraction-manifest generation.
"""

from __future__ import annotations

import argparse
import csv
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import time
from typing import Any, Dict, Iterable, List, Mapping, Optional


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

COMPLETED_STATUSES = {"DOWNLOADED", "SKIPPED_EXISTING"}


def curl_materialize_vendor(
    *,
    jobs_path: Path,
    vendor: str,
    output_dir: Path,
    final_dir: Optional[Path] = None,
    user_agent: str = "Mozilla/5.0 (FIRMTRACE materializer)",
    retry: int = 5,
    retry_delay: int = 5,
    connect_timeout: int = 30,
    max_time: int = 1800,
    speed_time: int = 120,
    speed_limit: int = 1024,
    http1_1: bool = True,
) -> Dict[str, Any]:
    if output_dir.exists():
        shutil.rmtree(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    jobs = [row for row in _load_jsonl(jobs_path) if row.get("vendor") == vendor]
    results: List[Dict[str, Any]] = []
    started_at = _utc_now()
    results_path = output_dir / "download_results.jsonl"
    with results_path.open("w", encoding="utf-8") as handle:
        for index, job in enumerate(jobs, start=1):
            print(f"[{_utc_now()}] curl {vendor} {index}/{len(jobs)} {job.get('job_id')}", flush=True)
            row = _materialize_job(
                job,
                user_agent=user_agent,
                retry=retry,
                retry_delay=retry_delay,
                connect_timeout=connect_timeout,
                max_time=max_time,
                speed_time=speed_time,
                speed_limit=speed_limit,
                http1_1=http1_1,
            )
            results.append(row)
            handle.write(json.dumps(row, sort_keys=True) + "\n")
            handle.flush()

    summary = _summary(
        jobs_path=jobs_path,
        output_dir=output_dir,
        vendor=vendor,
        started_at=started_at,
        results=results,
        execution={
            "fetcher": "curl",
            "http1_1": http1_1,
            "retry": retry,
            "retry_delay": retry_delay,
            "connect_timeout": connect_timeout,
            "max_time": max_time,
            "speed_time": speed_time,
            "speed_limit": speed_limit,
        },
    )
    _write_json(output_dir / "download_run_summary.json", summary)
    _write_csv(output_dir / "download_results.csv", results, RESULT_FIELDS)
    _write_csv(output_dir / "download_vendor_summary.csv", summary["vendor_summary"])

    if final_dir is not None:
        if final_dir.exists():
            shutil.rmtree(final_dir)
        final_dir.parent.mkdir(parents=True, exist_ok=True)
        shutil.move(str(output_dir), str(final_dir))
        summary["moved_to"] = str(final_dir)
        print(f"[{_utc_now()}] moved {final_dir}", flush=True)
    return summary


def _materialize_job(
    job: Mapping[str, Any],
    *,
    user_agent: str,
    retry: int,
    retry_delay: int,
    connect_timeout: int,
    max_time: int,
    speed_time: int,
    speed_limit: int,
    http1_1: bool,
) -> Dict[str, Any]:
    started_at = _utc_now()
    t0 = time.monotonic()
    target = Path(str(job["target_path"]))
    temp = Path(str(job.get("temp_path") or f"{target}.part"))
    expected_sha256 = str(job.get("expected_sha256") or "").lower() or None
    expected_file_size = _int_or_none(job.get("expected_file_size"))

    target.parent.mkdir(parents=True, exist_ok=True)
    temp.parent.mkdir(parents=True, exist_ok=True)

    if target.exists():
        actual_sha256, actual_file_size = _hash_file(target)
        file_size_mismatch = expected_file_size is not None and actual_file_size != expected_file_size
        if expected_sha256 and actual_sha256 != expected_sha256:
            return _result(
                job,
                status="HASH_MISMATCH",
                started_at=started_at,
                elapsed_seconds=time.monotonic() - t0,
                expected_sha256=expected_sha256,
                actual_sha256=actual_sha256,
                expected_file_size=expected_file_size,
                actual_file_size=actual_file_size,
                file_size_mismatch=file_size_mismatch,
                preserved_path=str(target),
                failure_reason="existing_target_sha256_mismatch",
            )
        return _result(
            job,
            status="SKIPPED_EXISTING",
            started_at=started_at,
            elapsed_seconds=time.monotonic() - t0,
            expected_sha256=expected_sha256,
            actual_sha256=actual_sha256,
            expected_file_size=expected_file_size,
            actual_file_size=actual_file_size,
            file_size_mismatch=file_size_mismatch,
            preserved_path=str(target),
            failure_reason="file_size_mismatch" if file_size_mismatch else "",
        )

    if temp.exists():
        temp.unlink()
    cmd = [
        "curl",
        "--location",
        "--fail",
        "--retry",
        str(retry),
        "--retry-delay",
        str(retry_delay),
        "--retry-all-errors",
        "--connect-timeout",
        str(connect_timeout),
        "--max-time",
        str(max_time),
        "--speed-time",
        str(speed_time),
        "--speed-limit",
        str(speed_limit),
        "-A",
        user_agent,
        "-sS",
        "-o",
        str(temp),
        str(job["download_url"]),
    ]
    if http1_1:
        cmd.insert(1, "--http1.1")

    proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    elapsed_seconds = time.monotonic() - t0
    if proc.returncode != 0:
        actual_file_size = temp.stat().st_size if temp.exists() else None
        preserved_path = ""
        if temp.exists():
            preserved_path = _preserve(temp, target, str(job["job_id"]), "curl_failed")
        stderr = (proc.stderr or "").strip().replace("\n", " | ")
        return _result(
            job,
            status="FAILED",
            started_at=started_at,
            elapsed_seconds=elapsed_seconds,
            expected_sha256=expected_sha256,
            expected_file_size=expected_file_size,
            actual_file_size=actual_file_size,
            bytes_written=actual_file_size or 0,
            preserved_path=preserved_path,
            failure_reason=f"curl_exit_{proc.returncode}:{stderr[:500]}",
        )

    actual_sha256, actual_file_size = _hash_file(temp)
    file_size_mismatch = expected_file_size is not None and actual_file_size != expected_file_size
    if expected_sha256 and actual_sha256 != expected_sha256:
        preserved_path = _preserve(temp, target, str(job["job_id"]), "sha256_mismatch")
        return _result(
            job,
            status="HASH_MISMATCH",
            started_at=started_at,
            elapsed_seconds=elapsed_seconds,
            expected_sha256=expected_sha256,
            actual_sha256=actual_sha256,
            expected_file_size=expected_file_size,
            actual_file_size=actual_file_size,
            bytes_written=actual_file_size,
            file_size_mismatch=file_size_mismatch,
            preserved_path=preserved_path,
            failure_reason="expected_sha256_mismatch",
        )

    temp.replace(target)
    return _result(
        job,
        status="DOWNLOADED",
        started_at=started_at,
        elapsed_seconds=elapsed_seconds,
        expected_sha256=expected_sha256,
        actual_sha256=actual_sha256,
        expected_file_size=expected_file_size,
        actual_file_size=actual_file_size,
        bytes_written=actual_file_size,
        file_size_mismatch=file_size_mismatch,
        failure_reason="file_size_mismatch" if file_size_mismatch else "",
    )


def _result(
    job: Mapping[str, Any],
    *,
    status: str,
    started_at: str,
    elapsed_seconds: float,
    expected_sha256: Optional[str],
    expected_file_size: Optional[int],
    actual_sha256: Optional[str] = None,
    actual_file_size: Optional[int] = None,
    bytes_written: int = 0,
    file_size_mismatch: bool = False,
    preserved_path: str = "",
    failure_reason: str = "",
) -> Dict[str, Any]:
    return {
        "job_id": job["job_id"],
        "batch_id": job.get("batch_id"),
        "vendor": job.get("vendor"),
        "status": status,
        "download_url": job.get("download_url"),
        "final_url": "",
        "target_path": job.get("target_path"),
        "temp_path": job.get("temp_path") or f"{job.get('target_path')}.part",
        "preserved_path": preserved_path,
        "expected_sha256": expected_sha256,
        "actual_sha256": actual_sha256,
        "expected_file_size": expected_file_size,
        "actual_file_size": actual_file_size,
        "bytes_written": bytes_written,
        "file_size_mismatch": file_size_mismatch,
        "attempts": 1,
        "http_status": None,
        "started_at": started_at,
        "finished_at": _utc_now(),
        "elapsed_seconds": round(elapsed_seconds, 6),
        "failure_reason": failure_reason,
    }


def _summary(
    *,
    jobs_path: Path,
    output_dir: Path,
    vendor: str,
    started_at: str,
    results: List[Dict[str, Any]],
    execution: Dict[str, Any],
) -> Dict[str, Any]:
    counts: Dict[str, int] = {}
    for row in results:
        counts[row["status"]] = counts.get(row["status"], 0) + 1
    vendor_summary = [
        {
            "vendor": vendor,
            "selected_jobs": len(results),
            "downloaded_jobs": counts.get("DOWNLOADED", 0),
            "skipped_existing_jobs": counts.get("SKIPPED_EXISTING", 0),
            "failed_jobs": sum(value for key, value in counts.items() if key not in COMPLETED_STATUSES),
            "hash_mismatch_jobs": counts.get("HASH_MISMATCH", 0),
            "content_rejected_jobs": counts.get("CONTENT_REJECTED", 0),
            "file_size_mismatch_jobs": sum(1 for row in results if row.get("file_size_mismatch")),
            "downloaded_bytes": sum(int(row.get("bytes_written") or 0) for row in results),
            "materialized_bytes": sum(
                int(row.get("actual_file_size") or 0)
                for row in results
                if row["status"] in COMPLETED_STATUSES
            ),
        }
    ]
    return {
        "run_id": "curl_retry_" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ"),
        "started_at": started_at,
        "finished_at": _utc_now(),
        "jobs_path": str(jobs_path),
        "output_dir": str(output_dir),
        "selected_jobs": len(results),
        "completed_jobs": sum(1 for row in results if row["status"] in COMPLETED_STATUSES),
        "downloaded_jobs": counts.get("DOWNLOADED", 0),
        "skipped_existing_jobs": counts.get("SKIPPED_EXISTING", 0),
        "failed_jobs": sum(value for key, value in counts.items() if key not in COMPLETED_STATUSES),
        "hash_mismatch_jobs": counts.get("HASH_MISMATCH", 0),
        "content_rejected_jobs": counts.get("CONTENT_REJECTED", 0),
        "dry_run_jobs": 0,
        "file_size_mismatch_jobs": sum(1 for row in results if row.get("file_size_mismatch")),
        "downloaded_bytes": sum(int(row.get("bytes_written") or 0) for row in results),
        "materialized_bytes": vendor_summary[0]["materialized_bytes"],
        "status_counts": counts,
        "filters": {"vendor": vendor},
        "execution": execution,
        "vendor_summary": vendor_summary,
        "outputs": {
            "summary_json": str(output_dir / "download_run_summary.json"),
            "results_jsonl": str(output_dir / "download_results.jsonl"),
            "results_csv": str(output_dir / "download_results.csv"),
            "vendor_summary_csv": str(output_dir / "download_vendor_summary.csv"),
        },
    }


def _load_jsonl(path: Path) -> List[Dict[str, Any]]:
    with path.open(encoding="utf-8") as handle:
        return [json.loads(line) for line in handle if line.strip()]


def _hash_file(path: Path) -> tuple[str, int]:
    digest = hashlib.sha256()
    size = 0
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
            size += len(chunk)
    return digest.hexdigest(), size


def _preserve(temp: Path, target: Path, job_id: str, suffix: str) -> str:
    preserved = target.with_name(f"{target.name}.{job_id}.{suffix}")
    counter = 1
    while preserved.exists():
        preserved = target.with_name(f"{target.name}.{job_id}.{counter}.{suffix}")
        counter += 1
    temp.replace(preserved)
    return str(preserved)


def _write_json(path: Path, payload: Mapping[str, Any]) -> None:
    path.write_text(json.dumps(dict(payload), indent=2, sort_keys=True) + "\n", encoding="utf-8")


def _write_csv(path: Path, rows: List[Mapping[str, Any]], fieldnames: Optional[List[str]] = None) -> None:
    names = fieldnames or (list(rows[0].keys()) if rows else [])
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=names)
        writer.writeheader()
        writer.writerows(rows)


def _int_or_none(value: Any) -> Optional[int]:
    if value is None or value == "":
        return None
    return int(value)


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--jobs", required=True, type=Path)
    parser.add_argument("--vendor", required=True)
    parser.add_argument("--output-dir", required=True, type=Path)
    parser.add_argument("--final-dir", type=Path)
    parser.add_argument("--user-agent", default="Mozilla/5.0 (FIRMTRACE materializer)")
    parser.add_argument("--retry", type=int, default=5)
    parser.add_argument("--retry-delay", type=int, default=5)
    parser.add_argument("--connect-timeout", type=int, default=30)
    parser.add_argument("--max-time", type=int, default=1800)
    parser.add_argument("--speed-time", type=int, default=120)
    parser.add_argument("--speed-limit", type=int, default=1024)
    parser.add_argument("--no-http1.1", dest="no_http1_1", action="store_true")
    return parser.parse_args()


def main() -> None:
    args = _parse_args()
    curl_materialize_vendor(
        jobs_path=args.jobs,
        vendor=args.vendor,
        output_dir=args.output_dir,
        final_dir=args.final_dir,
        user_agent=args.user_agent,
        retry=args.retry,
        retry_delay=args.retry_delay,
        connect_timeout=args.connect_timeout,
        max_time=args.max_time,
        speed_time=args.speed_time,
        speed_limit=args.speed_limit,
        http1_1=not args.no_http1_1,
    )


if __name__ == "__main__":
    main()
