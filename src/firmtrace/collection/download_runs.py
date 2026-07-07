"""Helpers for reading and summarizing firmware download runs."""

from __future__ import annotations

import csv
import json
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

from firmtrace.collection.downloader import (
    STATUS_CONTENT_REJECTED,
    STATUS_DOWNLOADED,
    STATUS_DRY_RUN,
    STATUS_FAILED,
    STATUS_HASH_MISMATCH,
    STATUS_SKIPPED_EXISTING,
)


COMPLETED_STATUSES = {STATUS_DOWNLOADED, STATUS_SKIPPED_EXISTING}
FAILED_STATUSES = {STATUS_FAILED, STATUS_HASH_MISMATCH, STATUS_CONTENT_REJECTED}


def load_jsonl(path: Path) -> List[Dict[str, Any]]:
    rows = []
    with path.open("r", encoding="utf-8") as handle:
        for line in handle:
            if line.strip():
                rows.append(json.loads(line))
    return rows


def write_json(path: Path, payload: Dict[str, Any]) -> None:
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def write_jsonl(path: Path, rows: Iterable[Dict[str, Any]]) -> None:
    with path.open("w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, sort_keys=True) + "\n")


def write_csv(path: Path, rows: List[Dict[str, Any]], fieldnames: Optional[List[str]] = None) -> None:
    names = fieldnames or (list(rows[0].keys()) if rows else [])
    if not names:
        path.write_text("", encoding="utf-8")
        return
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=names)
        writer.writeheader()
        writer.writerows(rows)


def load_run_results(run_dirs: Iterable[str]) -> List[Dict[str, Any]]:
    """Load download_results.jsonl rows from one or more run directories."""

    rows: List[Dict[str, Any]] = []
    index = 0
    for run_dir in run_dirs:
        run_path = Path(run_dir)
        results_path = run_path / "download_results.jsonl"
        if not results_path.exists():
            raise FileNotFoundError(f"missing download results: {results_path}")
        for row in load_jsonl(results_path):
            enriched = dict(row)
            enriched["source_run_dir"] = str(run_path)
            enriched["_observation_index"] = index
            rows.append(enriched)
            index += 1
    return rows


def select_final_results(rows: Iterable[Dict[str, Any]]) -> Dict[str, Dict[str, Any]]:
    """Select the best observed terminal state for each download job.

    Completed materialization evidence wins over later failures because it means
    the canonical blob path is usable for extraction. For non-completed states,
    content rejection is preferred over generic hash mismatch/failure because it
    carries a more precise remediation signal.
    """

    selected: Dict[str, Dict[str, Any]] = {}
    for row in rows:
        job_id = row["job_id"]
        current = selected.get(job_id)
        if current is None or _result_rank(row) >= _result_rank(current):
            selected[job_id] = row
    return selected


def status_counts(rows: Iterable[Dict[str, Any]]) -> Dict[str, int]:
    counts: Dict[str, int] = {}
    for row in rows:
        status = str(row.get("status") or "")
        counts[status] = counts.get(status, 0) + 1
    return counts


def int_or_none(value: Any) -> Optional[int]:
    if value is None or value == "":
        return None
    return int(value)


def ratio(numerator: int, denominator: int) -> float:
    if denominator <= 0:
        return 0.0
    return round(numerator / denominator, 6)


def is_truthy(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    return str(value).strip().casefold() in {"1", "true", "yes", "y"}


def is_auth_or_login_result(row: Dict[str, Any]) -> bool:
    haystack = " ".join(
        str(row.get(key) or "")
        for key in ("status", "failure_reason", "final_url", "download_url")
    ).casefold()
    return any(
        marker in haystack
        for marker in (
            STATUS_CONTENT_REJECTED.casefold(),
            "oauth",
            "login",
            "sign in",
            "sign-in",
            "account.",
            "authentication",
        )
    )


def _result_rank(row: Dict[str, Any]) -> tuple[int, int]:
    status = row.get("status")
    if status in COMPLETED_STATUSES:
        score = 50
    elif status == STATUS_CONTENT_REJECTED:
        score = 40
    elif status == STATUS_HASH_MISMATCH:
        score = 30
    elif status == STATUS_FAILED:
        score = 20
    elif status == STATUS_DRY_RUN:
        score = 10
    else:
        score = 0
    return score, int(row.get("_observation_index") or 0)
