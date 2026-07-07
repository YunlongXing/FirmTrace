"""Select bounded subsets from firmware download plans."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

from firmtrace.collection.download_runs import write_csv, write_json, write_jsonl
from firmtrace.collection.records import utc_now_iso


def select_download_jobs(
    *,
    jobs_path: str,
    output_dir: str,
    name: str = "download_job_selection",
    max_jobs: Optional[int] = None,
    max_job_bytes: Optional[int] = None,
    byte_budget: Optional[int] = None,
    vendor: Optional[str] = None,
    url_contains: Optional[List[str]] = None,
    url_excludes: Optional[List[str]] = None,
    include_unknown_size: bool = False,
) -> Dict[str, Any]:
    if max_jobs is not None and max_jobs < 0:
        raise ValueError("max_jobs must be non-negative")
    if max_job_bytes is not None and max_job_bytes < 0:
        raise ValueError("max_job_bytes must be non-negative")
    if byte_budget is not None and byte_budget < 0:
        raise ValueError("byte_budget must be non-negative")

    source = Path(jobs_path)
    if not source.exists():
        raise FileNotFoundError(f"missing download jobs file: {source}")
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)

    rows = _load_jsonl(source)
    candidates = [
        row
        for row in rows
        if _passes_filters(
            row,
            vendor=vendor,
            url_contains=url_contains or [],
            url_excludes=url_excludes or [],
            max_job_bytes=max_job_bytes,
            include_unknown_size=include_unknown_size,
        )
    ]
    candidates.sort(key=_selection_key)
    selected = _apply_limits(candidates, max_jobs=max_jobs, byte_budget=byte_budget)

    outputs = {
        "jobs_jsonl": str(out / "download_jobs.jsonl"),
        "jobs_csv": str(out / "download_jobs.csv"),
        "summary_json": str(out / "download_job_selection_summary.json"),
        "markdown": str(out / "download_job_selection.md"),
    }
    summary = {
        "name": name,
        "generated_at": utc_now_iso(),
        "jobs_path": str(source),
        "output_dir": str(out),
        "filters": {
            "max_jobs": max_jobs,
            "max_job_bytes": max_job_bytes,
            "byte_budget": byte_budget,
            "vendor": vendor,
            "url_contains": url_contains or [],
            "url_excludes": url_excludes or [],
            "include_unknown_size": include_unknown_size,
        },
        "input_jobs": len(rows),
        "candidate_jobs": len(candidates),
        "selected_jobs": len(selected),
        "selected_known_size_jobs": sum(1 for row in selected if _int_or_none(row.get("expected_file_size")) is not None),
        "selected_estimated_bytes": sum(_int_or_none(row.get("expected_file_size")) or 0 for row in selected),
        "selected_vendors": sorted({str(row.get("vendor") or "UNKNOWN") for row in selected}),
        "vendor_summary": _vendor_summary(selected),
        "outputs": outputs,
    }
    write_jsonl(Path(outputs["jobs_jsonl"]), selected)
    write_csv(Path(outputs["jobs_csv"]), selected)
    write_json(Path(outputs["summary_json"]), summary)
    Path(outputs["markdown"]).write_text(_markdown(summary), encoding="utf-8")
    return summary


def _passes_filters(
    row: Dict[str, Any],
    *,
    vendor: Optional[str],
    url_contains: List[str],
    url_excludes: List[str],
    max_job_bytes: Optional[int],
    include_unknown_size: bool,
) -> bool:
    if vendor and str(row.get("vendor") or "").casefold() != vendor.casefold():
        return False
    url = str(row.get("download_url") or "").casefold()
    if url_contains and not all(token.casefold() in url for token in url_contains):
        return False
    if any(token.casefold() in url for token in url_excludes):
        return False
    size = _int_or_none(row.get("expected_file_size"))
    if size is None:
        return include_unknown_size and max_job_bytes is None
    if max_job_bytes is not None and size > max_job_bytes:
        return False
    return True


def _apply_limits(
    rows: Iterable[Dict[str, Any]],
    *,
    max_jobs: Optional[int],
    byte_budget: Optional[int],
) -> List[Dict[str, Any]]:
    selected: List[Dict[str, Any]] = []
    used_bytes = 0
    for row in rows:
        if max_jobs is not None and len(selected) >= max_jobs:
            break
        size = _int_or_none(row.get("expected_file_size")) or 0
        if byte_budget is not None and used_bytes + size > byte_budget:
            continue
        selected.append(row)
        used_bytes += size
    return selected


def _selection_key(row: Dict[str, Any]) -> tuple:
    size = _int_or_none(row.get("expected_file_size"))
    return (
        size is None,
        size if size is not None else 10**18,
        str(row.get("vendor") or ""),
        str(row.get("product") or ""),
        str(row.get("model") or ""),
        str(row.get("firmware_version") or ""),
        str(row.get("job_id") or ""),
    )


def _vendor_summary(rows: Iterable[Dict[str, Any]]) -> List[Dict[str, Any]]:
    by_vendor: Dict[str, Dict[str, Any]] = {}
    for row in rows:
        vendor = str(row.get("vendor") or "UNKNOWN")
        item = by_vendor.setdefault(
            vendor,
            {"vendor": vendor, "selected_jobs": 0, "known_size_jobs": 0, "estimated_bytes": 0},
        )
        item["selected_jobs"] += 1
        size = _int_or_none(row.get("expected_file_size"))
        if size is not None:
            item["known_size_jobs"] += 1
            item["estimated_bytes"] += size
    return [by_vendor[vendor] for vendor in sorted(by_vendor)]


def _load_jsonl(path: Path) -> List[Dict[str, Any]]:
    with path.open("r", encoding="utf-8") as handle:
        return [json.loads(line) for line in handle if line.strip()]


def _int_or_none(value: Any) -> Optional[int]:
    if value is None or value == "":
        return None
    return int(value)


def _markdown(summary: Dict[str, Any]) -> str:
    lines = [
        f"# Download Job Selection: {summary['name']}",
        "",
        f"- Input jobs: `{summary['input_jobs']}`",
        f"- Candidate jobs: `{summary['candidate_jobs']}`",
        f"- Selected jobs: `{summary['selected_jobs']}`",
        f"- Selected estimated bytes: `{summary['selected_estimated_bytes']}`",
        "",
        "## Vendor Summary",
        "",
        "| Vendor | Selected Jobs | Known Size Jobs | Estimated Bytes |",
        "|---|---:|---:|---:|",
    ]
    for row in summary["vendor_summary"]:
        lines.append(
            f"| {row['vendor']} | {row['selected_jobs']} | {row['known_size_jobs']} | {row['estimated_bytes']} |"
        )
    lines.append("")
    return "\n".join(lines)
