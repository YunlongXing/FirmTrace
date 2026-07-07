"""Build Phase 3 component identification input manifests."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence

from firmtrace.collection.download_runs import write_csv, write_json, write_jsonl
from firmtrace.collection.records import utc_now_iso


DEFAULT_INCLUDE_STATUSES = ("FULL", "PARTIAL")


def generate_component_identification_manifest(
    *,
    run_dirs: Sequence[str],
    archive_extracted_root: str,
    output_dir: str,
    name: str = "component_identification_manifest",
    include_statuses: Optional[Sequence[str]] = None,
    full_per_vendor: Optional[int] = None,
    partial_per_vendor: Optional[int] = None,
    extra_vendors: Optional[Sequence[str]] = None,
    extra_full_per_vendor: int = 0,
    extra_partial_per_vendor: int = 0,
    max_records: Optional[int] = None,
    require_source_exists: bool = False,
) -> Dict[str, Any]:
    """Generate a deterministic manifest of extracted trees for Phase 3.

    ``run_dirs`` point at Phase 2 extraction run artifact directories. Each
    directory is expected to contain ``scheduled_best_results.jsonl`` or an
    equivalent extraction results file. ``archive_extracted_root`` is the root
    that contains archived extracted trees, for example
    ``.../metadata_baseline_v2_20260602/extracted``.
    """

    _validate_non_negative("full_per_vendor", full_per_vendor)
    _validate_non_negative("partial_per_vendor", partial_per_vendor)
    _validate_non_negative("extra_full_per_vendor", extra_full_per_vendor)
    _validate_non_negative("extra_partial_per_vendor", extra_partial_per_vendor)
    _validate_non_negative("max_records", max_records)

    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    statuses = tuple(include_statuses or DEFAULT_INCLUDE_STATUSES)
    archive_root = Path(archive_extracted_root)

    candidates, runs = _load_candidates(run_dirs, archive_root, statuses)
    if require_source_exists:
        candidates = [row for row in candidates if row["source_exists_at_manifest_time"]]

    selected = _select_candidates(
        candidates,
        full_per_vendor=full_per_vendor,
        partial_per_vendor=partial_per_vendor,
        extra_vendors=extra_vendors or [],
        extra_full_per_vendor=extra_full_per_vendor,
        extra_partial_per_vendor=extra_partial_per_vendor,
        max_records=max_records,
    )
    for index, row in enumerate(selected, start=1):
        row["manifest_index"] = index

    outputs = {
        "manifest_jsonl": str(out / "component_manifest.jsonl"),
        "manifest_csv": str(out / "component_manifest.csv"),
        "summary_json": str(out / "component_manifest_summary.json"),
        "summary_markdown": str(out / "component_manifest_summary.md"),
    }
    summary = {
        "name": name,
        "generated_at": utc_now_iso(),
        "archive_extracted_root": str(archive_root),
        "output_dir": str(out),
        "include_statuses": list(statuses),
        "sampling": {
            "full_per_vendor": full_per_vendor,
            "partial_per_vendor": partial_per_vendor,
            "extra_vendors": list(extra_vendors or []),
            "extra_full_per_vendor": extra_full_per_vendor,
            "extra_partial_per_vendor": extra_partial_per_vendor,
            "max_records": max_records,
            "require_source_exists": require_source_exists,
        },
        "run_count": len(runs),
        "candidate_rows": len(candidates),
        "selected_rows": len(selected),
        "selected_with_existing_source": sum(1 for row in selected if row["source_exists_at_manifest_time"]),
        "runs": runs,
        "status_counts": _counts_by(selected, "extraction_status"),
        "vendor_counts": _counts_by(selected, "vendor"),
        "filesystem_counts": _counts_by(selected, "filesystem_type"),
        "outputs": outputs,
    }

    write_jsonl(Path(outputs["manifest_jsonl"]), selected)
    write_csv(Path(outputs["manifest_csv"]), [_csv_safe(row) for row in selected], _fieldnames(selected))
    write_json(Path(outputs["summary_json"]), summary)
    Path(outputs["summary_markdown"]).write_text(_markdown(summary), encoding="utf-8")
    return summary


def _load_candidates(
    run_dirs: Sequence[str],
    archive_root: Path,
    include_statuses: Sequence[str],
) -> tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    include = {status.upper() for status in include_statuses}
    candidates: List[Dict[str, Any]] = []
    runs: List[Dict[str, Any]] = []
    global_index = 0
    for run_dir in run_dirs:
        run_path = Path(run_dir)
        result_path = _result_source(run_path)
        summary = _load_summary(run_path)
        extraction_root = str(summary.get("extraction_root") or "")
        archive_prefix = (
            _archive_prefix_from_extraction_root(extraction_root)
            or _archive_prefix_from_run_dir(run_path)
            or run_path.name
        )
        rows = _load_jsonl(result_path)
        eligible = 0
        for row_index, row in enumerate(rows, start=1):
            status = str(row.get("extraction_status") or "").upper()
            if status not in include:
                continue
            output_dir_value = row.get("output_dir")
            if not output_dir_value:
                continue
            source_relative = _source_relative_path(Path(output_dir_value), extraction_root)
            if not source_relative:
                continue
            global_index += 1
            eligible += 1
            archive_relative = f"{archive_prefix}/{source_relative}".strip("/")
            source_root = archive_root / archive_relative
            candidates.append(
                {
                    "manifest_index": global_index,
                    "run_name": run_path.name,
                    "run_dir": str(run_path),
                    "run_row_index": row_index,
                    "result_source": str(result_path),
                    "archive_prefix": archive_prefix,
                    "archive_relative_path": archive_relative,
                    "source_relative_path": source_relative,
                    "source_root": str(source_root),
                    "source_exists_at_manifest_time": source_root.exists(),
                    "record_id": str(row.get("record_id") or Path(output_dir_value).name),
                    "extraction_id": str(row.get("extraction_id") or ""),
                    "job_id": row.get("job_id") or "",
                    "vendor": row.get("vendor") or "UNKNOWN",
                    "product": row.get("product") or "",
                    "model": row.get("model") or "",
                    "firmware_version": row.get("firmware_version") or "",
                    "release_date": row.get("release_date") or "",
                    "download_url": row.get("download_url") or "",
                    "firmware_path": row.get("firmware_path") or "",
                    "firmware_sha256": row.get("firmware_sha256") or "",
                    "extraction_status": status,
                    "failure_reason": row.get("failure_reason") or "",
                    "filesystem_type": row.get("filesystem_type") or "UNKNOWN",
                    "number_of_files": _int_or_zero(row.get("number_of_files")),
                    "extracted_size": _int_or_zero(row.get("extracted_size")),
                }
            )
        runs.append(
            {
                "run_dir": str(run_path),
                "run_name": run_path.name,
                "result_source": str(result_path),
                "extraction_root": extraction_root,
                "archive_prefix": archive_prefix,
                "input_rows": len(rows),
                "eligible_rows": eligible,
            }
        )
    return candidates, runs


def _select_candidates(
    candidates: List[Dict[str, Any]],
    *,
    full_per_vendor: Optional[int],
    partial_per_vendor: Optional[int],
    extra_vendors: Sequence[str],
    extra_full_per_vendor: int,
    extra_partial_per_vendor: int,
    max_records: Optional[int],
) -> List[Dict[str, Any]]:
    sampling_requested = any(
        value is not None
        for value in (
            full_per_vendor,
            partial_per_vendor,
            max_records,
        )
    ) or extra_full_per_vendor > 0 or extra_partial_per_vendor > 0

    if not sampling_requested:
        selected = list(candidates)
    else:
        full_limit = full_per_vendor or 0
        partial_limit = partial_per_vendor or 0
        extra_vendor_keys = {vendor.casefold() for vendor in extra_vendors}
        selected = []
        selected_keys = set()
        for vendor in sorted({str(row.get("vendor") or "UNKNOWN") for row in candidates}):
            vendor_rows = [row for row in candidates if str(row.get("vendor") or "UNKNOWN") == vendor]
            extra_full = extra_full_per_vendor if vendor.casefold() in extra_vendor_keys else 0
            extra_partial = extra_partial_per_vendor if vendor.casefold() in extra_vendor_keys else 0
            for row in _take_by_status(vendor_rows, "FULL", full_limit + extra_full):
                selected.append(row)
                selected_keys.add(_row_key(row))
            for row in _take_by_status(vendor_rows, "PARTIAL", partial_limit + extra_partial):
                key = _row_key(row)
                if key not in selected_keys:
                    selected.append(row)
                    selected_keys.add(key)
        selected = _round_robin_by_vendor(selected)

    if max_records is not None:
        selected = selected[:max_records]
    return [dict(row) for row in selected]


def _take_by_status(rows: List[Dict[str, Any]], status: str, limit: int) -> List[Dict[str, Any]]:
    if limit <= 0:
        return []
    return [row for row in rows if row["extraction_status"] == status][:limit]


def _round_robin_by_vendor(rows: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    by_vendor: Dict[str, List[Dict[str, Any]]] = {}
    for row in rows:
        by_vendor.setdefault(str(row.get("vendor") or "UNKNOWN"), []).append(row)
    ordered: List[Dict[str, Any]] = []
    vendors = sorted(by_vendor)
    while any(by_vendor.values()):
        for vendor in vendors:
            if by_vendor[vendor]:
                ordered.append(by_vendor[vendor].pop(0))
    return ordered


def _result_source(run_dir: Path) -> Path:
    for relative in (
        "scheduled_best_results.jsonl",
        "extraction_results.jsonl",
        "cheap_pass/extraction_results.jsonl",
    ):
        path = run_dir / relative
        if path.exists():
            return path
    return run_dir / "scheduled_best_results.jsonl"


def _load_jsonl(path: Path) -> List[Dict[str, Any]]:
    if not path.exists():
        return []
    rows = []
    with path.open("r", encoding="utf-8") as handle:
        for line in handle:
            if line.strip():
                rows.append(json.loads(line))
    return rows


def _load_summary(run_dir: Path) -> Dict[str, Any]:
    for name in ("scheduled_extraction_summary.json", "extraction_manifest_run_summary.json"):
        path = run_dir / name
        if path.exists():
            return json.loads(path.read_text(encoding="utf-8"))
    return {}


def _source_relative_path(output_dir: Path, extraction_root: str) -> str:
    root = Path(extraction_root) if extraction_root else None
    try:
        if root:
            return output_dir.relative_to(root).as_posix().rstrip("/")
    except ValueError:
        pass
    return output_dir.name.rstrip("/")


def _archive_prefix_from_extraction_root(extraction_root: str) -> Optional[str]:
    if not extraction_root:
        return None
    parts = Path(extraction_root).parts
    for index, part in enumerate(parts):
        if part.startswith("metadata_baseline"):
            suffix = parts[index + 1 :]
            if suffix:
                return Path(*suffix).as_posix()
    archive_marker_index = next(
        (
            index
            for index, part in enumerate(parts)
            if part == "extracted" or part.endswith("_extracted")
        ),
        None,
    )
    if archive_marker_index is not None:
        index = archive_marker_index
        suffix = parts[index + 1 :]
        if suffix and suffix[0].startswith("metadata_baseline"):
            suffix = suffix[1:]
        if suffix:
            return Path(*suffix).as_posix()
    return None


def _archive_prefix_from_run_dir(run_dir: Path) -> Optional[str]:
    parts = run_dir.parts
    if "extraction_runs" not in parts:
        return None
    index = parts.index("extraction_runs")
    suffix = parts[index + 1 :]
    if not suffix:
        return None
    return Path(*suffix).as_posix()


def _counts_by(rows: Iterable[Dict[str, Any]], key: str) -> Dict[str, int]:
    counts: Dict[str, int] = {}
    for row in rows:
        value = str(row.get(key) or "UNKNOWN")
        counts[value] = counts.get(value, 0) + 1
    return dict(sorted(counts.items()))


def _fieldnames(rows: List[Dict[str, Any]]) -> List[str]:
    fields: List[str] = []
    for row in rows:
        for key in row:
            if key not in fields:
                fields.append(key)
    return fields


def _csv_safe(row: Dict[str, Any]) -> Dict[str, Any]:
    output = dict(row)
    for key, value in list(output.items()):
        if isinstance(value, (dict, list)):
            output[key] = json.dumps(value, sort_keys=True)
    return output


def _row_key(row: Dict[str, Any]) -> tuple[str, str]:
    return str(row.get("run_dir") or ""), str(row.get("record_id") or "")


def _int_or_zero(value: Any) -> int:
    if value in (None, ""):
        return 0
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0


def _validate_non_negative(name: str, value: Optional[int]) -> None:
    if value is not None and value < 0:
        raise ValueError(f"{name} must be non-negative")


def _markdown(summary: Dict[str, Any]) -> str:
    lines = [
        f"# Component Identification Manifest: {summary['name']}",
        "",
        f"- Generated at: `{summary['generated_at']}`",
        f"- Archive extracted root: `{summary['archive_extracted_root']}`",
        f"- Runs: `{summary['run_count']}`",
        f"- Candidate rows: `{summary['candidate_rows']}`",
        f"- Selected rows: `{summary['selected_rows']}`",
        f"- Existing sources at manifest time: `{summary['selected_with_existing_source']}`",
        "",
        "## Vendor Sample",
        "",
        "| Vendor | Records |",
        "|---|---:|",
    ]
    for vendor, count in summary["vendor_counts"].items():
        lines.append(f"| {vendor} | {count} |")
    lines.extend(["", "## Status Sample", "", "| Status | Records |", "|---|---:|"])
    for status, count in summary["status_counts"].items():
        lines.append(f"| {status} | {count} |")
    lines.extend(["", "## Outputs", ""])
    for label, path in summary["outputs"].items():
        lines.append(f"- `{label}`: `{path}`")
    lines.append("")
    return "\n".join(lines)
