"""Two-stage extraction scheduler for large firmware batches."""

from __future__ import annotations

import csv
import json
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence

from firmtrace.collection.records import utc_now_iso
from firmtrace.extraction.manifest_runner import run_extraction_manifest
from firmtrace.extraction.records import EXTRACTION_FAILED, EXTRACTION_FULL, EXTRACTION_PARTIAL
from firmtrace.extraction.stats import success_rate


SCHEDULER_STRATEGIES = {"cheap-then-binwalk"}
RESULT_RANK = {EXTRACTION_FAILED: 0, EXTRACTION_PARTIAL: 1, EXTRACTION_FULL: 2}


def run_scheduled_extraction_manifest(
    *,
    manifest_path: str,
    output_dir: str,
    extraction_root: str,
    name: str = "scheduled_extraction_run",
    vendor: Optional[str] = None,
    record_ids: Optional[Sequence[str]] = None,
    limit: Optional[int] = None,
    sample_strategy: str = "first",
    escalation_vendors: Optional[Sequence[str]] = None,
    escalation_limit: Optional[int] = None,
    escalation_sample_strategy: str = "round-robin",
    strategy: str = "cheap-then-binwalk",
    max_depth: int = 4,
    cheap_timeout: int = 300,
    binwalk_timeout: int = 900,
    db_path: Optional[str] = None,
    store: bool = False,
) -> Dict[str, Any]:
    """Run a cheap pass, escalate selected failures to binwalk, and merge best results."""

    if strategy not in SCHEDULER_STRATEGIES:
        raise ValueError(f"strategy must be one of: {sorted(SCHEDULER_STRATEGIES)}")
    if escalation_limit is not None and escalation_limit < 0:
        raise ValueError("escalation_limit must be non-negative")

    out = Path(output_dir)
    root = Path(extraction_root)
    out.mkdir(parents=True, exist_ok=True)
    root.mkdir(parents=True, exist_ok=True)

    started_at = utc_now_iso()
    cheap_report = run_extraction_manifest(
        manifest_path=manifest_path,
        output_dir=str(out / "cheap_pass"),
        extraction_root=str(root / "cheap_pass"),
        name=f"{name}_cheap_pass",
        vendor=vendor,
        record_ids=record_ids,
        limit=limit,
        sample_strategy=sample_strategy,
        run_binwalk=False,
        max_depth=max_depth,
        binwalk_timeout=cheap_timeout,
        db_path=db_path,
        store=store,
    )
    cheap_rows = _load_jsonl(Path(cheap_report["outputs"]["results_jsonl"]))
    candidates = _select_escalation_candidates(
        cheap_rows,
        escalation_vendors=set(escalation_vendors or []),
        limit=escalation_limit,
        sample_strategy=escalation_sample_strategy,
    )

    escalation_report: Optional[Dict[str, Any]] = None
    escalation_rows: List[Dict[str, Any]] = []
    if candidates:
        escalation_report = run_extraction_manifest(
            manifest_path=manifest_path,
            output_dir=str(out / "binwalk_escalation"),
            extraction_root=str(root / "binwalk_escalation"),
            name=f"{name}_binwalk_escalation",
            vendor=vendor,
            record_ids=[row["record_id"] for row in candidates],
            limit=None,
            sample_strategy=escalation_sample_strategy,
            run_binwalk=True,
            max_depth=max_depth,
            binwalk_timeout=binwalk_timeout,
            db_path=db_path,
            store=store,
        )
        escalation_rows = _load_jsonl(Path(escalation_report["outputs"]["results_jsonl"]))

    best_rows = _merge_best_results(cheap_rows, escalation_rows)
    finished_at = utc_now_iso()
    outputs = {
        "summary_json": str(out / "scheduled_extraction_summary.json"),
        "best_results_jsonl": str(out / "scheduled_best_results.jsonl"),
        "best_results_csv": str(out / "scheduled_best_results.csv"),
        "escalation_candidates_jsonl": str(out / "escalation_candidates.jsonl"),
        "escalation_candidates_csv": str(out / "escalation_candidates.csv"),
        "vendor_success_csv": str(out / "scheduled_success_by_vendor.csv"),
        "filesystem_success_csv": str(out / "scheduled_success_by_filesystem.csv"),
        "markdown": str(out / "scheduled_extraction.md"),
        "cheap_pass_dir": str(out / "cheap_pass"),
        "binwalk_escalation_dir": str(out / "binwalk_escalation"),
    }
    vendor_success = success_rate(best_rows, "vendor")
    filesystem_success = success_rate(best_rows, "filesystem_type")
    report = {
        "name": name,
        "strategy": strategy,
        "generated_at": finished_at,
        "started_at": started_at,
        "finished_at": finished_at,
        "manifest_path": str(Path(manifest_path)),
        "output_dir": str(out),
        "extraction_root": str(root),
        "filters": {
            "vendor": vendor,
            "record_ids": list(record_ids or []),
            "limit": limit,
            "sample_strategy": sample_strategy,
        },
        "escalation": {
            "vendors": list(escalation_vendors or []),
            "limit": escalation_limit,
            "sample_strategy": escalation_sample_strategy,
            "candidate_rows": len(candidates),
            "attempted_rows": len(escalation_rows),
            "selection_policy": "FAILED or filesystem UNKNOWN or vendor in escalation_vendors",
        },
        "execution": {
            "cheap_run_binwalk": False,
            "binwalk_escalation_run_binwalk": True,
            "max_depth": max_depth,
            "cheap_timeout": cheap_timeout,
            "binwalk_timeout": binwalk_timeout,
            "store": store,
            "db_path": db_path,
        },
        "cheap_pass": _counts(cheap_rows),
        "binwalk_escalation": _counts(escalation_rows),
        "best": _counts(best_rows),
        "best_success_rate": _success_rate(best_rows),
        "improved_rows": sum(1 for row in best_rows if row.get("selected_stage") == "binwalk_escalation"),
        "cheap_pass_outputs": cheap_report["outputs"],
        "binwalk_escalation_outputs": escalation_report["outputs"] if escalation_report else {},
        "vendor_success": vendor_success,
        "filesystem_success": filesystem_success,
        "outputs": outputs,
    }

    _write_json(Path(outputs["summary_json"]), report)
    _write_jsonl(Path(outputs["best_results_jsonl"]), best_rows)
    _write_jsonl(Path(outputs["escalation_candidates_jsonl"]), candidates)
    _write_csv(Path(outputs["best_results_csv"]), [_csv_safe(row) for row in best_rows])
    _write_csv(Path(outputs["escalation_candidates_csv"]), [_csv_safe(row) for row in candidates])
    _write_csv(Path(outputs["vendor_success_csv"]), vendor_success)
    _write_csv(Path(outputs["filesystem_success_csv"]), filesystem_success)
    Path(outputs["markdown"]).write_text(_markdown(report), encoding="utf-8")
    return report


def _select_escalation_candidates(
    rows: List[Dict[str, Any]],
    *,
    escalation_vendors: set[str],
    limit: Optional[int],
    sample_strategy: str,
) -> List[Dict[str, Any]]:
    candidates = []
    for row in rows:
        reasons = []
        if row.get("extraction_status") == EXTRACTION_FAILED:
            reasons.append("failed")
        if row.get("filesystem_type") == "UNKNOWN":
            reasons.append("unknown_filesystem")
        if row.get("vendor") in escalation_vendors:
            reasons.append("priority_vendor")
        if reasons:
            candidate = dict(row)
            candidate["escalation_reasons"] = reasons
            candidate["escalation_reason"] = ",".join(reasons)
            candidates.append(candidate)
    if sample_strategy == "round-robin":
        candidates = _round_robin_by_vendor(candidates)
    elif sample_strategy != "first":
        raise ValueError("escalation_sample_strategy must be one of: first, round-robin")
    if limit is not None:
        return candidates[:limit]
    return candidates


def _merge_best_results(
    cheap_rows: List[Dict[str, Any]],
    escalation_rows: List[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    escalation_by_record = {row.get("record_id"): row for row in escalation_rows}
    best = []
    for cheap in cheap_rows:
        record_id = cheap.get("record_id")
        escalation = escalation_by_record.get(record_id)
        selected = _best_row(cheap, escalation)
        row = dict(selected)
        row["cheap_extraction_status"] = cheap.get("extraction_status")
        row["cheap_filesystem_type"] = cheap.get("filesystem_type")
        row["cheap_failure_reason"] = cheap.get("failure_reason")
        row["binwalk_extraction_status"] = escalation.get("extraction_status") if escalation else ""
        row["binwalk_filesystem_type"] = escalation.get("filesystem_type") if escalation else ""
        row["binwalk_failure_reason"] = escalation.get("failure_reason") if escalation else ""
        row["selected_stage"] = "binwalk_escalation" if selected is escalation else "cheap_pass"
        best.append(row)
    return best


def _best_row(cheap: Dict[str, Any], escalation: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    if escalation is None:
        return cheap
    cheap_rank = RESULT_RANK.get(str(cheap.get("extraction_status")), 0)
    escalation_rank = RESULT_RANK.get(str(escalation.get("extraction_status")), 0)
    if escalation_rank > cheap_rank:
        return escalation
    if escalation_rank < cheap_rank:
        return cheap
    cheap_fs = str(cheap.get("filesystem_type") or "UNKNOWN")
    escalation_fs = str(escalation.get("filesystem_type") or "UNKNOWN")
    if cheap_fs == "UNKNOWN" and escalation_fs != "UNKNOWN":
        return escalation
    if escalation.get("binwalk_used") and not cheap.get("binwalk_used") and escalation_fs != "UNKNOWN":
        return escalation
    return cheap


def _counts(rows: List[Dict[str, Any]]) -> Dict[str, int]:
    return {
        "attempted": len(rows),
        "full": sum(1 for row in rows if row.get("extraction_status") == EXTRACTION_FULL),
        "partial": sum(1 for row in rows if row.get("extraction_status") == EXTRACTION_PARTIAL),
        "failed": sum(1 for row in rows if row.get("extraction_status") == EXTRACTION_FAILED),
    }


def _success_rate(rows: List[Dict[str, Any]]) -> float:
    if not rows:
        return 0.0
    successes = sum(1 for row in rows if row.get("extraction_status") in {EXTRACTION_FULL, EXTRACTION_PARTIAL})
    return round(successes / len(rows), 6)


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


def _markdown(report: Dict[str, Any]) -> str:
    lines = [
        f"# Scheduled Extraction Run: {report['name']}",
        "",
        f"- Strategy: `{report['strategy']}`",
        f"- Started at: `{report['started_at']}`",
        f"- Finished at: `{report['finished_at']}`",
        f"- Cheap pass attempted: `{report['cheap_pass']['attempted']}`",
        f"- Escalation candidates: `{report['escalation']['candidate_rows']}`",
        f"- Binwalk escalation attempted: `{report['binwalk_escalation']['attempted']}`",
        f"- Best FULL: `{report['best']['full']}`",
        f"- Best PARTIAL: `{report['best']['partial']}`",
        f"- Best FAILED: `{report['best']['failed']}`",
        f"- Best success rate: `{report['best_success_rate']}`",
        f"- Rows improved by escalation: `{report['improved_rows']}`",
        "",
        "## Best Vendor Success",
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


def _write_csv(path: Path, rows: List[Dict[str, Any]]) -> None:
    names = _fieldnames(rows)
    if not names:
        path.write_text("", encoding="utf-8")
        return
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=names, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)


def _fieldnames(rows: List[Dict[str, Any]]) -> List[str]:
    names: List[str] = []
    for row in rows:
        for key in row:
            if key not in names:
                names.append(key)
    return names


def _csv_safe(row: Dict[str, Any]) -> Dict[str, Any]:
    output = dict(row)
    for key, value in list(output.items()):
        if isinstance(value, (dict, list)):
            output[key] = json.dumps(value, sort_keys=True)
    return output
