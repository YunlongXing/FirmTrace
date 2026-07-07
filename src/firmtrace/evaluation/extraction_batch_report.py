"""Batch-level extraction reports for remote experiment runs."""

from __future__ import annotations

import argparse
import csv
import json
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple


RESULT_SOURCES = (
    "scheduled_best_results.jsonl",
    "extraction_results.jsonl",
    "cheap_pass/extraction_results.jsonl",
)
OFFSET_RE = re.compile(r"\boffset\s+(\d+)\b")


def generate_extraction_batch_report(
    *,
    run_dirs: Sequence[str],
    output_dir: str,
    name: str = "extraction_batch_report",
    focus_vendor: Optional[str] = None,
) -> Dict[str, Any]:
    """Aggregate one or more extraction run directories into QA reports."""

    if not run_dirs:
        raise ValueError("run_dirs must not be empty")
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)

    runs = []
    all_rows = []
    for run_dir_value in run_dirs:
        run_dir = Path(run_dir_value)
        source = _find_result_source(run_dir)
        rows = _load_jsonl(source)
        run_name = run_dir.name
        for row in rows:
            enriched = dict(row)
            enriched["run_name"] = run_name
            enriched["run_dir"] = str(run_dir)
            enriched["result_source"] = str(source)
            all_rows.append(enriched)
        runs.append(
            {
                "run_name": run_name,
                "run_dir": str(run_dir),
                "result_source": str(source),
                "rows": len(rows),
            }
        )

    summary_rows = _group_counts(all_rows, ["run_name"])
    vendor_rows = _group_counts(all_rows, ["vendor"])
    filesystem_rows = _group_counts(all_rows, ["filesystem_type"])
    vendor_filesystem_rows = _group_counts(all_rows, ["vendor", "filesystem_type"])
    nonfull_reason_rows = _nonfull_reason_rows(all_rows)
    offset_cluster_rows = _offset_cluster_rows(all_rows, focus_vendor=focus_vendor)

    outputs = {
        "summary_json": str(out / f"{name}.json"),
        "markdown": str(out / f"{name}.md"),
        "batch_summary_csv": str(out / "batch_summary.csv"),
        "by_vendor_csv": str(out / "extraction_by_vendor.csv"),
        "by_filesystem_csv": str(out / "extraction_by_filesystem.csv"),
        "by_vendor_filesystem_csv": str(out / "extraction_by_vendor_filesystem.csv"),
        "nonfull_reasons_csv": str(out / "nonfull_failure_reasons.csv"),
        "nonfull_classes_csv": str(out / "nonfull_failure_classes.csv"),
        "partial_offset_clusters_csv": str(out / "partial_offset_clusters.csv"),
    }
    report = {
        "name": name,
        "run_count": len(runs),
        "runs": runs,
        "total": _counts(all_rows),
        "focus_vendor": focus_vendor,
        "outputs": outputs,
    }

    _write_json(Path(outputs["summary_json"]), report)
    _write_csv(Path(outputs["batch_summary_csv"]), summary_rows)
    _write_csv(Path(outputs["by_vendor_csv"]), vendor_rows)
    _write_csv(Path(outputs["by_filesystem_csv"]), filesystem_rows)
    _write_csv(Path(outputs["by_vendor_filesystem_csv"]), vendor_filesystem_rows)
    _write_csv(Path(outputs["nonfull_reasons_csv"]), nonfull_reason_rows)
    _write_csv(Path(outputs["nonfull_classes_csv"]), _nonfull_class_rows(all_rows))
    _write_csv(Path(outputs["partial_offset_clusters_csv"]), offset_cluster_rows)
    Path(outputs["markdown"]).write_text(
        _markdown(report, vendor_rows, filesystem_rows, nonfull_reason_rows, offset_cluster_rows),
        encoding="utf-8",
    )
    return report


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--run-dir", action="append", dest="run_dirs", required=True)
    parser.add_argument("--output-dir", required=True)
    parser.add_argument("--name", default="extraction_batch_report")
    parser.add_argument("--focus-vendor")
    args = parser.parse_args(argv)

    report = generate_extraction_batch_report(
        run_dirs=args.run_dirs,
        output_dir=args.output_dir,
        name=args.name,
        focus_vendor=args.focus_vendor,
    )
    print(json.dumps(report["outputs"], sort_keys=True))
    return 0


def _find_result_source(run_dir: Path) -> Path:
    for relative in RESULT_SOURCES:
        candidate = run_dir / relative
        if candidate.exists():
            return candidate
    raise FileNotFoundError(f"no extraction result JSONL found in {run_dir}")


def _load_jsonl(path: Path) -> List[Dict[str, Any]]:
    rows = []
    with path.open("r", encoding="utf-8") as handle:
        for line in handle:
            if line.strip():
                rows.append(json.loads(line))
    return rows


def _counts(rows: Iterable[Dict[str, Any]]) -> Dict[str, Any]:
    rows = list(rows)
    counter = Counter(str(row.get("extraction_status") or "FAILED") for row in rows)
    total = len(rows)
    full = counter["FULL"]
    partial = counter["PARTIAL"]
    failed = counter["FAILED"]
    return {
        "total": total,
        "full": full,
        "partial": partial,
        "failed": failed,
        "full_rate": round(full / total, 6) if total else 0.0,
        "usable_rate": round((full + partial) / total, 6) if total else 0.0,
    }


def _group_counts(rows: Iterable[Dict[str, Any]], group_keys: Sequence[str]) -> List[Dict[str, Any]]:
    groups: Dict[Tuple[str, ...], List[Dict[str, Any]]] = defaultdict(list)
    for row in rows:
        key = tuple(str(row.get(group_key) or "UNKNOWN") for group_key in group_keys)
        groups[key].append(row)

    output = []
    for key, group_rows in sorted(groups.items()):
        count_row = {group_key: key[index] for index, group_key in enumerate(group_keys)}
        count_row.update(_counts(group_rows))
        output.append(count_row)
    return output


def _nonfull_reason_rows(rows: Iterable[Dict[str, Any]]) -> List[Dict[str, Any]]:
    groups: Dict[Tuple[str, str, str, str], List[Dict[str, Any]]] = defaultdict(list)
    for row in rows:
        status = str(row.get("extraction_status") or "FAILED")
        if status == "FULL":
            continue
        key = (
            str(row.get("vendor") or "UNKNOWN"),
            status,
            str(row.get("filesystem_type") or "UNKNOWN"),
            str(row.get("failure_reason") or ""),
        )
        groups[key].append(row)

    output = []
    for (vendor, status, filesystem_type, failure_reason), group_rows in sorted(
        groups.items(),
        key=lambda item: (-len(item[1]), item[0]),
    ):
        output.append(
            {
                "vendor": vendor,
                "extraction_status": status,
                "filesystem_type": filesystem_type,
                "failure_class": _failure_class(failure_reason),
                "failure_reason": failure_reason,
                "count": len(group_rows),
                "example_record_id": str(group_rows[0].get("record_id") or ""),
                "example_model": str(group_rows[0].get("model") or ""),
            }
        )
    return output


def _nonfull_class_rows(rows: Iterable[Dict[str, Any]]) -> List[Dict[str, Any]]:
    groups: Dict[Tuple[str, str, str, str], List[Dict[str, Any]]] = defaultdict(list)
    for row in rows:
        status = str(row.get("extraction_status") or "FAILED")
        if status == "FULL":
            continue
        failure_reason = str(row.get("failure_reason") or "")
        key = (
            str(row.get("vendor") or "UNKNOWN"),
            status,
            str(row.get("filesystem_type") or "UNKNOWN"),
            _failure_class(failure_reason),
        )
        groups[key].append(row)

    output = []
    for (vendor, status, filesystem_type, failure_class), group_rows in sorted(
        groups.items(),
        key=lambda item: (-len(item[1]), item[0]),
    ):
        models = Counter(str(row.get("model") or "UNKNOWN") for row in group_rows)
        output.append(
            {
                "vendor": vendor,
                "extraction_status": status,
                "filesystem_type": filesystem_type,
                "failure_class": failure_class,
                "count": len(group_rows),
                "unique_models": len(models),
                "top_models": _top_counter(models),
                "example_record_id": str(group_rows[0].get("record_id") or ""),
                "example_failure_reason": str(group_rows[0].get("failure_reason") or ""),
            }
        )
    return output


def _failure_class(failure_reason: str) -> str:
    lowered = (failure_reason or "").casefold()
    if not lowered:
        return "none"
    if "different endian squashfs" in lowered or "reading a different endian squashfs" in lowered:
        return "squashfs_different_endian"
    if "file system corruption detected" in lowered or "corrupt" in lowered:
        return "squashfs_corruption"
    if "can't find a valid squashfs superblock" in lowered:
        return "squashfs_false_positive_or_unsupported"
    if "synology_pat" in lowered or "synology pat" in lowered:
        return "unsupported_synology_pat_container"
    if "jboot" in lowered:
        return "unsupported_jboot_container"
    if "no known magic or binwalk signature" in lowered:
        return "unknown_no_magic_or_signature"
    if "no extractor handled filesystem type unknown" in lowered:
        return "unknown_no_extractor"
    if "unsquashfs unavailable" in lowered:
        return "missing_unsquashfs"
    if "timed out" in lowered:
        return "tool_timeout"
    if "binwalk unavailable" in lowered:
        return "missing_binwalk"
    if "binwalk" in lowered:
        return "binwalk_failure"
    if "unsquashfs" in lowered:
        return "unsquashfs_failure"
    return "other"


def _offset_cluster_rows(rows: Iterable[Dict[str, Any]], *, focus_vendor: Optional[str]) -> List[Dict[str, Any]]:
    groups: Dict[Tuple[str, str, str, str], List[Dict[str, Any]]] = defaultdict(list)
    for row in rows:
        status = str(row.get("extraction_status") or "FAILED")
        if status == "FULL":
            continue
        if focus_vendor and row.get("vendor") != focus_vendor:
            continue
        failure_reason = str(row.get("failure_reason") or "")
        match = OFFSET_RE.search(failure_reason)
        if not match:
            continue
        key = (
            str(row.get("vendor") or "UNKNOWN"),
            status,
            str(row.get("filesystem_type") or "UNKNOWN"),
            match.group(1),
        )
        groups[key].append(row)

    output = []
    for (vendor, status, filesystem_type, offset), group_rows in sorted(
        groups.items(),
        key=lambda item: (-len(item[1]), item[0]),
    ):
        models = Counter(str(row.get("model") or "UNKNOWN") for row in group_rows)
        products = Counter(str(row.get("product") or "UNKNOWN") for row in group_rows)
        output.append(
            {
                "vendor": vendor,
                "extraction_status": status,
                "filesystem_type": filesystem_type,
                "offset": offset,
                "count": len(group_rows),
                "unique_products": len(products),
                "unique_models": len(models),
                "top_products": _top_counter(products),
                "top_models": _top_counter(models),
                "example_record_id": str(group_rows[0].get("record_id") or ""),
                "example_failure_reason": str(group_rows[0].get("failure_reason") or ""),
            }
        )
    return output


def _top_counter(counter: Counter[str], limit: int = 5) -> str:
    return "; ".join(f"{key}:{value}" for key, value in counter.most_common(limit))


def _markdown(
    report: Dict[str, Any],
    vendor_rows: List[Dict[str, Any]],
    filesystem_rows: List[Dict[str, Any]],
    nonfull_reason_rows: List[Dict[str, Any]],
    offset_cluster_rows: List[Dict[str, Any]],
) -> str:
    total = report["total"]
    lines = [
        f"# Extraction Batch Report: {report['name']}",
        "",
        f"- Run directories: `{report['run_count']}`",
        f"- Total firmware: `{total['total']}`",
        f"- FULL: `{total['full']}`",
        f"- PARTIAL: `{total['partial']}`",
        f"- FAILED: `{total['failed']}`",
        f"- FULL rate: `{total['full_rate']}`",
        f"- Usable rate: `{total['usable_rate']}`",
        "",
        "## Vendor Summary",
        "",
        "| Vendor | Total | Full | Partial | Failed | Full Rate | Usable Rate |",
        "|---|---:|---:|---:|---:|---:|---:|",
    ]
    for row in vendor_rows:
        lines.append(
            f"| {row['vendor']} | {row['total']} | {row['full']} | {row['partial']} | "
            f"{row['failed']} | {row['full_rate']:.6f} | {row['usable_rate']:.6f} |"
        )

    lines.extend(
        [
            "",
            "## Filesystem Summary",
            "",
            "| Filesystem | Total | Full | Partial | Failed | Full Rate | Usable Rate |",
            "|---|---:|---:|---:|---:|---:|---:|",
        ]
    )
    for row in filesystem_rows:
        lines.append(
            f"| {row['filesystem_type']} | {row['total']} | {row['full']} | {row['partial']} | "
            f"{row['failed']} | {row['full_rate']:.6f} | {row['usable_rate']:.6f} |"
        )

    lines.extend(["", "## Top Non-FULL Reasons", ""])
    for row in nonfull_reason_rows[:10]:
        lines.append(
            f"- `{row['vendor']}` `{row['extraction_status']}` `{row['filesystem_type']}` "
            f"count `{row['count']}`: {row['failure_reason']}"
        )

    if offset_cluster_rows:
        lines.extend(["", "## Offset Clusters", ""])
        for row in offset_cluster_rows[:10]:
            lines.append(
                f"- `{row['vendor']}` `{row['filesystem_type']}` offset `{row['offset']}` "
                f"count `{row['count']}`, models `{row['top_models']}`"
            )

    lines.extend(["", "## Outputs", ""])
    for label, path in report["outputs"].items():
        lines.append(f"- `{label}`: `{path}`")
    lines.append("")
    return "\n".join(lines)


def _write_json(path: Path, payload: Dict[str, Any]) -> None:
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def _write_csv(path: Path, rows: List[Dict[str, Any]]) -> None:
    fieldnames = _fieldnames(rows)
    if not fieldnames:
        path.write_text("", encoding="utf-8")
        return
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)


def _fieldnames(rows: List[Dict[str, Any]]) -> List[str]:
    names: List[str] = []
    for row in rows:
        for key in row:
            if key not in names:
                names.append(key)
    return names


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
