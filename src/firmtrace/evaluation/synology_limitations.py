"""Appendix-quality extraction limitation tables for Synology DSM PAT files."""

from __future__ import annotations

import argparse
import csv
import json
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence

from firmtrace.extraction.detection import detect_filesystem


RESULT_SOURCES = (
    "scheduled_best_results.jsonl",
    "extraction_results.jsonl",
    "cheap_pass/extraction_results.jsonl",
)


def generate_synology_extraction_limitations(
    *,
    run_dirs: Sequence[str],
    output_dir: str,
    name: str = "synology_extraction_limitations",
) -> Dict[str, Any]:
    """Generate limitation tables with top-level PAT header reclassification."""

    if not run_dirs:
        raise ValueError("run_dirs must not be empty")
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)

    rows = _load_runs(run_dirs)
    enriched = [_enrich_row(row) for row in rows]
    by_class = _by_class(enriched)
    by_run = _by_run(enriched)
    examples = _examples(enriched)

    outputs = {
        "summary_json": str(out / "synology_extraction_limitation_summary.json"),
        "markdown": str(out / "synology_extraction_limitation_appendix.md"),
        "latex": str(out / "synology_extraction_limitation_appendix.tex"),
        "by_class_csv": str(out / "synology_extraction_limitation_by_class.csv"),
        "by_run_csv": str(out / "synology_extraction_limitation_by_run.csv"),
        "examples_csv": str(out / "synology_extraction_limitation_examples.csv"),
    }
    summary = {
        "name": name,
        "total_attempted": len(enriched),
        "usable_partial": sum(1 for row in enriched if row.get("extraction_status") == "PARTIAL"),
        "failed": sum(1 for row in enriched if row.get("extraction_status") == "FAILED"),
        "effective_filesystem_counts": dict(Counter(row["effective_filesystem_type"] for row in enriched)),
        "limitation_class_counts": dict(Counter(row["limitation_class"] for row in enriched)),
        "outputs": outputs,
    }

    _write_json(Path(outputs["summary_json"]), summary)
    _write_csv(Path(outputs["by_class_csv"]), by_class)
    _write_csv(Path(outputs["by_run_csv"]), by_run)
    _write_csv(Path(outputs["examples_csv"]), examples)
    Path(outputs["markdown"]).write_text(_markdown(summary, by_class), encoding="utf-8")
    Path(outputs["latex"]).write_text(_latex(by_class), encoding="utf-8")
    return summary


def _load_runs(run_dirs: Sequence[str]) -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []
    for run_dir_value in run_dirs:
        run_dir = Path(run_dir_value)
        source = _find_result_source(run_dir)
        for row in _load_jsonl(source):
            enriched = dict(row)
            enriched["run_name"] = run_dir.name
            enriched["run_dir"] = str(run_dir)
            enriched["result_source"] = str(source)
            rows.append(enriched)
    return rows


def _find_result_source(run_dir: Path) -> Path:
    for relative in RESULT_SOURCES:
        candidate = run_dir / relative
        if candidate.exists():
            return candidate
    raise FileNotFoundError(f"no extraction result JSONL found in {run_dir}")


def _load_jsonl(path: Path) -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []
    with path.open("r", encoding="utf-8") as handle:
        for line in handle:
            if line.strip():
                rows.append(json.loads(line))
    return rows


def _enrich_row(row: Dict[str, Any]) -> Dict[str, Any]:
    top_detection = ""
    magic = ""
    firmware_path = Path(str(row.get("firmware_path") or ""))
    if firmware_path.exists():
        detection = detect_filesystem(firmware_path, use_file_command=False)
        top_detection = detection.filesystem_type
        magic = detection.metadata.get("magic_prefix", "")

    effective_fs = str(row.get("filesystem_type") or "UNKNOWN")
    if row.get("extraction_status") == "FAILED" and top_detection == "SYNOLOGY_PAT":
        effective_fs = "SYNOLOGY_PAT"

    output = dict(row)
    output.update(
        {
            "top_level_detection": top_detection,
            "top_level_magic_prefix": magic,
            "effective_filesystem_type": effective_fs,
            "limitation_class": _limitation_class(output, effective_fs),
        }
    )
    return output


def _limitation_class(row: Dict[str, Any], effective_fs: str) -> str:
    status = str(row.get("extraction_status") or "")
    if status == "FULL":
        return "usable_full"
    if status == "PARTIAL":
        return "usable_partial"

    reason = str(row.get("failure_reason") or "")
    lowered = reason.casefold()
    if effective_fs == "SYNOLOGY_PAT" or "synology_pat" in lowered or "synology pat" in lowered:
        return "unsupported_synology_pat_container"
    if "different endian squashfs" in lowered or "reading a different endian squashfs" in lowered:
        return "squashfs_different_endian"
    if "can't find a valid squashfs superblock" in lowered:
        return "squashfs_false_positive_or_unsupported"
    if "no extractor handled filesystem type unknown" in lowered:
        return "unknown_no_extractor"
    if "timed out" in lowered:
        return "tool_timeout"
    if "unsquashfs" in lowered:
        return "unsquashfs_failure"
    return "other_failure"


def _by_class(rows: Iterable[Dict[str, Any]]) -> List[Dict[str, Any]]:
    rows = list(rows)
    groups: Dict[tuple[str, str, str], List[Dict[str, Any]]] = defaultdict(list)
    for row in rows:
        key = (
            row["limitation_class"],
            row["effective_filesystem_type"],
            str(row.get("extraction_status") or ""),
        )
        groups[key].append(row)

    output: List[Dict[str, Any]] = []
    total = len(rows)
    for (limitation_class, filesystem_type, status), group in sorted(
        groups.items(),
        key=lambda item: (-len(item[1]), item[0]),
    ):
        models = Counter(str(row.get("model") or "UNKNOWN") for row in group)
        versions = Counter(str(row.get("firmware_version") or "UNKNOWN") for row in group)
        output.append(
            {
                "limitation_class": limitation_class,
                "effective_filesystem_type": filesystem_type,
                "extraction_status": status,
                "count": len(group),
                "share_of_subset": round(len(group) / total, 6) if total else 0.0,
                "unique_models": len(models),
                "top_models": _top_counter(models),
                "top_versions": _top_counter(versions),
                "example_record_id": str(group[0].get("record_id") or ""),
                "example_model": str(group[0].get("model") or ""),
                "example_version": str(group[0].get("firmware_version") or ""),
                "example_download_url": str(group[0].get("download_url") or ""),
            }
        )
    return output


def _by_run(rows: Iterable[Dict[str, Any]]) -> List[Dict[str, Any]]:
    groups: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for row in rows:
        groups[str(row.get("run_name") or "UNKNOWN")].append(row)

    output: List[Dict[str, Any]] = []
    for run_name, group in sorted(groups.items()):
        statuses = Counter(str(row.get("extraction_status") or "") for row in group)
        classes = Counter(row["limitation_class"] for row in group)
        filesystems = Counter(row["effective_filesystem_type"] for row in group)
        output.append(
            {
                "run_name": run_name,
                "total": len(group),
                "partial": statuses.get("PARTIAL", 0),
                "failed": statuses.get("FAILED", 0),
                "usable_rate": round(statuses.get("PARTIAL", 0) / len(group), 6) if group else 0.0,
                "synology_pat_failures": classes.get("unsupported_synology_pat_container", 0),
                "squashfs_rows": filesystems.get("SQUASHFS", 0),
                "synology_pat_rows": filesystems.get("SYNOLOGY_PAT", 0),
            }
        )
    return output


def _examples(rows: Iterable[Dict[str, Any]]) -> List[Dict[str, Any]]:
    output: List[Dict[str, Any]] = []
    seen: set[str] = set()
    for row in sorted(rows, key=lambda item: (item["limitation_class"], str(item.get("record_id") or ""))):
        limitation_class = row["limitation_class"]
        if limitation_class in seen:
            continue
        seen.add(limitation_class)
        output.append(
            {
                "limitation_class": limitation_class,
                "effective_filesystem_type": row["effective_filesystem_type"],
                "extraction_status": row.get("extraction_status") or "",
                "record_id": row.get("record_id") or "",
                "model": row.get("model") or "",
                "firmware_version": row.get("firmware_version") or "",
                "top_level_detection": row["top_level_detection"],
                "top_level_magic_prefix": row["top_level_magic_prefix"],
                "failure_reason": row.get("failure_reason") or "",
                "download_url": row.get("download_url") or "",
            }
        )
    return output


def _top_counter(counter: Counter[str], limit: int = 8) -> str:
    return "; ".join(f"{key}:{value}" for key, value in counter.most_common(limit))


def _markdown(summary: Dict[str, Any], by_class: List[Dict[str, Any]]) -> str:
    lines = [
        "# Appendix: Synology Extraction Limitations",
        "",
        f"- Total Synology DSM release extraction attempts: `{summary['total_attempted']}`",
        f"- Usable PARTIAL extractions: `{summary['usable_partial']}`",
        f"- Failed extractions: `{summary['failed']}`",
        "",
        "| Class | Effective FS | Status | Count | Share | Unique Models | Top Versions |",
        "|---|---|---:|---:|---:|---:|---|",
    ]
    for row in by_class:
        lines.append(
            f"| {row['limitation_class']} | {row['effective_filesystem_type']} | "
            f"{row['extraction_status']} | {row['count']} | {row['share_of_subset']:.3f} | "
            f"{row['unique_models']} | {row['top_versions']} |"
        )
    lines.extend(
        [
            "",
            "`SYNOLOGY_PAT` denotes Synology DSM `.pat` files with a packed `?? ad be ef` "
            "top-level header. These firmware images are preserved and counted, but require "
            "a vendor-specific unpacker before filesystem extraction.",
            "",
        ]
    )
    return "\n".join(lines)


def _latex(by_class: List[Dict[str, Any]]) -> str:
    lines = [
        r"\begin{tabular}{llrrr}",
        r"\toprule",
        r"Class & Effective FS & Status & Count & Share \\",
        r"\midrule",
    ]
    for row in by_class:
        limitation_class = row["limitation_class"].replace("_", r"\_")
        filesystem = row["effective_filesystem_type"].replace("_", r"\_")
        lines.append(
            f"{limitation_class} & {filesystem} & {row['extraction_status']} & "
            f"{row['count']} & {row['share_of_subset']:.3f} \\\\"
        )
    lines.extend([r"\bottomrule", r"\end{tabular}", ""])
    return "\n".join(lines)


def _write_json(path: Path, payload: Dict[str, Any]) -> None:
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def _write_csv(path: Path, rows: List[Dict[str, Any]]) -> None:
    if not rows:
        path.write_text("", encoding="utf-8")
        return
    fieldnames: List[str] = []
    for row in rows:
        for key in row:
            if key not in fieldnames:
                fieldnames.append(key)
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--run-dir", action="append", dest="run_dirs", required=True)
    parser.add_argument("--output-dir", required=True)
    parser.add_argument("--name", default="synology_extraction_limitations")
    args = parser.parse_args(argv)
    summary = generate_synology_extraction_limitations(
        run_dirs=args.run_dirs,
        output_dir=args.output_dir,
        name=args.name,
    )
    print(json.dumps(summary["outputs"], sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
