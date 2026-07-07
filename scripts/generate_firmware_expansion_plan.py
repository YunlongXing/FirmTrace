#!/usr/bin/env python3
"""Plan the next firmware scale-up from candidate metadata manifests."""

from __future__ import annotations

import argparse
import csv
import json
import math
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Dict, Iterable, List, Sequence, Tuple


def generate_firmware_expansion_plan(
    *,
    current_timeline_dir: Path,
    candidate_manifests: Sequence[str | Tuple[str, Path]],
    output_dir: Path,
    target_firmware_count: int = 10000,
    expected_success_rate: float = 0.85,
    name: str = "firmware_expansion_plan",
) -> Dict[str, Any]:
    """Rank new metadata candidates needed to reach a target analyzed scale."""

    if target_firmware_count < 0:
        raise ValueError("target-firmware-count must be non-negative")
    if expected_success_rate <= 0 or expected_success_rate > 1:
        raise ValueError("expected-success-rate must be in (0, 1]")
    if not candidate_manifests:
        raise ValueError("at least one candidate manifest is required")

    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    analyzed_ids, current_vendor_counts = _load_current_records(Path(current_timeline_dir))
    current_count = len(analyzed_ids)
    additional_analyzed_needed = max(0, target_firmware_count - current_count)
    materialization_needed = math.ceil(additional_analyzed_needed / expected_success_rate) if additional_analyzed_needed else 0

    seen_candidate_ids = set(analyzed_ids)
    candidate_rows: List[Dict[str, Any]] = []
    manifest_rows: List[Dict[str, Any]] = []
    duplicate_existing = 0
    duplicate_candidate = 0
    for label, manifest in [_parse_manifest_spec(spec) for spec in candidate_manifests]:
        rows = _load_jsonl(manifest)
        manifest_new = 0
        manifest_duplicate_existing = 0
        manifest_duplicate_candidate = 0
        for row in rows:
            record_id = _record_id(row)
            if not record_id:
                continue
            if record_id in analyzed_ids:
                duplicate_existing += 1
                manifest_duplicate_existing += 1
                continue
            if record_id in seen_candidate_ids:
                duplicate_candidate += 1
                manifest_duplicate_candidate += 1
                continue
            seen_candidate_ids.add(record_id)
            manifest_new += 1
            candidate_rows.append(
                {
                    "candidate_rank": 0,
                    "manifest_label": label,
                    "manifest_path": str(manifest),
                    "record_id": record_id,
                    "vendor": str(row.get("vendor") or "UNKNOWN"),
                    "product": str(row.get("product") or ""),
                    "model": str(row.get("model") or ""),
                    "firmware_version": str(row.get("firmware_version") or ""),
                    "release_date": str(row.get("release_date") or ""),
                    "download_url": str(row.get("download_url") or ""),
                    "file_size": row.get("file_size") or "",
                }
            )
        manifest_rows.append(
            {
                "manifest_label": label,
                "manifest_path": str(manifest),
                "input_rows": len(rows),
                "new_candidate_rows": manifest_new,
                "already_analyzed_rows": manifest_duplicate_existing,
                "duplicate_candidate_rows": manifest_duplicate_candidate,
            }
        )

    candidate_rows = _rank_candidates(candidate_rows, current_vendor_counts)
    for index, row in enumerate(candidate_rows, start=1):
        row["candidate_rank"] = index
        row["selected_for_target"] = "true" if index <= materialization_needed else "false"

    vendor_rows = _vendor_summary(candidate_rows, current_vendor_counts, materialization_needed)
    candidate_path = output_dir / "firmware_expansion_candidates.csv"
    vendor_path = output_dir / "firmware_expansion_vendor_summary.csv"
    manifest_path = output_dir / "firmware_expansion_manifest_summary.csv"
    selected_path = output_dir / "firmware_expansion_selected_records.jsonl"
    summary_path = output_dir / "firmware_expansion_plan_summary.json"
    markdown_path = output_dir / "firmware_expansion_plan.md"

    _write_csv(candidate_path, candidate_rows)
    _write_csv(vendor_path, vendor_rows)
    _write_csv(manifest_path, manifest_rows)
    _write_jsonl(selected_path, candidate_rows[:materialization_needed])
    summary = {
        "name": name,
        "current_timeline_dir": str(current_timeline_dir),
        "target_firmware_count": target_firmware_count,
        "expected_success_rate": expected_success_rate,
        "current_analyzed_firmware_count": current_count,
        "additional_analyzed_needed": additional_analyzed_needed,
        "materialization_needed": materialization_needed,
        "new_candidate_rows": len(candidate_rows),
        "already_analyzed_rows": duplicate_existing,
        "duplicate_candidate_rows": duplicate_candidate,
        "candidate_vendor_count": len({row["vendor"] for row in candidate_rows}),
        "manifest_count": len(manifest_rows),
        "outputs": {
            "candidates_csv": str(candidate_path),
            "vendor_summary_csv": str(vendor_path),
            "manifest_summary_csv": str(manifest_path),
            "selected_records_jsonl": str(selected_path),
            "summary_json": str(summary_path),
            "summary_md": str(markdown_path),
        },
    }
    _write_json(summary_path, summary)
    markdown_path.write_text(_plan_markdown(summary, vendor_rows), encoding="utf-8")
    return summary


def _load_current_records(timeline_dir: Path) -> Tuple[set[str], Counter]:
    path = timeline_dir / "timeline_releases.csv"
    if not path.exists():
        raise FileNotFoundError(f"missing timeline releases CSV: {path}")
    rows = _load_csv(path)
    ids = set()
    vendors: Counter = Counter()
    for row in rows:
        record_id = _record_id(row)
        if not record_id:
            continue
        ids.add(record_id)
        vendors[str(row.get("vendor") or "UNKNOWN")] += 1
    return ids, vendors


def _rank_candidates(rows: Sequence[Dict[str, Any]], current_vendor_counts: Counter) -> List[Dict[str, Any]]:
    candidate_vendor_counts = Counter(row["vendor"] for row in rows)
    return sorted(
        rows,
        key=lambda row: (
            current_vendor_counts[row["vendor"]],
            -candidate_vendor_counts[row["vendor"]],
            row["vendor"].casefold(),
            row["release_date"] or "9999-99-99",
            row["product"].casefold(),
            row["model"].casefold(),
            row["firmware_version"].casefold(),
        ),
    )


def _vendor_summary(rows: Sequence[Dict[str, Any]], current_vendor_counts: Counter, selected_count: int) -> List[Dict[str, Any]]:
    total = Counter(row["vendor"] for row in rows)
    selected = Counter(row["vendor"] for row in rows[:selected_count])
    vendors = sorted(set(total) | set(current_vendor_counts), key=lambda vendor: (-selected[vendor], current_vendor_counts[vendor], vendor.casefold()))
    return [
        {
            "vendor": vendor,
            "current_analyzed_firmware": current_vendor_counts[vendor],
            "new_candidate_firmware": total[vendor],
            "selected_for_target": selected[vendor],
            "projected_analyzed_firmware": current_vendor_counts[vendor] + selected[vendor],
        }
        for vendor in vendors
    ]


def _parse_manifest_spec(spec: str | Tuple[str, Path]) -> Tuple[str, Path]:
    if isinstance(spec, tuple):
        label, path = spec
        return str(label), Path(path)
    if "=" not in spec:
        path = Path(spec)
        return path.stem, path
    label, raw_path = spec.split("=", 1)
    return label.strip(), Path(raw_path)


def _load_jsonl(path: Path) -> List[Dict[str, Any]]:
    if not path.exists():
        raise FileNotFoundError(f"missing candidate manifest: {path}")
    rows = []
    with path.open("r", encoding="utf-8") as handle:
        for line in handle:
            if line.strip():
                rows.append(json.loads(line))
    return rows


def _load_csv(path: Path) -> List[Dict[str, Any]]:
    with path.open(newline="", encoding="utf-8") as handle:
        return [dict(row) for row in csv.DictReader(handle)]


def _record_id(row: Dict[str, Any]) -> str:
    return str(row.get("record_id") or row.get("firmware_id") or "")


def _write_json(path: Path, payload: Dict[str, Any]) -> None:
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def _write_jsonl(path: Path, rows: Iterable[Dict[str, Any]]) -> None:
    path.write_text("\n".join(json.dumps(row, sort_keys=True) for row in rows) + "\n", encoding="utf-8")


def _write_csv(path: Path, rows: Sequence[Dict[str, Any]]) -> None:
    fields: List[str] = []
    for row in rows:
        for key in row:
            if key not in fields:
                fields.append(key)
    with path.open("w", newline="", encoding="utf-8") as handle:
        if not fields:
            return
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)


def _plan_markdown(summary: Dict[str, Any], vendor_rows: Sequence[Dict[str, Any]]) -> str:
    lines = [
        f"# {summary['name']}",
        "",
        f"- Current analyzed firmware: {summary['current_analyzed_firmware_count']}",
        f"- Target firmware: {summary['target_firmware_count']}",
        f"- Additional analyzed needed: {summary['additional_analyzed_needed']}",
        f"- Candidate rows: {summary['new_candidate_rows']}",
        f"- Materialization jobs needed at expected success rate {summary['expected_success_rate']}: {summary['materialization_needed']}",
        "",
        "## Vendor allocation",
        "",
    ]
    for row in vendor_rows[:20]:
        lines.append(
            f"- {row['vendor']}: current {row['current_analyzed_firmware']}, "
            f"candidates {row['new_candidate_firmware']}, selected {row['selected_for_target']}"
        )
    lines.append("")
    return "\n".join(lines)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--current-timeline-dir", required=True, type=Path)
    parser.add_argument("--candidate-manifest", action="append", required=True)
    parser.add_argument("--output-dir", required=True, type=Path)
    parser.add_argument("--target-firmware-count", type=int, default=10000)
    parser.add_argument("--expected-success-rate", type=float, default=0.85)
    parser.add_argument("--name", default="firmware_expansion_plan")
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    summary = generate_firmware_expansion_plan(
        current_timeline_dir=args.current_timeline_dir,
        candidate_manifests=args.candidate_manifest,
        output_dir=args.output_dir,
        target_firmware_count=args.target_firmware_count,
        expected_success_rate=args.expected_success_rate,
        name=args.name,
    )
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
