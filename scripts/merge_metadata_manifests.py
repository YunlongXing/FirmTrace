#!/usr/bin/env python3
"""Merge firmware metadata manifests while preserving provenance fields."""

from __future__ import annotations

import argparse
import csv
import json
from pathlib import Path
from typing import Any, Dict, List, Sequence


def merge_metadata_manifests(
    *,
    manifests: Sequence[Path],
    output_dir: Path,
    name: str = "metadata_manifest_merge",
) -> Dict[str, Any]:
    if not manifests:
        raise ValueError("at least one manifest is required")
    output_dir = Path(output_dir)
    merged: Dict[str, Dict[str, Any]] = {}
    input_counts = []
    for manifest in manifests:
        rows = _load_jsonl(Path(manifest))
        input_counts.append({"manifest": str(manifest), "rows": len(rows)})
        for row in rows:
            record_id = str(row.get("record_id") or "")
            if not record_id:
                continue
            current = merged.get(record_id)
            merged[record_id] = _merge_row(current, row) if current else dict(row)

    merged_rows = sorted(
        merged.values(),
        key=lambda row: (
            str(row.get("vendor") or ""),
            str(row.get("product") or ""),
            str(row.get("model") or ""),
            str(row.get("release_date") or "9999-99-99"),
            str(row.get("firmware_version") or ""),
            str(row.get("record_id") or ""),
        ),
    )
    output_dir.mkdir(parents=True, exist_ok=True)
    jsonl_path = output_dir / "metadata_records.merged.jsonl"
    csv_path = output_dir / "metadata_records.merged.csv"
    summary_path = output_dir / "metadata_manifest_merge_summary.json"
    _write_jsonl(jsonl_path, merged_rows)
    _write_csv(csv_path, merged_rows)
    summary = {
        "name": name,
        "output_dir": str(output_dir),
        "inputs": input_counts,
        "input_rows": sum(item["rows"] for item in input_counts),
        "merged_rows": len(merged_rows),
        "duplicate_rows": sum(item["rows"] for item in input_counts) - len(merged_rows),
        "release_date_rows": sum(1 for row in merged_rows if row.get("release_date")),
        "vendors": sorted({str(row.get("vendor") or "") for row in merged_rows if row.get("vendor")}),
        "outputs": {
            "jsonl": str(jsonl_path),
            "csv": str(csv_path),
            "summary_json": str(summary_path),
        },
    }
    summary_path.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return summary


def _merge_row(current: Dict[str, Any], incoming: Dict[str, Any]) -> Dict[str, Any]:
    merged = dict(current)
    for key, value in incoming.items():
        if _has_value(value):
            if not _has_value(merged.get(key)) or key in _PROVENANCE_FIELDS:
                merged[key] = value
        elif key not in merged:
            merged[key] = value
    return merged


_PROVENANCE_FIELDS = {
    "original_release_date",
    "date_source",
    "date_confidence",
    "date_evidence",
    "date_candidates_json",
}


def _has_value(value: Any) -> bool:
    return value not in (None, "", [], {})


def _load_jsonl(path: Path) -> List[Dict[str, Any]]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def _write_jsonl(path: Path, rows: Sequence[Dict[str, Any]]) -> None:
    path.write_text("\n".join(json.dumps(row, sort_keys=True) for row in rows) + ("\n" if rows else ""), encoding="utf-8")


def _write_csv(path: Path, rows: Sequence[Dict[str, Any]]) -> None:
    fields: List[str] = []
    for row in rows:
        for key in row:
            if key not in fields:
                fields.append(key)
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", action="append", required=True, type=Path)
    parser.add_argument("--output-dir", required=True, type=Path)
    parser.add_argument("--name", default="metadata_manifest_merge")
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    summary = merge_metadata_manifests(
        manifests=args.manifest,
        output_dir=args.output_dir,
        name=args.name,
    )
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
