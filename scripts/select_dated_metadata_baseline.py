#!/usr/bin/env python3
"""Select a reproducible dated firmware metadata baseline with vendor caps."""

from __future__ import annotations

import argparse
import csv
import json
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Dict, Iterable, List, Sequence


def select_dated_metadata_baseline(
    *,
    input_manifest: Path,
    output_dir: Path,
    name: str = "dated_metadata_baseline",
    target_dated_count: int = 9000,
    min_dated_count: int = 7000,
    max_dated_count: int = 10000,
    max_per_vendor: int = 2500,
) -> Dict[str, Any]:
    if min_dated_count > target_dated_count or target_dated_count > max_dated_count:
        raise ValueError("counts must satisfy min <= target <= max")
    if max_per_vendor <= 0:
        raise ValueError("max-per-vendor must be positive")

    rows = _dedupe(_load_jsonl(input_manifest))
    dated_rows = [row for row in rows if row.get("release_date")]
    by_vendor: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for row in dated_rows:
        by_vendor[str(row.get("vendor") or "UNKNOWN")].append(row)
    for vendor_rows in by_vendor.values():
        vendor_rows.sort(key=_row_sort_key)

    selected_by_id: Dict[str, Dict[str, Any]] = {}
    remaining_by_vendor: Dict[str, List[Dict[str, Any]]] = {}
    for vendor, vendor_rows in sorted(by_vendor.items()):
        cap = min(max_per_vendor, len(vendor_rows))
        picked = _even_sample(vendor_rows, cap)
        picked_ids = {_record_id(row) for row in picked}
        selected_by_id.update({_record_id(row): row for row in picked})
        remaining_by_vendor[vendor] = [row for row in vendor_rows if _record_id(row) not in picked_ids]

    if len(selected_by_id) > target_dated_count:
        _trim_to_target(selected_by_id, target_dated_count)
    elif len(selected_by_id) < min_dated_count:
        _fill_to_minimum(selected_by_id, remaining_by_vendor, min_dated_count)
    if len(selected_by_id) > max_dated_count:
        _trim_to_target(selected_by_id, max_dated_count)

    selected_rows = sorted(selected_by_id.values(), key=_row_sort_key)
    output_dir.mkdir(parents=True, exist_ok=True)
    jsonl_path = output_dir / "metadata_records.dated_selected.jsonl"
    csv_path = output_dir / "metadata_records.dated_selected.csv"
    vendor_csv = output_dir / "metadata_records.dated_selected_by_vendor.csv"
    summary_path = output_dir / "dated_metadata_selection_summary.json"
    _write_jsonl(jsonl_path, selected_rows)
    _write_csv(csv_path, selected_rows)
    vendor_rows = _vendor_summary(rows, dated_rows, selected_rows)
    _write_csv(vendor_csv, vendor_rows)
    summary = {
        "name": name,
        "input_manifest": str(input_manifest),
        "input_rows": len(rows),
        "input_dated_rows": len(dated_rows),
        "input_vendors": len({row.get("vendor") for row in rows if row.get("vendor")}),
        "input_dated_vendors": len(by_vendor),
        "selected_rows": len(selected_rows),
        "selected_dated_rows": sum(1 for row in selected_rows if row.get("release_date")),
        "selected_vendors": len({row.get("vendor") for row in selected_rows if row.get("vendor")}),
        "target_dated_count": target_dated_count,
        "min_dated_count": min_dated_count,
        "max_dated_count": max_dated_count,
        "max_per_vendor": max_per_vendor,
        "outputs": {
            "jsonl": str(jsonl_path),
            "csv": str(csv_path),
            "vendor_summary_csv": str(vendor_csv),
            "summary_json": str(summary_path),
        },
    }
    summary_path.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return summary


def _dedupe(rows: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
    merged: Dict[str, Dict[str, Any]] = {}
    for row in rows:
        record_id = _record_id(row)
        if not record_id:
            continue
        current = merged.get(record_id)
        if current is None:
            merged[record_id] = dict(row)
            continue
        for key, value in row.items():
            if value not in (None, "", [], {}) and current.get(key) in (None, "", [], {}):
                current[key] = value
    return list(merged.values())


def _even_sample(rows: Sequence[Dict[str, Any]], count: int) -> List[Dict[str, Any]]:
    if count >= len(rows):
        return list(rows)
    if count <= 0:
        return []
    if count == 1:
        return [rows[0]]
    last = len(rows) - 1
    indices = sorted({round(index * last / (count - 1)) for index in range(count)})
    cursor = 0
    while len(indices) < count:
        if cursor not in indices:
            indices.append(cursor)
        cursor += 1
    return [rows[index] for index in sorted(indices[:count])]


def _trim_to_target(selected_by_id: Dict[str, Dict[str, Any]], target: int) -> None:
    while len(selected_by_id) > target:
        counts = Counter(str(row.get("vendor") or "UNKNOWN") for row in selected_by_id.values())
        vendor = max(counts, key=lambda item: (counts[item], item))
        candidates = [row for row in selected_by_id.values() if str(row.get("vendor") or "UNKNOWN") == vendor]
        candidates.sort(key=_row_sort_key, reverse=True)
        if counts[vendor] <= 1:
            break
        selected_by_id.pop(_record_id(candidates[0]), None)


def _fill_to_minimum(
    selected_by_id: Dict[str, Dict[str, Any]],
    remaining_by_vendor: Dict[str, List[Dict[str, Any]]],
    minimum: int,
) -> None:
    vendor_order = sorted(remaining_by_vendor)
    while len(selected_by_id) < minimum:
        added = False
        for vendor in vendor_order:
            rows = remaining_by_vendor[vendor]
            if not rows:
                continue
            row = rows.pop(0)
            selected_by_id[_record_id(row)] = row
            added = True
            if len(selected_by_id) >= minimum:
                break
        if not added:
            break


def _vendor_summary(
    rows: Sequence[Dict[str, Any]],
    dated_rows: Sequence[Dict[str, Any]],
    selected_rows: Sequence[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    total = Counter(str(row.get("vendor") or "UNKNOWN") for row in rows)
    dated = Counter(str(row.get("vendor") or "UNKNOWN") for row in dated_rows)
    selected = Counter(str(row.get("vendor") or "UNKNOWN") for row in selected_rows)
    vendors = sorted(set(total) | set(dated) | set(selected), key=lambda value: (-selected[value], value.casefold()))
    return [
        {
            "vendor": vendor,
            "input_rows": total[vendor],
            "input_dated_rows": dated[vendor],
            "selected_dated_rows": selected[vendor],
        }
        for vendor in vendors
    ]


def _row_sort_key(row: Dict[str, Any]) -> tuple[str, str, str, str, str, str]:
    return (
        str(row.get("vendor") or ""),
        str(row.get("release_date") or ""),
        str(row.get("product") or ""),
        str(row.get("model") or ""),
        str(row.get("firmware_version") or ""),
        _record_id(row),
    )


def _record_id(row: Dict[str, Any]) -> str:
    return str(row.get("record_id") or row.get("firmware_id") or row.get("download_url") or "")


def _load_jsonl(path: Path) -> List[Dict[str, Any]]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def _write_jsonl(path: Path, rows: Iterable[Dict[str, Any]]) -> None:
    materialized = list(rows)
    path.write_text("\n".join(json.dumps(row, sort_keys=True) for row in materialized) + ("\n" if materialized else ""), encoding="utf-8")


def _write_csv(path: Path, rows: Sequence[Dict[str, Any]]) -> None:
    fields: List[str] = []
    for row in rows:
        for key in row:
            if key not in fields:
                fields.append(key)
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields)
        if fields:
            writer.writeheader()
            writer.writerows(rows)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input-manifest", required=True, type=Path)
    parser.add_argument("--output-dir", required=True, type=Path)
    parser.add_argument("--name", default="dated_metadata_baseline")
    parser.add_argument("--target-dated-count", type=int, default=9000)
    parser.add_argument("--min-dated-count", type=int, default=7000)
    parser.add_argument("--max-dated-count", type=int, default=10000)
    parser.add_argument("--max-per-vendor", type=int, default=2500)
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    summary = select_dated_metadata_baseline(
        input_manifest=args.input_manifest,
        output_dir=args.output_dir,
        name=args.name,
        target_dated_count=args.target_dated_count,
        min_dated_count=args.min_dated_count,
        max_dated_count=args.max_dated_count,
        max_per_vendor=args.max_per_vendor,
    )
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
