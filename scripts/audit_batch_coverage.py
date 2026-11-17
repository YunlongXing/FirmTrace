#!/usr/bin/env python3
"""Audit vendor-level selection and date coverage in a firmware batch."""

from __future__ import annotations

import argparse
from collections import defaultdict
import csv
import json
from pathlib import Path

OFFICIAL_DATE_SOURCES = {
    "synology_dsm_release_note_api",
    "mikrotik_official_changelog",
    "avm_official_release_note",
}


def _records(path: Path) -> dict[str, dict]:
    rows: dict[str, dict] = {}
    with path.open(encoding="utf-8") as handle:
        for line in handle:
            if not line.strip():
                continue
            row = json.loads(line)
            record_id = row.get("record_id") or ""
            if not record_id:
                raise ValueError(f"missing record_id in {path}")
            previous = rows.get(record_id)
            if previous and previous.get("vendor") != row.get("vendor"):
                raise ValueError(f"conflicting vendor for {record_id}")
            rows[record_id] = row
    return rows


def audit(plan: Path, materialized: Path, usable: Path, output_dir: Path) -> dict:
    planned = _records(plan)
    downloaded = _records(materialized)
    extracted = _records(usable)
    if not set(downloaded) <= set(planned):
        raise ValueError("materialized records are not a subset of the plan")
    if not set(extracted) <= set(downloaded):
        raise ValueError("usable records are not a subset of materialized records")

    counts: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
    for record_id, row in planned.items():
        vendor = row.get("vendor") or "UNKNOWN"
        item = counts[vendor]
        item["planned"] += 1
        item["planned_with_date"] += bool(row.get("release_date"))
        if record_id not in downloaded:
            continue
        materialized_row = downloaded[record_id]
        item["materialized"] += 1
        item["materialized_with_date"] += bool(materialized_row.get("release_date"))
        item["official_date_backfilled"] += materialized_row.get("date_source") in OFFICIAL_DATE_SOURCES
        if record_id in extracted:
            item["usable"] += 1
            item["usable_with_date"] += bool(materialized_row.get("release_date"))

    columns = (
        "vendor", "planned", "planned_with_date", "materialized",
        "materialized_with_date", "official_date_backfilled", "usable",
        "usable_with_date", "materialization_rate", "usable_rate_planned",
        "date_rate_usable",
    )
    rows = []
    for vendor in sorted(counts):
        item = counts[vendor]
        row = {field: item[field] for field in columns[1:8]}
        row["vendor"] = vendor
        row["materialization_rate"] = round(item["materialized"] / item["planned"], 4)
        row["usable_rate_planned"] = round(item["usable"] / item["planned"], 4)
        row["date_rate_usable"] = round(item["usable_with_date"] / item["usable"], 4) if item["usable"] else None
        rows.append(row)

    output_dir.mkdir(parents=True, exist_ok=True)
    with (output_dir / "coverage_by_vendor.csv").open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=columns)
        writer.writeheader()
        writer.writerows(rows)
    totals = {field: sum(row[field] for row in rows) for field in columns[1:8]}
    summary = {
        "inputs": {"plan": str(plan), "materialized": str(materialized), "usable": str(usable)},
        "totals": totals,
        "vendors": len(rows),
        "interpretation": "Selected batch only; date and extraction coverage are not random samples of the vendor ecosystem.",
        "date_policy": "Counts explicit release_date only; HTTP/archive Last-Modified proxies are not promoted to official dates.",
    }
    (output_dir / "summary.json").write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return summary


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--plan", type=Path, required=True)
    parser.add_argument("--materialized", type=Path, required=True)
    parser.add_argument("--usable", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(audit(args.plan, args.materialized, args.usable, args.output_dir), indent=2))


if __name__ == "__main__":
    main()
