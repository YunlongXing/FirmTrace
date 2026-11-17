"""Measure analysis-ready date/version coverage without changing timelines."""

from __future__ import annotations

import argparse
from collections import defaultdict
import csv
import json
from pathlib import Path


def jsonl(path: Path):
    with path.open(encoding="utf-8") as handle:
        for line in handle:
            if line.strip():
                yield json.loads(line)


def is_versioned(row: dict) -> bool:
    version = str(row.get("raw_version") or "").strip().lower()
    return version not in {"", "unknown", "none", "null"} and row.get("precision_filter_action") == "keep"


def audit(plan: Path, materialized: Path, usable: Path, normalized: Path,
          output_dir: Path) -> dict:
    planned = {row["record_id"]: row for row in jsonl(plan)}
    downloads = {row["record_id"]: row for row in jsonl(materialized)}
    usable_ids = {row["record_id"] for row in jsonl(usable)}
    normalized_ids = set()
    versioned_ids = set()
    for row in jsonl(normalized):
        record_id = row["record_id"]
        if record_id not in downloads:
            continue
        normalized_ids.add(record_id)
        if is_versioned(row):
            versioned_ids.add(record_id)
    vendors = sorted({row["vendor"] for row in planned.values()})
    rows = []
    for vendor in vendors:
        plan_ids = {record_id for record_id, row in planned.items() if row["vendor"] == vendor}
        downloaded = plan_ids & downloads.keys()
        extracted = downloaded & usable_ids
        dated = {record_id for record_id in extracted if downloads[record_id].get("release_date")}
        dated_versioned = dated & versioned_ids
        keys = defaultdict(set)
        for record_id in dated_versioned:
            row = downloads[record_id]
            key = (row.get("product"), row.get("model"))
            keys[key].add(row.get("actual_sha256") or record_id)
        multi_release = sum(len(hashes) >= 2 for hashes in keys.values())
        rows.append({
            "vendor": vendor, "planned": len(plan_ids), "materialized": len(downloaded),
            "usable": len(extracted), "usable_dated": len(dated),
            "usable_normalized": len(extracted & normalized_ids),
            "usable_dated_versioned": len(dated_versioned),
            "dated_versioned_product_keys": len(keys),
            "dated_versioned_multi_release_keys": multi_release,
            "product_key_caveat": "CPU architecture, not device model" if vendor == "MikroTik" else "",
        })
    output_dir.mkdir(parents=True, exist_ok=True)
    with (output_dir / "date_version_funnel_by_vendor.csv").open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
    totals = {key: sum(row[key] for row in rows) for key in (
        "planned", "materialized", "usable", "usable_dated", "usable_normalized",
        "usable_dated_versioned", "dated_versioned_product_keys",
        "dated_versioned_multi_release_keys")}
    summary = {
        "totals": totals, "vendors": len(rows),
        "date_policy": "Uses explicit release_date from the supplied independent manifest, not HTTP/archive Last-Modified.",
        "interpretation": "Distinct hashes under a product/model key indicate possible release continuity, not a verified device-level patch event. MikroTik model denotes architecture; AVM product-family errors remain unaudited here.",
        "inputs": {"plan": str(plan), "materialized": str(materialized),
                   "usable": str(usable), "normalized": str(normalized)},
    }
    (output_dir / "summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    return summary


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--plan", type=Path, required=True)
    parser.add_argument("--materialized", type=Path, required=True)
    parser.add_argument("--usable", type=Path, required=True)
    parser.add_argument("--normalized", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(audit(args.plan, args.materialized, args.usable,
                           args.normalized, args.output_dir), indent=2))


if __name__ == "__main__":
    main()
