"""Select a bounded, diverse product-history cohort from a frozen catalog."""

from __future__ import annotations

import argparse
from collections import Counter, defaultdict
import csv
import json
from pathlib import Path
import re
import sqlite3


GENERIC_MODEL = re.compile(r"(?i)(series|^qts$|^routeros$|^arm$|^mips$|^x86$|architecture)")


def select(database: Path, output: Path, limit: int = 40, per_vendor: int = 6) -> dict:
    if output.exists():
        raise FileExistsError(output)
    output.mkdir(parents=True)
    db = sqlite3.connect(f"file:{database}?mode=ro", uri=True)
    try:
        versioned = {row[0] for row in db.execute("SELECT DISTINCT record_id FROM component_versions WHERE version!=''")}
        groups = defaultdict(list)
        for row in db.execute("""SELECT f.record_id,f.vendor,f.product,f.model,f.firmware_version,
                q.release_date,q.quality,q.date_source,f.download_url,f.raw_json,
                COALESCE(a.firmware_sha256,f.actual_sha256)
                FROM firmware_records f JOIN release_date_quality q ON q.record_id=f.record_id
                LEFT JOIN firmware_artifact_summary a ON a.record_id=f.record_id"""):
            record_id, vendor, product, model, firmware_version, release_date, quality, source, url, raw_json, digest = row
            if not model or GENERIC_MODEL.search(model) or vendor == "MikroTik":
                continue
            raw = json.loads(raw_json)
            groups[(vendor, product, model)].append({"record_id": record_id,
                "firmware_version": firmware_version, "release_date": release_date,
                "date_quality": quality, "date_source": source, "download_url": url,
                "source_url": raw.get("source_url"), "date_evidence": raw.get("date_evidence"),
                "sha256": digest, "versioned_component": record_id in versioned})
    finally:
        db.close()
    candidates = []
    for (vendor, product, model), rows in groups.items():
        versions = {r["firmware_version"] for r in rows if r["firmware_version"]}
        hashes = {r["sha256"] for r in rows if r["sha256"]}
        if len(versions) < 3 or len(hashes) < 3:
            continue
        official = sum(r["date_quality"] == "OFFICIAL_EXPLICIT" for r in rows)
        versioned_hashed = sum(bool(r["sha256"]) and r["versioned_component"] for r in rows)
        if versioned_hashed < 2:
            continue
        candidates.append({"vendor": vendor, "product": product, "model": model,
            "records": len(rows), "distinct_firmware_versions": len(versions),
            "distinct_hashes": len(hashes), "official_dates": official,
            "versioned_hashed_records": versioned_hashed,
            "score": (official > 0, min(official, 5), min(versioned_hashed, 10), min(len(versions), 10)),
            "rows": rows})
    candidates.sort(key=lambda c: (c["score"], c["vendor"], c["model"]), reverse=True)
    picked = []
    vendor_counts = Counter()
    for candidate in candidates:
        if vendor_counts[candidate["vendor"]] >= per_vendor:
            continue
        picked.append(candidate)
        vendor_counts[candidate["vendor"]] += 1
        if len(picked) == limit:
            break
    with (output / "cohort.csv").open("w", newline="", encoding="utf-8") as stream:
        fields = ["vendor", "product", "model", "records", "distinct_firmware_versions",
                  "distinct_hashes", "official_dates", "versioned_hashed_records"]
        writer = csv.DictWriter(stream, fieldnames=fields)
        writer.writeheader()
        for candidate in picked:
            writer.writerow({key: candidate[key] for key in fields})
    tasks = []
    for candidate in picked:
        rows = sorted(candidate["rows"], key=lambda r: (
            r["date_quality"] == "OFFICIAL_EXPLICIT", bool(r["release_date"]),
            not r["versioned_component"], not bool(r["sha256"]), r["record_id"]))
        selected_rows = []
        seen_versions = set()
        for row in rows:
            if row["firmware_version"] in seen_versions:
                continue
            selected_rows.append(row)
            seen_versions.add(row["firmware_version"])
            if len(selected_rows) == 2:
                break
        for row in selected_rows:
            tasks.append({"vendor": candidate["vendor"], "product": candidate["product"],
                "model": candidate["model"], **row,
                "task": "find official release-date evidence and verify exact model/version",
                "proposed_date": None, "evidence_url": None, "evidence_excerpt": None,
                "verdict": "UNREVIEWED"})
    with (output / "evidence_tasks.jsonl").open("w", encoding="utf-8") as stream:
        for task in tasks:
            stream.write(json.dumps(task, sort_keys=True) + "\n")
    report = {"candidate_histories": len(candidates), "selected_histories": len(picked),
              "selected_by_vendor": dict(vendor_counts), "evidence_tasks": len(tasks),
              "selection_policy": "At least 3 firmware versions and binary hashes, 2 versioned+hashed records; max per vendor; generic model keys excluded. Product-key continuity remains unverified."}
    (output / "summary.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return report


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("database", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--limit", type=int, default=40)
    parser.add_argument("--per-vendor", type=int, default=6)
    args = parser.parse_args()
    print(json.dumps(select(args.database, args.output, args.limit, args.per_vendor), indent=2))


if __name__ == "__main__":
    main()
