"""Verify a frozen FIRMTRACE dataset without re-running collection or analysis."""

from __future__ import annotations

import argparse
from hashlib import sha256
import json
from pathlib import Path
import sqlite3


def digest(path: Path) -> str:
    result = sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(4 * 1024 * 1024), b""):
            result.update(chunk)
    return result.hexdigest()


def verify(root: Path) -> dict:
    errors = []
    checked = 0
    for line in (root / "SHA256SUMS").read_text(encoding="utf-8").splitlines():
        expected, relpath = line.split("  ", 1)
        path = root / relpath
        if not path.is_file() or digest(path) != expected:
            errors.append(f"checksum mismatch or missing: {relpath}")
        checked += 1
    summary = json.loads((root / "dataset_summary.json").read_text(encoding="utf-8"))
    if not (root / "firmtrace_collection.sqlite").is_file():
        return {"ok": False, "errors": errors + ["SQLite collection database missing"],
                "checked_sha256_files": checked, "analysis_included": False}
    db = sqlite3.connect(f"file:{root / 'firmtrace_collection.sqlite'}?mode=ro", uri=True)
    if db.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
        errors.append("SQLite integrity check failed")
    if db.execute("PRAGMA foreign_key_check").fetchall():
        errors.append("SQLite foreign key check failed")
    counts = {
        "firmware_records": db.execute("SELECT COUNT(*) FROM firmware_records").fetchone()[0],
        "metadata_observations": db.execute("SELECT COUNT(*) FROM observations").fetchone()[0],
        "product_associations": db.execute("SELECT COUNT(*) FROM firmware_product_links").fetchone()[0],
    }
    for key, actual in counts.items():
        if summary.get(key) != actual:
            errors.append(f"{key}: summary={summary.get(key)} sqlite={actual}")
    status_counts = dict(db.execute("SELECT COALESCE(materialization_status, 'NOT_ATTEMPTED_OR_UNKNOWN'), COUNT(*) FROM firmware_records GROUP BY 1"))
    if status_counts != summary["materialization_status_counts"]:
        errors.append("status counts differ from summary")
    invalid_hashes = db.execute("SELECT COUNT(*) FROM firmware_records WHERE actual_sha256 IS NOT NULL AND (LENGTH(actual_sha256) != 64 OR actual_sha256 GLOB '*[^0-9a-f]*')").fetchone()[0]
    if invalid_hashes:
        errors.append(f"invalid actual SHA-256 values: {invalid_hashes}")
    rejected_promotions = db.execute("SELECT COUNT(*) FROM firmware_records WHERE materialization_status = 'CONTENT_REJECTED' AND actual_sha256 IS NOT NULL").fetchone()[0]
    if rejected_promotions:
        errors.append(f"rejected download hashes promoted as firmware: {rejected_promotions}")
    db.close()
    unified_path = root / "firmtrace_unified.sqlite"
    unified_summary_path = root / "unified_summary.json"
    if unified_path.exists() != unified_summary_path.exists():
        errors.append("unified database and summary are not both present")
    elif unified_path.exists():
        unified = sqlite3.connect(f"file:{unified_path}?mode=ro", uri=True)
        if unified.execute("PRAGMA quick_check").fetchone()[0] != "ok":
            errors.append("unified SQLite quick check failed")
        unified_summary = json.loads(unified_summary_path.read_text(encoding="utf-8"))
        for table, key in (("component_versions", "component_version_rows"),
                           ("advisory_associations", "advisory_association_rows")):
            actual = unified.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
            if actual != unified_summary.get(key):
                errors.append(f"unified {table}: summary={unified_summary.get(key)} sqlite={actual}")
        unknown = unified.execute("SELECT COUNT(*) FROM component_versions WHERE version = ''").fetchone()[0]
        if unknown != unified_summary.get("unknown_version_rows", unknown):
            errors.append("unknown-version count differs from unified summary")
        versioned = unified.execute("SELECT COUNT(*) FROM component_versions WHERE version != ''").fetchone()[0]
        if versioned != unified_summary.get("component_versioned_rows"):
            errors.append("versioned component count differs from unified summary")
        literal_unknown = unified.execute("SELECT COUNT(*) FROM component_versions WHERE lower(version) = 'unknown'").fetchone()[0]
        if literal_unknown:
            errors.append(f"literal unknown versions remain: {literal_unknown}")
        extraction_summary_path = root / "extraction_evidence_summary.json"
        if extraction_summary_path.exists():
            extraction_summary = json.loads(extraction_summary_path.read_text(encoding="utf-8"))
            observed = unified.execute("SELECT COUNT(*) FROM extraction_observations").fetchone()[0]
            summarized = unified.execute("SELECT COUNT(*) FROM firmware_artifact_summary").fetchone()[0]
            if observed != extraction_summary.get("extraction_observations"):
                errors.append("extraction observation count differs from summary")
            if summarized != extraction_summary.get("records_with_extraction_evidence"):
                errors.append("artifact summary count differs from summary")
        unified.close()
    source_index = json.loads((root / "source_index.json").read_text(encoding="utf-8"))
    if len(source_index) != len({row["label"] for row in source_index}):
        errors.append("duplicate source labels")
    for row in source_index:
        source = root / row["file"]
        if not source.is_file() or source.stat().st_size != row["size_bytes"]:
            errors.append(f"source size mismatch: {row['label']}")
    analysis = root / "analysis_manifest.json"
    if analysis.is_file():
        labels = [entry["label"] for entry in json.loads(analysis.read_text(encoding="utf-8"))["files"]]
        if len(labels) != len(set(labels)):
            errors.append("duplicate analysis labels")
    return {"ok": not errors, "errors": errors, "checked_sha256_files": checked, **counts,
            "status_counts": dict(sorted(status_counts.items())), "analysis_included": analysis.is_file(),
            "unified_included": unified_path.is_file()}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dataset_dir", type=Path)
    args = parser.parse_args()
    report = verify(args.dataset_dir)
    print(json.dumps(report, indent=2, sort_keys=True))
    if not report["ok"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
