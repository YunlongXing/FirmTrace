"""Summarize the frozen unified dataset for proposals and follow-up studies."""

from __future__ import annotations

import argparse
import csv
from hashlib import sha256
import json
from pathlib import Path
import sqlite3


def profile(root: Path, *, replace: bool = False) -> dict:
    if (root / "dataset_profile.json").exists() and not replace:
        raise FileExistsError("dataset profile already frozen")
    db = sqlite3.connect(f"file:{root / 'firmtrace_unified.sqlite'}?mode=ro", uri=True)
    db.row_factory = sqlite3.Row
    has_artifacts = bool(db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='firmware_artifact_summary'").fetchone())
    artifact_join = "LEFT JOIN firmware_artifact_summary a USING(record_id)" if has_artifacts else ""
    hash_expr = "COALESCE(f.actual_sha256, a.firmware_sha256)" if has_artifacts else "f.actual_sha256"
    extraction_expr = "COALESCE(f.extraction_status, a.best_extraction_status)" if has_artifacts else "f.extraction_status"
    vendor_rows = [dict(row) for row in db.execute(f"""
        SELECT f.vendor, COUNT(*) AS metadata_records,
               SUM({hash_expr} IS NOT NULL) AS verified_binary_hashes,
               SUM(f.release_date IS NOT NULL) AS selected_dates,
               SUM(d.quality = 'OFFICIAL_EXPLICIT') AS official_explicit_dates,
               SUM({extraction_expr} IS NOT NULL) AS extraction_observations
        FROM firmware_records f JOIN release_date_quality d USING(record_id)
        {artifact_join}
        GROUP BY f.vendor ORDER BY metadata_records DESC, f.vendor
    """)]
    analyzed = dict(db.execute("""
        SELECT f.vendor, COUNT(DISTINCT c.record_id)
        FROM component_versions c JOIN firmware_records f USING(record_id)
        GROUP BY f.vendor
    """))
    versioned = dict(db.execute("""
        SELECT f.vendor, COUNT(DISTINCT c.record_id)
        FROM component_versions c JOIN firmware_records f USING(record_id)
        WHERE c.version != '' GROUP BY f.vendor
    """))
    for row in vendor_rows:
        row["component_analyzed_firmware"] = analyzed.get(row["vendor"], 0)
        row["versioned_component_firmware"] = versioned.get(row["vendor"], 0)
    with (root / "vendor_coverage.csv").open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(vendor_rows[0]))
        writer.writeheader()
        writer.writerows(vendor_rows)
    reuse_rows = [dict(row) for row in db.execute("""
        SELECT c.canonical_id, MAX(c.component_name) AS component_name,
               COUNT(DISTINCT c.record_id) AS firmware_records,
               COUNT(DISTINCT f.vendor) AS vendors,
               COUNT(DISTINCT CASE WHEN c.version != '' THEN c.version END) AS observed_versions
        FROM component_versions c JOIN firmware_records f USING(record_id)
        GROUP BY c.canonical_id ORDER BY vendors DESC, firmware_records DESC
    """)]
    with (root / "component_reuse.csv").open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(reuse_rows[0]))
        writer.writeheader()
        writer.writerows(reuse_rows)
    status_counts = dict(db.execute("SELECT mapping_status, COUNT(*) FROM advisory_associations GROUP BY mapping_status"))
    dated_histories = dict(db.execute("""
        SELECT quality, COUNT(*) FROM (
          SELECT f.vendor, f.product, f.model, d.quality, COUNT(DISTINCT f.release_date) AS dated_versions
          FROM firmware_records f JOIN release_date_quality d USING(record_id)
          WHERE f.release_date IS NOT NULL AND f.vendor NOT IN ('AVM', 'MikroTik')
            AND json_extract(f.raw_json, '$.product_association_count') = 1
          GROUP BY f.vendor, f.product, f.model, d.quality
          HAVING dated_versions >= 2
        ) GROUP BY quality
    """))
    strict_episodes = db.execute("""
        SELECT COUNT(*) FROM (
          SELECT f.vendor, f.product, f.model, a.canonical_id, a.vulnerability_id
          FROM advisory_associations a
          JOIN firmware_records f USING(record_id)
          JOIN release_date_quality d USING(record_id)
          WHERE a.mapping_status = 'VERSION_RANGE_MATCH'
            AND d.quality = 'OFFICIAL_EXPLICIT'
            AND f.vendor NOT IN ('AVM', 'MikroTik')
            AND json_extract(f.raw_json, '$.product_association_count') = 1
          GROUP BY f.vendor, f.product, f.model, a.canonical_id, a.vulnerability_id
          HAVING COUNT(DISTINCT f.record_id) >= 2 AND MAX(f.release_date) > MIN(f.release_date)
        )
    """).fetchone()[0]
    # These spans are candidates for evidence review, not validated exposure.
    candidate_rows = [dict(row) for row in db.execute("""
        SELECT f.vendor, f.product, f.model, a.canonical_id, a.vulnerability_id,
               MIN(f.release_date) AS first_observed_release,
               MAX(f.release_date) AS last_observed_release,
               CAST(julianday(MAX(f.release_date)) - julianday(MIN(f.release_date)) AS INTEGER) AS observed_span_days,
               COUNT(DISTINCT f.record_id) AS matching_releases,
               GROUP_CONCAT(DISTINCT d.quality) AS date_quality_tiers
        FROM advisory_associations a
        JOIN firmware_records f USING(record_id)
        JOIN release_date_quality d USING(record_id)
        WHERE a.mapping_status = 'VERSION_RANGE_MATCH'
          AND a.version != '' AND f.release_date IS NOT NULL
          AND d.quality IN ('OFFICIAL_EXPLICIT', 'LEGACY_METADATA_UNAUDITED', 'RELEASE_NOTE_TEXT_UNAUDITED')
          AND f.vendor NOT IN ('AVM', 'MikroTik')
          AND json_extract(f.raw_json, '$.product_association_count') = 1
        GROUP BY f.vendor, f.product, f.model, a.canonical_id, a.vulnerability_id
        HAVING COUNT(DISTINCT f.record_id) >= 2 AND observed_span_days > 0
        ORDER BY observed_span_days DESC, matching_releases DESC LIMIT 100
    """)]
    with (root / "longitudinal_candidates.csv").open("w", newline="", encoding="utf-8") as handle:
        fields = ["vendor", "product", "model", "canonical_id", "vulnerability_id",
                  "first_observed_release", "last_observed_release", "observed_span_days",
                  "matching_releases", "date_quality_tiers"]
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        writer.writerows(candidate_rows)
    summary = {
        "metadata_records": db.execute("SELECT COUNT(*) FROM firmware_records").fetchone()[0],
        "vendors": len(vendor_rows),
        "verified_binary_hashes": db.execute(f"SELECT COUNT(*) FROM firmware_records f {artifact_join} WHERE {hash_expr} IS NOT NULL").fetchone()[0],
        "distinct_verified_binaries": db.execute(f"SELECT COUNT(DISTINCT {hash_expr}) FROM firmware_records f {artifact_join}").fetchone()[0],
        "shared_binary_hash_groups": db.execute(f"SELECT COUNT(*) FROM (SELECT {hash_expr} AS digest FROM firmware_records f {artifact_join} WHERE {hash_expr} IS NOT NULL GROUP BY digest HAVING COUNT(*) > 1)").fetchone()[0],
        "component_analyzed_firmware": db.execute("SELECT COUNT(DISTINCT record_id) FROM component_versions").fetchone()[0],
        "versioned_component_firmware": db.execute("SELECT COUNT(DISTINCT record_id) FROM component_versions WHERE version != ''").fetchone()[0],
        "tracked_component_families": len(reuse_rows),
        "advisory_association_status_counts": status_counts,
        "multi_dated_product_histories_by_date_quality": dated_histories,
        "strict_official_multi_release_cve_episodes": strict_episodes,
        "longitudinal_candidate_rows_exported": len(candidate_rows),
        "historical_extraction_manifest_indexed": has_artifacts,
        "interpretation": "Longitudinal candidates are observed advisory-association spans, not validated vulnerability survival or exploitability. Legacy dates and product keys require further audit before strong claims.",
    }
    profile_path = root / "dataset_profile.json"
    profile_path.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    checksum_path = root / "SHA256SUMS"
    paths = (root / "vendor_coverage.csv", root / "component_reuse.csv",
             root / "longitudinal_candidates.csv", profile_path)
    replacements = {path.name: sha256(path.read_bytes()).hexdigest() for path in paths}
    old_lines = checksum_path.read_text(encoding="utf-8").splitlines()
    retained = [line for line in old_lines if line.split("  ", 1)[1] not in replacements]
    checksum_path.write_text("\n".join(retained + [f"{digest}  {name}" for name, digest in replacements.items()]) + "\n", encoding="utf-8")
    db.close()
    return summary


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dataset_dir", type=Path)
    parser.add_argument("--replace", action="store_true", help="refresh profile before final release")
    args = parser.parse_args()
    print(json.dumps(profile(args.dataset_dir, replace=args.replace), indent=2))


if __name__ == "__main__":
    main()
