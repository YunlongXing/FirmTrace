"""Index historical extraction manifests omitted from the metadata export."""

from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import shutil
import sqlite3


OLD = Path("/home/dragon/firmtrace_experiments/reports/metadata_baseline_v2_plus_vendor_expansion_20260606/component_manifests")
MANIFESTS = {
    "all_available_20260705": OLD / "metadata_20plus_selected9k_all_available_phase3_manifest_20260705/component_manifest.jsonl",
    "qnap_ubi_escalation_20260629": OLD / "qnap_ubi_escalation_20260629_phase3_manifest/component_manifest.jsonl",
    "underrepresented_20260704": OLD / "metadata_20plus_selected9k_underrepresented_phase3_manifest_20260704/component_manifest.jsonl",
    "qnap_ubi_second_stage_20260630": OLD / "qnap_ubi_payload_second_stage_20260630_phase3_manifest/component_manifest.jsonl",
}
STATUS_RANK = {"FULL": 3, "PARTIAL": 2, "FAILED": 1}


def digest(path: Path) -> str:
    result = sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            result.update(chunk)
    return result.hexdigest()


def attach(root: Path, manifests: dict[str, Path] | None = None) -> dict:
    database = root / "firmtrace_unified.sqlite"
    summary_path = root / "extraction_evidence_summary.json"
    if summary_path.exists():
        raise FileExistsError("extraction evidence already attached")
    db = sqlite3.connect(database)
    if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='extraction_observations'").fetchone():
        raise FileExistsError("extraction observations table already exists")
    collection_hashes = dict(db.execute("SELECT record_id, actual_sha256 FROM firmware_records"))
    known_ids = set(collection_hashes)
    db.executescript("""
        CREATE TABLE extraction_observations (
            observation_id INTEGER PRIMARY KEY, record_id TEXT NOT NULL,
            source_label TEXT NOT NULL, firmware_sha256 TEXT,
            extraction_status TEXT, filesystem_type TEXT, number_of_files INTEGER,
            extracted_size INTEGER, failure_reason TEXT, raw_json TEXT NOT NULL
        );
        CREATE INDEX ix_extraction_observation_record ON extraction_observations(record_id);
        CREATE TABLE firmware_artifact_summary (
            record_id TEXT PRIMARY KEY, firmware_sha256 TEXT,
            best_extraction_status TEXT, filesystem_type TEXT,
            number_of_files INTEGER, extracted_size INTEGER,
            source_labels_json TEXT NOT NULL
        );
    """)
    sources_dir = root / "extraction_sources"
    sources_dir.mkdir()
    source_rows = []
    observations = []
    best = {}
    source_labels = defaultdict(set)
    hash_values = defaultdict(set)
    orphan = Counter()
    for label, source in {**(MANIFESTS if manifests is None else manifests),
                          "latest_usable_20261102": root / "sources/usable_manifest.jsonl"}.items():
        if not source.is_file():
            raise FileNotFoundError(source)
        if label == "latest_usable_20261102":
            frozen = source
        else:
            frozen = sources_dir / f"{label}.jsonl"
            shutil.copyfile(source, frozen)
        source_rows.append({"label": label, "file": str(frozen.relative_to(root)),
                            "sha256": digest(frozen), "size_bytes": frozen.stat().st_size,
                            "original_path": str(source)})
        for line in frozen.open(encoding="utf-8"):
            if not line.strip():
                continue
            row = json.loads(line)
            record_id = row.get("record_id")
            if record_id not in known_ids:
                orphan[label] += 1
                continue
            observed_sha = str(row.get("firmware_sha256") or "").lower()
            if len(observed_sha) != 64 or any(char not in "0123456789abcdef" for char in observed_sha):
                observed_sha = ""
            if observed_sha:
                hash_values[record_id].add(observed_sha)
            status = row.get("extraction_status")
            observations.append((record_id, label, observed_sha or None, status,
                                 row.get("filesystem_type"), row.get("number_of_files"),
                                 row.get("extracted_size"), row.get("failure_reason"),
                                 json.dumps(row, sort_keys=True)))
            source_labels[record_id].add(label)
            current = best.get(record_id)
            if current is None or STATUS_RANK.get(status, 0) > STATUS_RANK.get(current.get("extraction_status"), 0):
                best[record_id] = row
    db.executemany("""
        INSERT INTO extraction_observations(record_id,source_label,firmware_sha256,
        extraction_status,filesystem_type,number_of_files,extracted_size,failure_reason,raw_json)
        VALUES (?,?,?,?,?,?,?,?,?)
    """, observations)
    artifact_rows = []
    conflicts = []
    collection_conflicts = []
    for record_id, row in best.items():
        hashes = sorted(hash_values.get(record_id, set()))
        if len(hashes) > 1:
            conflicts.append({"record_id": record_id, "hashes": hashes})
        if collection_hashes[record_id] and hashes and collection_hashes[record_id] not in hashes:
            collection_conflicts.append({"record_id": record_id, "collection_hash": collection_hashes[record_id],
                                         "extraction_hashes": hashes})
        artifact_rows.append((record_id, hashes[0] if len(hashes) == 1 else None,
                              row.get("extraction_status"), row.get("filesystem_type"),
                              row.get("number_of_files"), row.get("extracted_size"),
                              json.dumps(sorted(source_labels[record_id]))))
    db.executemany("INSERT INTO firmware_artifact_summary VALUES (?,?,?,?,?,?,?)", artifact_rows)
    db.commit()
    if db.execute("PRAGMA quick_check").fetchone()[0] != "ok":
        raise RuntimeError("SQLite quick check failed")
    db.close()
    report = {"extraction_observations": len(observations), "records_with_extraction_evidence": len(best),
              "records_with_firmware_hash": sum(bool(row[1]) for row in artifact_rows),
              "hash_conflicts": conflicts, "collection_hash_conflicts": collection_conflicts,
              "orphan_rows": dict(orphan), "sources": source_rows}
    summary_path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    checksum_path = root / "SHA256SUMS"
    lines = checksum_path.read_text(encoding="utf-8").splitlines()
    changed = {database.name: digest(database)}
    lines = [f"{changed[name]}  {name}" if (name := line.split("  ", 1)[1]) in changed else line for line in lines]
    for row in source_rows:
        if row["file"].startswith("extraction_sources/"):
            lines.append(f"{row['sha256']}  {row['file']}")
    lines.append(f"{digest(summary_path)}  {summary_path.name}")
    checksum_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return {key: report[key] for key in ("extraction_observations", "records_with_extraction_evidence", "records_with_firmware_hash")}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dataset_dir", type=Path)
    args = parser.parse_args()
    print(json.dumps(attach(args.dataset_dir)))


if __name__ == "__main__":
    main()
