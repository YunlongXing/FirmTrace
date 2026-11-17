"""Build a deduplicated query database from the frozen FIRMTRACE runs.

The database is a catalog of observed firmware, components, and advisory
associations. It does not assert that a version match is exploitable.
"""

from __future__ import annotations

import argparse
from collections import Counter
import io
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
import subprocess


DATE_OFFICIAL_SOURCES = {
    "synology_dsm_release_note_api",
    "avm_official_release_note",
    "mikrotik_official_changelog",
    "netgear_release_notes_kb_text",
}
DATE_PROXY_SOURCES = {
    "netgear_zip_release_note_mtime",
    "synology_download_last_modified",
    "extracted_filename_date",
    "extracted_text_date",
    "download_url_date",
}
STATUS_MAP = {"CONFIRMED": "VERSION_RANGE_MATCH", "POTENTIAL": "AMBIGUOUS_IDENTITY", "AMBIGUOUS": "AMBIGUOUS_IDENTITY"}
CONFIGURATION_RELATED_CVES = {"CVE-1999-0656"}
UNKNOWN_VERSION_MARKERS = {"", "unknown", "none", "null", "n/a", "na", "?"}


def _version(value: object) -> str:
    text = str(value or "").strip()
    return "" if text.lower() in UNKNOWN_VERSION_MARKERS else text


def _rows(path: Path):
    if path.suffix == ".zst":
        process = subprocess.Popen(["zstd", "-dc", str(path)], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        assert process.stdout is not None
        with io.TextIOWrapper(process.stdout, encoding="utf-8") as handle:
            for line in handle:
                if line.strip():
                    yield json.loads(line)
        if process.wait() != 0:
            raise RuntimeError(f"decompression failed: {path}: {process.stderr.read().decode()}")
    else:
        with path.open(encoding="utf-8") as handle:
            for line in handle:
                if line.strip():
                    yield json.loads(line)


def _date_quality(source: str | None) -> str:
    if source in DATE_OFFICIAL_SOURCES:
        return "OFFICIAL_EXPLICIT"
    if source in DATE_PROXY_SOURCES:
        return "PROXY_OR_INFERRED"
    if source == "extracted_release_note_text":
        return "RELEASE_NOTE_TEXT_UNAUDITED"
    if source == "existing_metadata":
        return "LEGACY_METADATA_UNAUDITED"
    return "MISSING_OR_UNCLASSIFIED"


def _analysis_files(root: Path) -> dict[str, Path]:
    manifest = json.loads((root / "analysis_manifest.json").read_text(encoding="utf-8"))
    return {entry["label"]: root / entry["file"] for entry in manifest["files"]}


def _digest(path: Path) -> str:
    result = sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(4 * 1024 * 1024), b""):
            result.update(chunk)
    return result.hexdigest()


def build_unified(root: Path) -> dict:
    inputs = _analysis_files(root)
    required = [f"{run}/{stage}/{name}" for run in ("historical_20260705", "incremental_20261028")
                for stage, name in (("phase4", "normalized_components"), ("phase5", "vulnerability_mappings"))]
    for label in required:
        if label not in inputs:
            raise ValueError(f"missing analysis input: {label}")
    target = root / "firmtrace_unified.sqlite"
    pending = root / "firmtrace_unified.sqlite.building"
    if target.exists() or pending.exists():
        raise FileExistsError("unified database exists; build in a new freeze directory")
    source = sqlite3.connect(f"file:{root / 'firmtrace_collection.sqlite'}?mode=ro", uri=True)
    db = sqlite3.connect(pending)
    source.backup(db)
    source.close()
    db.executescript("""
        PRAGMA journal_mode=OFF;
        PRAGMA synchronous=OFF;
        PRAGMA cache_size=-200000;
        CREATE TABLE release_date_quality (
            record_id TEXT PRIMARY KEY, release_date TEXT, date_source TEXT,
            date_confidence REAL, quality TEXT NOT NULL
        );
        CREATE INDEX ix_date_quality ON release_date_quality(quality, release_date);
        CREATE TABLE component_versions (
            record_id TEXT NOT NULL, canonical_id TEXT NOT NULL, version TEXT NOT NULL,
            component_name TEXT, confidence REAL, source_run TEXT NOT NULL,
            source_priority INTEGER NOT NULL, raw_name TEXT, purl TEXT, cpe TEXT,
            PRIMARY KEY(record_id, canonical_id, version)
        );
        CREATE INDEX ix_component_name ON component_versions(canonical_id, version);
        CREATE TABLE advisory_associations (
            record_id TEXT NOT NULL, canonical_id TEXT NOT NULL, version TEXT NOT NULL,
            vulnerability_id TEXT NOT NULL, match_method TEXT NOT NULL,
            mapping_status TEXT NOT NULL, raw_mapping_status TEXT NOT NULL,
            confidence REAL, published_at TEXT, source_run TEXT NOT NULL,
            source_priority INTEGER NOT NULL, version_match INTEGER,
            backport_status TEXT, unresolved_conditions_json TEXT,
            PRIMARY KEY(record_id, canonical_id, version, vulnerability_id, match_method)
        );
        CREATE INDEX ix_association_cve ON advisory_associations(vulnerability_id, record_id);
        CREATE INDEX ix_association_component ON advisory_associations(canonical_id, version);
    """)
    date_rows = []
    known_ids = set()
    for record_id, raw in db.execute("SELECT record_id, raw_json FROM firmware_records"):
        known_ids.add(record_id)
        row = json.loads(raw)
        date_rows.append((record_id, row.get("release_date"), row.get("date_source"),
                          row.get("date_confidence"), _date_quality(row.get("date_source"))))
    db.executemany("INSERT INTO release_date_quality VALUES (?,?,?,?,?)", date_rows)
    db.commit()
    orphan_counts = Counter()
    read_counts = Counter()
    for priority, run in enumerate(("historical_20260705", "incremental_20261028"), 1):
        batch = []
        for row in _rows(inputs[f"{run}/phase4/normalized_components"]):
            read_counts[f"{run}/phase4"] += 1
            record_id = row.get("record_id")
            if record_id not in known_ids:
                orphan_counts[f"{run}/phase4"] += 1
                continue
            canonical_id = row.get("canonical_id")
            if not canonical_id:
                continue
            batch.append((record_id, canonical_id, _version(row.get("raw_version") or row.get("version")),
                          row.get("canonical_component"), row.get("confidence"), run, priority,
                          row.get("raw_name"), row.get("purl"), row.get("cpe")))
            if len(batch) >= 10000:
                _insert_components(db, batch)
                batch.clear()
        if batch:
            _insert_components(db, batch)
        db.commit()
    for priority, run in enumerate(("historical_20260705", "incremental_20261028"), 1):
        batch = []
        for row in _rows(inputs[f"{run}/phase5/vulnerability_mappings"]):
            read_counts[f"{run}/phase5"] += 1
            record_id = row.get("record_id")
            if record_id not in known_ids:
                orphan_counts[f"{run}/phase5"] += 1
                continue
            canonical_id = row.get("canonical_id")
            cve_id = row.get("vulnerability_id")
            if not canonical_id or not cve_id:
                continue
            raw_status = str(row.get("mapping_status") or "").upper()
            status = ("CONFIGURATION_RELATED" if cve_id in CONFIGURATION_RELATED_CVES
                      else STATUS_MAP.get(raw_status, raw_status))
            version_match = row.get("version_match")
            batch.append((record_id, canonical_id, _version(row.get("version")), cve_id,
                          str(row.get("match_method") or ""), status, raw_status,
                          row.get("confidence"), row.get("published_at"), run, priority,
                          int(version_match) if isinstance(version_match, bool) else None,
                          row.get("backport_status"), row.get("unresolved_conditions_json")))
            if len(batch) >= 10000:
                _insert_associations(db, batch)
                batch.clear()
        if batch:
            _insert_associations(db, batch)
        db.commit()
    report = {
        "firmware_records": len(known_ids),
        "component_version_rows": db.execute("SELECT COUNT(*) FROM component_versions").fetchone()[0],
        "component_versioned_rows": db.execute("SELECT COUNT(*) FROM component_versions WHERE version != ''").fetchone()[0],
        "unknown_version_rows": db.execute("SELECT COUNT(*) FROM component_versions WHERE version = ''").fetchone()[0],
        "component_observed_firmware": db.execute("SELECT COUNT(DISTINCT record_id) FROM component_versions").fetchone()[0],
        "advisory_association_rows": db.execute("SELECT COUNT(*) FROM advisory_associations").fetchone()[0],
        "advisory_associated_firmware": db.execute("SELECT COUNT(DISTINCT record_id) FROM advisory_associations").fetchone()[0],
        "date_quality_counts": dict(db.execute("SELECT quality, COUNT(*) FROM release_date_quality GROUP BY quality")),
        "read_counts": dict(read_counts),
        "orphan_counts": dict(orphan_counts),
        "policy": "Deduplicate by record/component/version and record/component/version/CVE/method; later run replaces overlapping keys. VERSION_RANGE_MATCH does not establish applicability or exploitability.",
    }
    db.commit()
    integrity = db.execute("PRAGMA integrity_check").fetchone()[0]
    db.close()
    if integrity != "ok":
        raise RuntimeError(f"unified SQLite integrity check: {integrity}")
    pending.rename(target)
    summary_path = root / "unified_summary.json"
    summary_path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    with (root / "SHA256SUMS").open("a", encoding="utf-8") as handle:
        for path in (target, summary_path):
            handle.write(f"{_digest(path)}  {path.name}\n")
    return report


def _insert_components(db: sqlite3.Connection, rows: list[tuple]) -> None:
    db.executemany("""
        INSERT INTO component_versions VALUES (?,?,?,?,?,?,?,?,?,?)
        ON CONFLICT(record_id, canonical_id, version) DO UPDATE SET
          component_name=excluded.component_name, confidence=excluded.confidence,
          source_run=excluded.source_run, source_priority=excluded.source_priority,
          raw_name=excluded.raw_name, purl=excluded.purl, cpe=excluded.cpe
        WHERE excluded.source_priority >= component_versions.source_priority
    """, rows)


def _insert_associations(db: sqlite3.Connection, rows: list[tuple]) -> None:
    db.executemany("""
        INSERT INTO advisory_associations VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)
        ON CONFLICT(record_id, canonical_id, version, vulnerability_id, match_method) DO UPDATE SET
          mapping_status=excluded.mapping_status, raw_mapping_status=excluded.raw_mapping_status,
          confidence=excluded.confidence, published_at=excluded.published_at,
          source_run=excluded.source_run, source_priority=excluded.source_priority,
          version_match=excluded.version_match, backport_status=excluded.backport_status,
          unresolved_conditions_json=excluded.unresolved_conditions_json
        WHERE excluded.source_priority >= advisory_associations.source_priority
    """, rows)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dataset_dir", type=Path)
    args = parser.parse_args()
    print(json.dumps(build_unified(args.dataset_dir), indent=2))


if __name__ == "__main__":
    main()
