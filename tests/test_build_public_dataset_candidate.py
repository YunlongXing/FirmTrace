import csv
import gzip
import json
import sqlite3

from scripts.build_public_dataset_candidate import build, public_url


def test_public_url_removes_query_credentials_and_private_hosts():
    assert public_url("https://name:secret@example.com/path/fw.bin?token=secret#part") == (
        "https://example.com/path/fw.bin", True)
    assert public_url("http://127.0.0.1/fw") == ("", True)
    assert public_url("file:///workspace/private/fw") == ("", True)


def test_public_candidate_exports_only_allowlisted_fields(tmp_path):
    database = tmp_path / "dataset.sqlite"
    with sqlite3.connect(database) as db:
        db.executescript("""
            CREATE TABLE firmware_records (record_id TEXT, vendor TEXT, product TEXT, model TEXT,
                firmware_version TEXT, raw_json TEXT, materialization_status TEXT,
                extraction_status TEXT, actual_sha256 TEXT);
            CREATE TABLE release_date_quality (record_id TEXT, release_date TEXT,
                date_source TEXT, quality TEXT);
            CREATE TABLE firmware_artifact_summary (record_id TEXT, firmware_sha256 TEXT,
                best_extraction_status TEXT, filesystem_type TEXT,
                number_of_files INTEGER, extracted_size INTEGER);
            CREATE TABLE firmware_product_links (record_id TEXT, vendor TEXT, product TEXT, model TEXT);
            CREATE TABLE component_versions (record_id TEXT, canonical_id TEXT, version TEXT,
                component_name TEXT, confidence REAL);
            CREATE TABLE advisory_associations (record_id TEXT, canonical_id TEXT, version TEXT,
                vulnerability_id TEXT, match_method TEXT, mapping_status TEXT,
                published_at TEXT, version_match INTEGER);
        """)
        raw = {"source_url": "https://example.com/page?api_key=secret",
               "download_url": "https://example.com/fw.bin?signature=secret",
               "download_failure_reason": "/workspace/private", "actual_file_size": 15}
        db.execute("INSERT INTO firmware_records VALUES (?,?,?,?,?,?,?,?,?)",
                   ("fw1", "Vendor", "Product", "Model", "1", json.dumps(raw),
                    "DOWNLOADED", "FULL", "a" * 64))
        db.execute("INSERT INTO release_date_quality VALUES (?,?,?,?)",
                   ("fw1", "2020-01-01", "existing_metadata", "LEGACY_METADATA_UNAUDITED"))
        db.execute("INSERT INTO firmware_product_links VALUES (?,?,?,?)", ("fw1", "Vendor", "Product", "Model"))
        db.execute("INSERT INTO component_versions VALUES (?,?,?,?,?)", ("fw1", "component:curl", "7.34.0", "curl", 0.9))
        db.execute("INSERT INTO advisory_associations VALUES (?,?,?,?,?,?,?,?)",
                   ("fw1", "component:curl", "7.34.0", "CVE-2014-0015", "range", "VERSION_RANGE_MATCH", None, 1))
    result = build(database, tmp_path / "public")
    assert result["row_counts"]["firmware_records"] == 1
    with gzip.open(tmp_path / "public/firmware_records.csv.gz", "rt", encoding="utf-8") as stream:
        row = next(csv.DictReader(stream))
    assert row["source_url"] == "https://example.com/page"
    assert row["download_url"] == "https://example.com/fw.bin"
    assert "download_failure_reason" not in row
    assert row["source_url_redacted"] == "1"
