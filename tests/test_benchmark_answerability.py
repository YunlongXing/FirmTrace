import csv
import json
import sqlite3

from scripts.benchmark_answerability import benchmark


def test_benchmark_counts_joint_evidence_without_calling_it_vulnerability(tmp_path):
    database = tmp_path / "data.sqlite"
    with sqlite3.connect(database) as db:
        db.executescript("""
            CREATE TABLE firmware_records (record_id TEXT, actual_sha256 TEXT);
            CREATE TABLE firmware_artifact_summary (record_id TEXT, firmware_sha256 TEXT);
            CREATE TABLE release_date_quality (record_id TEXT, quality TEXT);
            CREATE TABLE component_versions (record_id TEXT, version TEXT);
        """)
        db.executemany("INSERT INTO firmware_records VALUES (?,?)", [("a", "x"), ("b", None)])
        db.executemany("INSERT INTO release_date_quality VALUES (?,?)",
                       [("a", "OFFICIAL_EXPLICIT"), ("b", "LEGACY_METADATA_UNAUDITED")])
        db.executemany("INSERT INTO component_versions VALUES (?,?)", [("a", "1.0"), ("b", "")])
    summary = tmp_path / "audit.json"
    summary.write_text(json.dumps({"ranked_candidate_date_audit": {
        "ranked_rows": 1, "rows_whose_all_first_date_records_are_embedded_scm_dates": 1}}))
    cases = tmp_path / "cases.jsonl"
    cases.write_text(json.dumps({"case": {"id": "case", "date_assessment": "INVALID",
        "version_assessment": "UNKNOWN", "applicability_assessment": "UNKNOWN",
        "disposition": "EXCLUDE"}, "observed_span_days_unvalidated": 100}) + "\n")
    result = benchmark(database, summary, cases, tmp_path / "out")
    assert result["counts"]["official_date_versioned_component_and_hash"] == 1
    assert result["ranked_candidates_with_invalid_embedded_scm_start"] == 1
    with (tmp_path / "out/answerability.csv").open() as stream:
        assert len(list(csv.DictReader(stream))) == 7
