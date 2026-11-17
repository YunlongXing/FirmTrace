import json
import sqlite3

import pytest

from scripts.audit_long_span_candidates import _episode, _ranked_date_audit, date_flags


def test_date_flags_distinguish_source_date_and_url_chronology():
    flags = date_flags(
        "2026-01-20", ":Date: $Date: 2011/11/09 06:36:04 $",
        "https://example.test/data/upload/20181119/fw.zip",
    )
    assert flags == ["EMBEDDED_SCM_DATE_NOT_RELEASE_DATE", "DOWNLOAD_PATH_DATE_MORE_THAN_ONE_YEAR_EARLIER"]
    assert date_flags("2020-01-01", "vendor release note 2020-01-01", "https://example.test/fw.zip") == []


def test_episode_deduplicates_match_methods_but_keeps_original_rows():
    db = sqlite3.connect(":memory:")
    db.executescript("""
        CREATE TABLE firmware_records (record_id TEXT, vendor TEXT, product TEXT, model TEXT,
            firmware_version TEXT, actual_sha256 TEXT, raw_json TEXT);
        CREATE TABLE release_date_quality (record_id TEXT, release_date TEXT, date_source TEXT, quality TEXT);
        CREATE TABLE advisory_associations (record_id TEXT, canonical_id TEXT, vulnerability_id TEXT,
            version TEXT, mapping_status TEXT, match_method TEXT, backport_status TEXT,
            unresolved_conditions_json TEXT);
    """)
    for record_id, version, release_date in (("fw1", "1", "2020-01-01"), ("fw2", "2", "2021-01-01")):
        db.execute("INSERT INTO firmware_records VALUES (?,?,?,?,?,?,?)",
                   (record_id, "Vendor", "Product", "Model", version, "a" * 64,
                    json.dumps({"date_evidence": "vendor metadata", "download_url": "https://example.test/fw"})))
        db.execute("INSERT INTO release_date_quality VALUES (?,?,?,?)",
                   (record_id, release_date, "existing_metadata", "LEGACY_METADATA_UNAUDITED"))
        for method in ("nvd", "osv"):
            db.execute("INSERT INTO advisory_associations VALUES (?,?,?,?,?,?,?,?)",
                       (record_id, "component:curl", "CVE-2020-0001", "7.34.0",
                        "VERSION_RANGE_MATCH", method, None, None))
    case = {"id": "example", "vendor": "Vendor", "product": "Product", "model": "Model",
            "canonical_id": "component:curl", "cve": "CVE-2020-0001", "expected_span_days": 366}
    episode = _episode(db, case)
    assert episode["association_rows"] == 4
    assert episode["distinct_releases"] == 2
    assert episode["observed_span_days_unvalidated"] == 366
    assert episode["first"]["match_methods"] == ["nvd", "osv"]
    with pytest.raises(ValueError, match="expected"):
        _episode(db, {**case, "expected_span_days": 1})


def test_ranked_date_audit_checks_matching_first_release_records(tmp_path):
    db = sqlite3.connect(":memory:")
    db.executescript("""
        CREATE TABLE firmware_records (record_id TEXT, vendor TEXT, product TEXT,
            model TEXT, release_date TEXT, raw_json TEXT);
        CREATE TABLE advisory_associations (record_id TEXT, vulnerability_id TEXT);
    """)
    db.execute("INSERT INTO firmware_records VALUES (?,?,?,?,?,?)",
               ("fw1", "ASUS", "P", "M", "2011-11-09",
                json.dumps({"date_evidence": "$Date: 2011/11/09 06:36:04 $"})))
    db.execute("INSERT INTO advisory_associations VALUES (?,?)", ("fw1", "CVE-2020-0001"))
    ranked = tmp_path / "ranked.csv"
    ranked.write_text("vendor,product,model,first_observed_release,vulnerability_id\n"
                      "ASUS,P,M,2011-11-09,CVE-2020-0001\n", encoding="utf-8")
    result = _ranked_date_audit(db, ranked)
    assert result["rows_whose_all_first_date_records_are_embedded_scm_dates"] == 1
    assert result["distinct_first_date_record_ids"] == 1
