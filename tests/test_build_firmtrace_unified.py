import json
import sqlite3

from scripts.build_firmtrace_dataset import build_dataset
from scripts.build_firmtrace_unified import build_unified
from scripts.attach_firmtrace_extraction_evidence import attach
from scripts.profile_firmtrace_dataset import profile
from scripts.verify_firmtrace_freeze import verify


def _jsonl(path, rows):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")


def test_unified_database_deduplicates_runs_and_preserves_date_quality(tmp_path):
    metadata = tmp_path / "metadata.jsonl"
    plan = tmp_path / "plan.jsonl"
    overlay = tmp_path / "overlay.jsonl"
    usable = tmp_path / "usable.jsonl"
    results = tmp_path / "runs/vendor_a/download_results.jsonl"
    _jsonl(metadata, [{"record_id": "fw1", "vendor": "A", "product": "P", "model": "M",
                       "firmware_version": "1", "download_url": "https://example.test/fw"}])
    _jsonl(plan, [{"record_id": "fw1", "job_id": "job1"}])
    _jsonl(overlay, [{"record_id": "fw1", "release_date": "2020-01-01",
                      "date_source": "synology_dsm_release_note_api", "date_confidence": 0.9}])
    _jsonl(usable, [])
    _jsonl(results, [{"job_id": "job1", "status": "DOWNLOADED", "actual_sha256": "a" * 64}])
    root = tmp_path / "freeze"
    build_dataset([("metadata", metadata)], plan, tmp_path / "runs", overlay, usable, root)
    entries = []
    for run in ("historical_20260705", "incremental_20261028"):
        component = root / f"{run}-component.jsonl"
        mapping = root / f"{run}-mapping.jsonl"
        _jsonl(component, [{"record_id": "fw1", "canonical_id": "component:openssl",
                            "raw_version": "1.0.1u", "canonical_component": "OpenSSL",
                            "confidence": 0.8 if run.startswith("historical") else 0.9},
                           {"record_id": "fw1", "canonical_id": "component:zlib",
                            "raw_version": "unknown", "canonical_component": "zlib",
                            "confidence": 0.7}])
        _jsonl(mapping, [{"record_id": "fw1", "canonical_id": "component:openssl",
                          "version": "1.0.1u", "vulnerability_id": "CVE-2020-0001",
                          "match_method": "nvd_cpe_range",
                          "mapping_status": "CONFIRMED" if run.startswith("historical") else "VERSION_RANGE_MATCH"},
                         {"record_id": "fw1", "canonical_id": "component:openssl",
                          "version": "1.0.1u", "vulnerability_id": "CVE-1999-0656",
                          "match_method": "nvd_cpe_range", "mapping_status": "CONFIRMED"}])
        entries += [{"label": f"{run}/phase4/normalized_components", "file": component.name},
                    {"label": f"{run}/phase5/vulnerability_mappings", "file": mapping.name}]
    (root / "analysis_manifest.json").write_text(json.dumps({"files": entries}), encoding="utf-8")
    result = build_unified(root)
    assert verify(root)["ok"]
    profile_result = profile(root)
    assert profile_result["metadata_records"] == 1
    assert profile_result["tracked_component_families"] == 2
    assert profile_result["strict_official_multi_release_cve_episodes"] == 0
    assert verify(root)["ok"]
    extra = tmp_path / "extra_extraction.jsonl"
    _jsonl(extra, [{"record_id": "fw1", "firmware_sha256": "b" * 64,
                    "extraction_status": "FULL", "filesystem_type": "SQUASHFS",
                    "number_of_files": 10, "extracted_size": 5000}])
    artifact_result = attach(root, {"test_manifest": extra})
    assert artifact_result["records_with_firmware_hash"] == 1
    profile_result = profile(root, replace=True)
    assert profile_result["verified_binary_hashes"] == 1
    assert verify(root)["ok"]
    assert result["component_version_rows"] == 2
    assert result["component_versioned_rows"] == 1
    assert result["advisory_association_rows"] == 2
    with sqlite3.connect(root / "firmtrace_unified.sqlite") as db:
        assert db.execute("SELECT quality FROM release_date_quality").fetchone()[0] == "OFFICIAL_EXPLICIT"
        assert db.execute("SELECT source_run, confidence FROM component_versions").fetchone() == (
            "incremental_20261028", 0.9)
        assert db.execute("SELECT COUNT(*) FROM advisory_associations WHERE source_run = 'incremental_20261028'").fetchone()[0] == 2
        assert dict(db.execute("SELECT vulnerability_id, mapping_status FROM advisory_associations")) == {
            "CVE-2020-0001": "VERSION_RANGE_MATCH", "CVE-1999-0656": "CONFIGURATION_RELATED"}
