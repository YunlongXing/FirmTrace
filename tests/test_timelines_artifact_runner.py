import csv
import json

from firmtrace.cli import main
from firmtrace.timelines.run_artifacts import (
    PATCHED_CLEAN_VERSION,
    UNKNOWN_VERSION_AFTER_AFFECTED,
    build_timeline_artifacts,
)


def test_timeline_artifact_runner_builds_patch_delay_outputs(tmp_path):
    normalized_run = tmp_path / "normalized"
    vuln_run = tmp_path / "vulns"
    normalized_run.mkdir()
    vuln_run.mkdir()
    records = [
        _record("fw_1", "1.0.0", "2020-01-01"),
        _record("fw_2", "1.1.0", "2020-03-01"),
        _record("fw_3", "1.2.0", "2020-06-01"),
    ]
    _write_jsonl(tmp_path / "metadata.jsonl", records)
    _write_jsonl(
        normalized_run / "normalized_top1_components.jsonl",
        [
            _normalized(1, "fw_1", "OpenSSL", "component:openssl", "1.0.1u"),
            _normalized(2, "fw_2", "OpenSSL", "component:openssl", "1.0.1u"),
            _normalized(3, "fw_3", "OpenSSL", "component:openssl", "1.0.2"),
            _normalized(4, "fw_3", "zlib", "component:zlib", "1.2.11"),
        ],
    )
    _write_jsonl(
        vuln_run / "merged_vulnerability_mappings.jsonl",
        [
            _mapping("fw_1", "OpenSSL", "component:openssl", "1.0.1u", "CVE-2020-0001", "2020-02-01"),
            _mapping("fw_2", "OpenSSL", "component:openssl", "1.0.1u", "CVE-2020-0001", "2020-02-01"),
        ],
    )

    summary = build_timeline_artifacts(
        normalized_run_dir=str(normalized_run),
        vulnerability_mapping_dir=str(vuln_run),
        metadata_records=str(tmp_path / "metadata.jsonl"),
        output_dir=str(tmp_path / "out"),
        name="fixture_timeline",
        min_component_confidence=0.7,
    )

    assert summary["product_timeline_count"] == 1
    assert summary["release_count"] == 3
    assert summary["release_rows_with_dates"] == 3
    assert summary["metadata_record_rows"] == 3
    assert summary["component_lifecycle_count"] == 2
    assert summary["patch_status_counts"] == {PATCHED_CLEAN_VERSION: 1}

    releases = _read_csv(tmp_path / "out" / "timeline_releases.csv")
    assert releases[0]["date_source"] == "existing_metadata"
    assert releases[0]["date_confidence"] == "1.0"

    lifecycles = _read_csv(tmp_path / "out" / "component_lifecycles.csv")
    openssl = next(row for row in lifecycles if row["canonical_id"] == "component:openssl")
    assert openssl["first_seen"] == "2020-01-01"
    assert openssl["last_seen"] == "2020-06-01"
    assert openssl["lifetime_days"] == "152"
    assert json.loads(openssl["versions"]) == ["1.0.1u", "1.0.2"]

    survival = _read_csv(tmp_path / "out" / "vulnerability_survival.csv")
    assert survival[0]["vulnerability_id"] == "CVE-2020-0001"
    assert survival[0]["survival_days"] == "60"
    assert survival[0]["affected_firmware_count"] == "2"
    assert survival[0]["still_present_latest"] == "False"
    assert survival[0]["first_seen_date_confidence"] == "1.0"
    assert survival[0]["last_seen_date_confidence"] == "1.0"

    patch_rows = _read_csv(tmp_path / "out" / "patch_delays.csv")
    assert patch_rows[0]["patch_status"] == PATCHED_CLEAN_VERSION
    assert patch_rows[0]["first_clean_record_id"] == "fw_3"
    assert patch_rows[0]["first_clean_date_confidence"] == "1.0"
    assert patch_rows[0]["clean_component_version"] == "1.0.2"
    assert patch_rows[0]["patch_delay_days"] == "152"
    assert patch_rows[0]["published_patch_delay_days"] == "121"
    assert patch_rows[0]["published_patch_delay_basis"] == "clean_release_after_publication"
    assert patch_rows[0]["vulnerability_age_at_introduction_days"] == "-31"
    assert patch_rows[0]["first_post_disclosure_affected_record_id"] == "fw_2"
    assert patch_rows[0]["observed_remediation_latency_days"] == "92"
    assert patch_rows[0]["disclosure_to_clean_interval_days"] == "121"
    assert patch_rows[0]["is_right_censored"] == "False"

    vendor_rows = _read_csv(tmp_path / "out" / "vendor_patch_delay_summary.csv")
    assert vendor_rows[0]["vendor"] == "ACME"
    assert vendor_rows[0]["patched_vulnerability_count"] == "1"
    assert vendor_rows[0]["median_patch_delay_days"] == "92"
    assert vendor_rows[0]["published_delay_observation_count"] == "1"
    assert vendor_rows[0]["median_published_patch_delay_days"] == "121"


def test_timeline_artifact_runner_marks_unknown_version_after_affected(tmp_path):
    normalized_run = tmp_path / "normalized"
    vuln_run = tmp_path / "vulns"
    normalized_run.mkdir()
    vuln_run.mkdir()
    _write_jsonl(
        normalized_run / "normalized_top1_components.jsonl",
        [
            _normalized(1, "fw_1", "OpenSSL", "component:openssl", "1.0.1u"),
            _normalized(2, "fw_2", "OpenSSL", "component:openssl", "unknown"),
        ],
    )
    _write_jsonl(
        vuln_run / "merged_vulnerability_mappings.jsonl",
        [_mapping("fw_1", "OpenSSL", "component:openssl", "1.0.1u", "CVE-2020-0001", "2020-02-01")],
    )

    summary = build_timeline_artifacts(
        normalized_run_dir=str(normalized_run),
        vulnerability_mapping_dir=str(vuln_run),
        output_dir=str(tmp_path / "out"),
    )

    assert summary["patch_status_counts"] == {UNKNOWN_VERSION_AFTER_AFFECTED: 1}
    patch_rows = _read_csv(tmp_path / "out" / "patch_delays.csv")
    assert patch_rows[0]["clean_component_version"] == "unknown"
    assert patch_rows[0]["first_clean_record_id"] == ""
    assert patch_rows[0]["patch_delay_days"] == ""
    assert patch_rows[0]["published_patch_delay_days"] == ""
    assert patch_rows[0]["is_right_censored"] == "True"


def test_timeline_artifact_runner_does_not_treat_component_absence_as_clean(tmp_path):
    normalized_run = tmp_path / "normalized"
    vuln_run = tmp_path / "vulns"
    normalized_run.mkdir()
    vuln_run.mkdir()
    _write_jsonl(
        tmp_path / "metadata.jsonl",
        [
            _record("fw_1", "1.0.0", "2020-01-01"),
            _record("fw_2", "1.1.0", "2020-03-01"),
        ],
    )
    _write_jsonl(
        normalized_run / "normalized_top1_components.jsonl",
        [
            _normalized(1, "fw_1", "OpenSSL", "component:openssl", "1.0.1u"),
            _normalized(2, "fw_2", "zlib", "component:zlib", "1.2.11"),
        ],
    )
    _write_jsonl(
        vuln_run / "merged_vulnerability_mappings.jsonl",
        [_mapping("fw_1", "OpenSSL", "component:openssl", "1.0.1u", "CVE-2020-0001", "2020-02-01")],
    )

    summary = build_timeline_artifacts(
        normalized_run_dir=str(normalized_run),
        vulnerability_mapping_dir=str(vuln_run),
        metadata_records=str(tmp_path / "metadata.jsonl"),
        output_dir=str(tmp_path / "out"),
    )

    assert summary["patch_status_counts"] == {"UNKNOWN_TRANSITION_COMPONENT_ABSENT": 1}
    patch_rows = _read_csv(tmp_path / "out" / "patch_delays.csv")
    assert patch_rows[0]["first_clean_record_id"] == ""
    assert patch_rows[0]["patch_delay_days"] == ""
    assert patch_rows[0]["is_right_censored"] == "True"


def test_timeline_artifact_runner_clamps_clean_before_publication_delay(tmp_path):
    normalized_run = tmp_path / "normalized"
    vuln_run = tmp_path / "vulns"
    normalized_run.mkdir()
    vuln_run.mkdir()
    _write_jsonl(
        tmp_path / "metadata.jsonl",
        [
            _record("fw_1", "1.0.0", "2020-01-01"),
            _record("fw_2", "1.1.0", "2020-02-01"),
        ],
    )
    _write_jsonl(
        normalized_run / "normalized_top1_components.jsonl",
        [
            _normalized(1, "fw_1", "OpenSSL", "component:openssl", "1.0.1u"),
            _normalized(2, "fw_2", "OpenSSL", "component:openssl", "1.0.2"),
        ],
    )
    _write_jsonl(
        vuln_run / "merged_vulnerability_mappings.jsonl",
        [_mapping("fw_1", "OpenSSL", "component:openssl", "1.0.1u", "CVE-2020-0001", "2020-03-01")],
    )

    build_timeline_artifacts(
        normalized_run_dir=str(normalized_run),
        vulnerability_mapping_dir=str(vuln_run),
        metadata_records=str(tmp_path / "metadata.jsonl"),
        output_dir=str(tmp_path / "out"),
    )

    patch_rows = _read_csv(tmp_path / "out" / "patch_delays.csv")
    assert patch_rows[0]["patch_delay_days"] == "31"
    assert patch_rows[0]["published_patch_delay_days"] == ""
    assert patch_rows[0]["published_patch_delay_basis"] == "no_post_disclosure_affected_release"
    assert patch_rows[0]["observed_remediation_latency_days"] == ""
    assert patch_rows[0]["disclosure_to_clean_interval_days"] == ""


def test_timeline_artifact_cli(tmp_path, capsys):
    normalized_run = tmp_path / "normalized"
    vuln_run = tmp_path / "vulns"
    normalized_run.mkdir()
    vuln_run.mkdir()
    _write_jsonl(normalized_run / "normalized_top1_components.jsonl", [_normalized(1, "fw_1", "OpenSSL", "component:openssl", "1.0.1u")])
    _write_jsonl(vuln_run / "merged_vulnerability_mappings.jsonl", [_mapping("fw_1", "OpenSSL", "component:openssl", "1.0.1u", "CVE-2020-0001", "2020-02-01")])

    assert (
        main(
            [
                "timeline-artifact-run",
                "--normalized-run-dir",
                str(normalized_run),
                "--vulnerability-mapping-dir",
                str(vuln_run),
                "--output-dir",
                str(tmp_path / "out"),
                "--mapping-status",
                "CONFIRMED",
            ]
        )
        == 0
    )
    result = json.loads(capsys.readouterr().out)
    assert result["summary_json"].endswith("timeline_run_summary.json")
    assert (tmp_path / "out" / "patch_delays.csv").exists()


def _record(record_id, firmware_version, release_date):
    return {
        "record_id": record_id,
        "vendor": "ACME",
        "product": "RouterX",
        "model": "RX-1",
        "firmware_version": firmware_version,
        "release_date": release_date,
        "date_source": "existing_metadata",
        "date_confidence": 1.0,
        "date_evidence": "fixture release date",
        "collected_at": "2026-06-01T12:00:00+00:00",
        "download_url": f"https://downloads.example.test/{record_id}.bin",
        "sha256": "a" * 64,
    }


def _normalized(index, record_id, name, canonical_id, version):
    return {
        "normalization_index": index,
        "identification_index": index,
        "identification_id": f"ident_{index}",
        "record_id": record_id,
        "extraction_id": f"extract_{record_id}",
        "vendor": "ACME",
        "product": "RouterX",
        "model": "RX-1",
        "firmware_version": f"{index}.0",
        "raw_name": name,
        "raw_version": version,
        "source_component_confidence": 0.98,
        "canonical_component": name,
        "canonical_id": canonical_id,
        "purl": f"pkg:generic/{name.casefold()}@{version}",
        "cpe": "",
        "confidence": 0.99,
        "rank": 1,
    }


def _mapping(record_id, name, canonical_id, version, vulnerability_id, published_at):
    return {
        "record_id": record_id,
        "vendor": "ACME",
        "product": "RouterX",
        "model": "RX-1",
        "firmware_version": "",
        "canonical_component": name,
        "canonical_id": canonical_id,
        "version": version,
        "vulnerability_id": vulnerability_id,
        "mapping_status": "CONFIRMED",
        "match_method": "fixture_exact",
        "confidence": 0.96,
        "severity": "HIGH",
        "published_at": published_at,
        "kev": False,
    }


def _write_jsonl(path, rows):
    with path.open("w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, sort_keys=True) + "\n")


def _read_csv(path):
    with path.open(encoding="utf-8") as handle:
        return list(csv.DictReader(handle))
