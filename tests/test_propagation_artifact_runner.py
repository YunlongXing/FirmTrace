import csv
import json

from firmtrace.cli import main
from firmtrace.propagation.run_artifacts import build_propagation_graph_artifacts


def test_propagation_artifact_runner_builds_temporal_graph_outputs(tmp_path):
    timeline_run = tmp_path / "timeline"
    normalized_run = tmp_path / "normalized"
    vuln_run = tmp_path / "vulns"
    timeline_run.mkdir()
    normalized_run.mkdir()
    vuln_run.mkdir()
    _write_csv(
        timeline_run / "timeline_releases.csv",
        [
            _release("fw_1", "1.0.0", "2020-01-01"),
            _release("fw_2", "1.1.0", "2020-03-01"),
            _release("fw_3", "1.2.0", "2020-06-01"),
        ],
    )
    _write_csv(
        timeline_run / "component_version_evolution.csv",
        [
            _evolution("fw_1", "1.0.0", "2020-01-01", "OpenSSL", "component:openssl", "1.0.1u"),
            _evolution("fw_2", "1.1.0", "2020-03-01", "OpenSSL", "component:openssl", "1.0.1u"),
            _evolution("fw_3", "1.2.0", "2020-06-01", "OpenSSL", "component:openssl", "1.0.2"),
            _evolution("fw_3", "1.2.0", "2020-06-01", "zlib", "component:zlib", "1.2.11"),
        ],
    )
    _write_csv(
        timeline_run / "patch_delays.csv",
        [
            {
                **_patch_base(),
                "patch_status": "PATCHED_CLEAN_VERSION",
                "first_clean_record_id": "fw_3",
                "first_clean_firmware_version": "1.2.0",
                "first_clean_release_date": "2020-06-01",
                "clean_component_version": "1.0.2",
                "patch_delay_days": 152,
            }
        ],
    )
    _write_csv(
        timeline_run / "vulnerability_survival.csv",
        [
            {
                **_patch_base(),
                "mapping_statuses": json.dumps(["CONFIRMED"]),
                "survival_days": 60,
                "still_present_latest": False,
            }
        ],
    )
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
            _mapping("fw_1", "OpenSSL", "component:openssl", "1.0.1u", "CVE-2020-0001"),
            _mapping("fw_2", "OpenSSL", "component:openssl", "1.0.1u", "CVE-2020-0001"),
        ],
    )

    summary = build_propagation_graph_artifacts(
        timeline_run_dir=str(timeline_run),
        normalized_run_dir=str(normalized_run),
        vulnerability_mapping_dir=str(vuln_run),
        output_dir=str(tmp_path / "out"),
        min_component_confidence=0.7,
        top_n=5,
    )

    stats = summary["graph_stats"]
    assert stats["node_types"]["Vendor"] == 1
    assert stats["node_types"]["Firmware"] == 3
    assert stats["node_types"]["CVE"] == 1
    assert stats["edge_types"]["matches_advisory"] >= 4
    assert (tmp_path / "out" / "neo4j" / "nodes.csv").exists()
    assert (tmp_path / "out" / "propagation_graph_node_link.json").exists()

    firmware_cves = _read_csv(tmp_path / "out" / "firmware_cve_index.csv")
    assert {row["record_id"] for row in firmware_cves} == {"fw_1", "fw_2"}

    propagation = _read_csv(tmp_path / "out" / "vulnerability_propagation_summary.csv")
    assert propagation[0]["vulnerability_id"] == "CVE-2020-0001"
    assert propagation[0]["vendor_count"] == "1"
    assert propagation[0]["firmware_count"] == "2"

    reuse = _read_csv(tmp_path / "out" / "component_reuse_summary.csv")
    openssl = next(row for row in reuse if row["canonical_id"] == "component:openssl")
    assert openssl["firmware_count"] == "3"
    assert openssl["vulnerability_count"] == "1"

    edge_rows = [json.loads(line) for line in (tmp_path / "out" / "edges.jsonl").read_text(encoding="utf-8").splitlines()]
    product_cve = next(row for row in edge_rows if row["source"].startswith("product:") and row["target"] == "cve:CVE-2020-0001")
    assert product_cve["patch_delay_days_median"] == 152
    assert product_cve["survival_days_median"] == 60


def test_graph_artifact_cli(tmp_path, capsys):
    timeline_run, vuln_run = _minimal_graph_inputs(tmp_path)
    out = tmp_path / "out"

    assert (
        main(
            [
                "graph-artifact-run",
                "--timeline-run-dir",
                str(timeline_run),
                "--vulnerability-mapping-dir",
                str(vuln_run),
                "--output-dir",
                str(out),
                "--top-n",
                "3",
            ]
        )
        == 0
    )
    result = json.loads(capsys.readouterr().out)
    assert result["summary_json"].endswith("propagation_graph_summary.json")
    assert (out / "neo4j" / "edges.csv").exists()


def _minimal_graph_inputs(tmp_path):
    timeline_run = tmp_path / "timeline"
    vuln_run = tmp_path / "vulns"
    timeline_run.mkdir()
    vuln_run.mkdir()
    _write_csv(timeline_run / "timeline_releases.csv", [_release("fw_1", "1.0.0", "2020-01-01")])
    _write_csv(timeline_run / "component_version_evolution.csv", [_evolution("fw_1", "1.0.0", "2020-01-01", "OpenSSL", "component:openssl", "1.0.1u")])
    _write_csv(timeline_run / "patch_delays.csv", [{**_patch_base(), "patch_status": "UNPATCHED", "patch_delay_days": ""}])
    _write_csv(timeline_run / "vulnerability_survival.csv", [{**_patch_base(), "mapping_statuses": json.dumps(["CONFIRMED"]), "survival_days": "", "still_present_latest": True}])
    _write_jsonl(vuln_run / "merged_vulnerability_mappings.jsonl", [_mapping("fw_1", "OpenSSL", "component:openssl", "1.0.1u", "CVE-2020-0001")])
    return timeline_run, vuln_run


def _release(record_id, firmware_version, release_date):
    return {
        "timeline_key": "ACME::RouterX::RX-1",
        "vendor": "ACME",
        "product": "RouterX",
        "model": "RX-1",
        "record_id": record_id,
        "firmware_version": firmware_version,
        "release_date": release_date,
        "collected_at": "2026-06-01T12:00:00+00:00",
        "sort_index": 0,
        "component_count": 1,
    }


def _evolution(record_id, firmware_version, release_date, component, canonical_id, version):
    return {
        "timeline_key": "ACME::RouterX::RX-1",
        "vendor": "ACME",
        "product": "RouterX",
        "model": "RX-1",
        "canonical_component": component,
        "canonical_id": canonical_id,
        "record_id": record_id,
        "firmware_version": firmware_version,
        "release_date": release_date,
        "component_version": version,
        "confidence": 0.98,
        "normalized_id": f"norm_{record_id}_{canonical_id}",
    }


def _patch_base():
    return {
        "vendor": "ACME",
        "product": "RouterX",
        "model": "RX-1",
        "canonical_component": "OpenSSL",
        "canonical_id": "component:openssl",
        "vulnerability_id": "CVE-2020-0001",
        "patch_basis": "fixture",
        "first_affected_record_id": "fw_1",
        "first_affected_firmware_version": "1.0.0",
        "first_seen": "2020-01-01",
        "last_affected_record_id": "fw_2",
        "last_affected_firmware_version": "1.1.0",
        "last_seen": "2020-03-01",
        "affected_firmware_count": 2,
        "affected_versions": json.dumps(["1.0.1u"]),
        "max_mapping_confidence": 0.96,
        "severity": "HIGH",
        "published_at": "2020-02-01",
        "kev": False,
    }


def _normalized(index, record_id, name, canonical_id, version):
    return {
        "normalization_index": index,
        "record_id": record_id,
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


def _mapping(record_id, name, canonical_id, version, vulnerability_id):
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
        "published_at": "2020-02-01",
        "kev": False,
    }


def _write_csv(path, rows):
    fieldnames = list(rows[0])
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)


def _write_jsonl(path, rows):
    with path.open("w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, sort_keys=True) + "\n")


def _read_csv(path):
    with path.open(encoding="utf-8") as handle:
        return list(csv.DictReader(handle))
