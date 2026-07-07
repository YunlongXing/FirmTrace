import csv
import json

from firmtrace.cli import main
from firmtrace.measurements import ArtifactMeasurementRunner


def test_artifact_measurement_runner_generates_rq_reports(tmp_path):
    graph_dir, timeline_dir = _write_measurement_inputs(tmp_path)

    bundle = ArtifactMeasurementRunner().run(
        graph_run_dir=str(graph_dir),
        timeline_run_dir=str(timeline_dir),
        output_dir=tmp_path / "reports",
        top_n=10,
        name="fixture_measurements",
    )

    assert set(bundle.csv_paths) == {
        "rq1_component_reuse",
        "rq2_vulnerability_propagation",
        "rq3_vulnerability_survival",
        "rq4_vendor_patch_delay",
        "rq5_dominant_components",
    }
    for path in list(bundle.csv_paths.values()) + list(bundle.latex_paths.values()) + list(bundle.figure_paths.values()):
        assert path.exists()
        assert path.read_text(encoding="utf-8")

    rq1 = _read_csv(bundle.csv_paths["rq1_component_reuse"])
    assert rq1[0]["canonical_component"] == "OpenSSL"
    assert rq1[0]["vendor_count"] == "2"

    rq2 = _read_csv(bundle.csv_paths["rq2_vulnerability_propagation"])
    assert rq2[0]["vulnerability_id"] == "CVE-2020-0001"
    assert rq2[0]["first_seen"] == "2020-01-01"
    assert rq2[0]["last_seen"] == "2020-06-01"
    assert rq2[0]["propagation_span_days"] == "152"

    rq3 = _read_csv(bundle.csv_paths["rq3_vulnerability_survival"])
    assert rq3[0]["vulnerability_id"] == "CVE-2020-0002"
    assert rq3[0]["survival_days"] == "365"

    rq4 = _read_csv(bundle.csv_paths["rq4_vendor_patch_delay"])
    assert rq4[0]["vendor"] == "ACME"
    assert rq4[0]["median_patch_delay_days"] == "152"
    assert rq4[0]["median_published_patch_delay_days"] == "121"
    assert rq4[0]["unknown_vulnerability_count"] == "1"

    rq5 = _read_csv(bundle.csv_paths["rq5_dominant_components"])
    assert rq5[0]["dominance_rank"] == "1"
    assert rq5[0]["canonical_component"] == "OpenSSL"

    summary = json.loads(bundle.summary_path.read_text(encoding="utf-8"))
    assert summary["name"] == "fixture_measurements"
    assert summary["input_counts"]["firmware_cve_index"] == 3
    assert "\\begin{table}" in bundle.latex_paths["rq4_vendor_patch_delay"].read_text(encoding="utf-8")
    assert "<svg" in bundle.figure_paths["rq5_dominant_components"].read_text(encoding="utf-8")


def test_artifact_measurement_cli(tmp_path, capsys):
    graph_dir, timeline_dir = _write_measurement_inputs(tmp_path)
    out = tmp_path / "cli-reports"

    assert (
        main(
            [
                "measurements-artifact-run",
                "--graph-run-dir",
                str(graph_dir),
                "--timeline-run-dir",
                str(timeline_dir),
                "--output-dir",
                str(out),
                "--top-n",
                "5",
            ]
        )
        == 0
    )
    result = json.loads(capsys.readouterr().out)
    assert result["summary"].endswith("summary.json")
    assert (out / "csv" / "rq2_vulnerability_propagation.csv").exists()
    assert (out / "figures" / "rq1_component_reuse.svg").exists()


def test_artifact_measurement_runner_accepts_large_csv_fields(tmp_path):
    graph_dir, timeline_dir = _write_measurement_inputs(tmp_path)
    large_versions = json.dumps(["1.0." + ("x" * 140_000)])
    rows = _read_csv(graph_dir / "component_reuse_summary.csv")
    rows[0]["versions"] = large_versions
    _write_csv(graph_dir / "component_reuse_summary.csv", rows)

    bundle = ArtifactMeasurementRunner().run(
        graph_run_dir=str(graph_dir),
        timeline_run_dir=str(timeline_dir),
        output_dir=tmp_path / "large-field-reports",
        top_n=5,
        name="large_field_fixture",
    )

    assert bundle.summary_path.exists()
    rq1 = _read_csv(bundle.csv_paths["rq1_component_reuse"])
    assert rq1[0]["canonical_component"] == "OpenSSL"


def _write_measurement_inputs(tmp_path):
    graph_dir = tmp_path / "graph"
    timeline_dir = tmp_path / "timeline"
    graph_dir.mkdir()
    timeline_dir.mkdir()
    _write_csv(
        graph_dir / "component_reuse_summary.csv",
        [
            {
                "canonical_component": "OpenSSL",
                "canonical_id": "component:openssl",
                "vendor_count": 2,
                "product_count": 3,
                "firmware_count": 5,
                "version_count": 2,
                "vulnerability_count": 4,
                "versions": json.dumps(["1.0.1u", "1.0.2"]),
                "vulnerabilities": json.dumps(["CVE-2020-0001"]),
            },
            {
                "canonical_component": "zlib",
                "canonical_id": "component:zlib",
                "vendor_count": 1,
                "product_count": 1,
                "firmware_count": 2,
                "version_count": 1,
                "vulnerability_count": 1,
                "versions": json.dumps(["1.2.11"]),
                "vulnerabilities": json.dumps(["CVE-2020-0002"]),
            },
        ],
    )
    _write_csv(
        graph_dir / "vulnerability_propagation_summary.csv",
        [
            {
                "vulnerability_id": "CVE-2020-0001",
                "vendor_count": 2,
                "product_count": 2,
                "firmware_count": 3,
                "component_count": 1,
                "severity": "HIGH",
                "published_at": "2020-02-01",
                "kev": False,
                "components": json.dumps(["OpenSSL"]),
            },
            {
                "vulnerability_id": "CVE-2020-0002",
                "vendor_count": 1,
                "product_count": 1,
                "firmware_count": 2,
                "component_count": 1,
                "severity": "MEDIUM",
                "published_at": "2020-03-01",
                "kev": False,
                "components": json.dumps(["zlib"]),
            },
        ],
    )
    _write_csv(
        graph_dir / "firmware_cve_index.csv",
        [
            _firmware_cve("CVE-2020-0001", "fw_1", "ACME", "2020-01-01"),
            _firmware_cve("CVE-2020-0001", "fw_2", "ACME", "2020-06-01"),
            _firmware_cve("CVE-2020-0002", "fw_3", "BETA", "2020-03-01"),
        ],
    )
    _write_csv(
        timeline_dir / "vulnerability_survival.csv",
        [
            {
                "vulnerability_id": "CVE-2020-0002",
                "vendor": "BETA",
                "product": "Gateway",
                "model": "GW-1",
                "canonical_component": "zlib",
                "canonical_id": "component:zlib",
                "first_seen": "2020-03-01",
                "last_seen": "2021-03-01",
                "survival_days": 365,
                "affected_firmware_count": 2,
                "still_present_latest": True,
            },
            {
                "vulnerability_id": "CVE-2020-0001",
                "vendor": "ACME",
                "product": "RouterX",
                "model": "RX-1",
                "canonical_component": "OpenSSL",
                "canonical_id": "component:openssl",
                "first_seen": "2020-01-01",
                "last_seen": "2020-03-01",
                "survival_days": 60,
                "affected_firmware_count": 2,
                "still_present_latest": False,
            },
        ],
    )
    _write_csv(
        timeline_dir / "vendor_patch_delay_summary.csv",
        [
            {
                "vendor": "ACME",
                "patched_vulnerability_count": 2,
                "unknown_vulnerability_count": 1,
                "unpatched_vulnerability_count": 0,
                "median_patch_delay_days": 152,
                "mean_patch_delay_days": 152,
                "max_patch_delay_days": 152,
                "published_delay_observation_count": 2,
                "median_published_patch_delay_days": 121,
                "mean_published_patch_delay_days": 121,
                "max_published_patch_delay_days": 121,
                "product_count": 1,
                "vulnerability_count": 2,
            },
            {
                "vendor": "BETA",
                "patched_vulnerability_count": 0,
                "unknown_vulnerability_count": 0,
                "unpatched_vulnerability_count": 1,
                "median_patch_delay_days": "",
                "mean_patch_delay_days": "",
                "max_patch_delay_days": "",
                "published_delay_observation_count": 0,
                "median_published_patch_delay_days": "",
                "mean_published_patch_delay_days": "",
                "max_published_patch_delay_days": "",
                "product_count": 1,
                "vulnerability_count": 1,
            },
        ],
    )
    return graph_dir, timeline_dir


def _firmware_cve(cve, record_id, vendor, release_date):
    return {
        "vulnerability_id": cve,
        "record_id": record_id,
        "vendor": vendor,
        "product": "RouterX",
        "model": "RX-1",
        "firmware_version": "1.0.0",
        "release_date": release_date,
        "components": json.dumps(["OpenSSL"]),
        "component_versions": json.dumps(["1.0.1u"]),
        "mapping_statuses": json.dumps(["CONFIRMED"]),
        "max_confidence": 0.96,
    }


def _write_csv(path, rows):
    fieldnames = list(rows[0])
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)


def _read_csv(path):
    with path.open(encoding="utf-8") as handle:
        return list(csv.DictReader(handle))
