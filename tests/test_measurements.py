import csv
import json

from firmtrace.cli import main
from firmtrace.collection.records import FirmwareRecord
from firmtrace.evaluation.measurements import main as measurements_main
from firmtrace.measurements import MeasurementRunner
from firmtrace.normalization.records import NormalizedComponent
from firmtrace.storage import FirmwareRepository
from firmtrace.vulnerabilities.records import (
    VULNERABILITY_CONFIRMED,
    VulnerabilityEvidence,
    VulnerabilityMapping,
)


def test_measurement_runner_generates_reports_for_all_research_questions(tmp_path):
    repository = FirmwareRepository(str(tmp_path / "firmtrace.sqlite"))
    repository.init_schema()
    _seed_measurement_dataset(repository)

    bundle = MeasurementRunner(repository).run(tmp_path / "reports", top_n=10)

    assert bundle.summary_path.exists()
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
    openssl = next(row for row in rq1 if row["canonical_component"] == "OpenSSL")
    assert openssl["vendor_count"] == "2"
    assert openssl["firmware_count"] == "5"

    rq2 = _read_csv(bundle.csv_paths["rq2_vulnerability_propagation"])
    assert rq2[0]["vulnerability_id"] == "CVE-2020-0001"
    assert rq2[0]["vendor_count"] == "2"
    assert rq2[0]["firmware_count"] == "4"

    rq3 = _read_csv(bundle.csv_paths["rq3_vulnerability_survival"])
    assert rq3[0]["vendor"] == "BETA"
    assert rq3[0]["survival_days"] == "182"
    assert rq3[0]["still_present_latest"] == "true"

    rq4 = _read_csv(bundle.csv_paths["rq4_vendor_patch_delay"])
    acme = next(row for row in rq4 if row["vendor"] == "ACME")
    beta = next(row for row in rq4 if row["vendor"] == "BETA")
    assert acme["median_patch_delay_days"] == "152"
    assert beta["unpatched_vulnerability_count"] == "1"

    rq5 = _read_csv(bundle.csv_paths["rq5_dominant_components"])
    assert rq5[0]["canonical_component"] == "OpenSSL"
    assert rq5[0]["dominance_rank"] == "1"

    latex = bundle.latex_paths["rq2_vulnerability_propagation"].read_text(encoding="utf-8")
    figure = bundle.figure_paths["rq1_component_reuse"].read_text(encoding="utf-8")
    assert "\\begin{table}" in latex
    assert "<svg" in figure


def test_measurements_cli_and_standalone_entry_point(tmp_path, capsys):
    db = tmp_path / "firmtrace.sqlite"
    repository = FirmwareRepository(str(db))
    repository.init_schema()
    _seed_measurement_dataset(repository)

    out = tmp_path / "cli-reports"
    assert main(["--db", str(db), "measurements", "--output-dir", str(out), "--top-n", "5"]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["summary"].endswith("summary.json")
    assert (out / "figures" / "rq5_dominant_components.svg").exists()

    standalone = tmp_path / "standalone-reports"
    assert measurements_main(["--db", str(db), "--output-dir", str(standalone), "--top-n", "5"]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["csv"]["rq4_vendor_patch_delay"].endswith("rq4_vendor_patch_delay.csv")
    assert (standalone / "latex" / "rq1_component_reuse.tex").exists()


def _read_csv(path):
    with path.open(encoding="utf-8") as handle:
        return list(csv.DictReader(handle))


def _seed_measurement_dataset(repository):
    records = [
        _firmware("ACME", "RouterX", "RX-1", "1.0.0", "2020-01-01", "a"),
        _firmware("ACME", "RouterX", "RX-1", "1.1.0", "2020-03-01", "b"),
        _firmware("ACME", "RouterX", "RX-1", "1.2.0", "2020-06-01", "c"),
        _firmware("BETA", "Gateway", "GW-5", "5.0.0", "2020-02-01", "d"),
        _firmware("BETA", "Gateway", "GW-5", "5.1.0", "2020-08-01", "e"),
    ]
    repository.ingest_records("fixture", "ACME", records[:3])
    repository.ingest_records("fixture", "BETA", records[3:])
    repository.store_normalized_components(
        [
            _normalized(records[0].record_id, "OpenSSL", "component:openssl", "1.0.1u", 0.98),
            _normalized(records[1].record_id, "OpenSSL", "component:openssl", "1.0.1u", 0.98),
            _normalized(records[2].record_id, "OpenSSL", "component:openssl", "1.0.2", 0.99),
            _normalized(records[2].record_id, "zlib", "component:zlib", "1.2.11", 0.91),
            _normalized(records[3].record_id, "OpenSSL", "component:openssl", "1.0.1u", 0.97),
            _normalized(records[4].record_id, "OpenSSL", "component:openssl", "1.0.1u", 0.97),
            _normalized(records[4].record_id, "BusyBox", "component:busybox", "1.31.1", 0.95),
        ]
    )
    repository.store_vulnerability_mappings(
        [
            _mapping(records[0].record_id, "OpenSSL", "component:openssl", "1.0.1u", "CVE-2020-0001"),
            _mapping(records[1].record_id, "OpenSSL", "component:openssl", "1.0.1u", "CVE-2020-0001"),
            _mapping(records[3].record_id, "OpenSSL", "component:openssl", "1.0.1u", "CVE-2020-0001"),
            _mapping(records[4].record_id, "OpenSSL", "component:openssl", "1.0.1u", "CVE-2020-0001"),
        ]
    )
    return records


def _firmware(vendor, product, model, version, release_date, digest_prefix):
    return FirmwareRecord(
        vendor=vendor,
        product=product,
        model=model,
        firmware_version=version,
        release_date=release_date,
        download_url=f"https://downloads.example.test/{vendor}-{model}-{version}.bin",
        sha256=digest_prefix * 64,
        file_size=4096,
        collected_at="2026-06-01T12:00:00+00:00",
        source_url="https://downloads.example.test/",
        plugin_name="fixture",
    )


def _normalized(record_id, name, canonical_id, version, confidence):
    return NormalizedComponent(
        raw_name=name,
        raw_version=version,
        canonical_component=name,
        canonical_id=canonical_id,
        purl=f"pkg:generic/{name.casefold()}@{version}",
        cpe=None,
        aliases=[name, name.casefold()],
        confidence=confidence,
        rank=1,
        match_type="exact_alias",
        match_score=1.0,
        record_id=record_id,
        normalized_at="2026-06-01T12:00:00+00:00",
    )


def _mapping(record_id, name, canonical_id, version, vulnerability_id):
    return VulnerabilityMapping(
        canonical_component=name,
        canonical_id=canonical_id,
        version=version,
        vulnerability_id=vulnerability_id,
        mapping_status=VULNERABILITY_CONFIRMED,
        match_method="nvd_cpe_exact",
        confidence=0.96,
        evidence=[
            VulnerabilityEvidence(
                source="nvd",
                vulnerability_id=vulnerability_id,
                match_method="nvd_cpe_exact",
                confidence=0.96,
                version=version,
            )
        ],
        record_id=record_id,
        purl=f"pkg:generic/{name.casefold()}@{version}",
        component_confidence=0.98,
        severity="HIGH",
        published_at="2020-02-01",
        mapped_at="2026-06-01T12:00:00+00:00",
    )
