import csv
import importlib.util
import json
from pathlib import Path
import sys


def _load_clean_module():
    script = Path(__file__).resolve().parents[1] / "scripts" / "generate_clean_rq_measurements.py"
    spec = importlib.util.spec_from_file_location("generate_clean_rq_measurements", script)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def test_clean_rq_measurements_filters_audited_outliers_and_recomputes_patch_delay(tmp_path):
    module = _load_clean_module()
    timeline_dir = tmp_path / "timeline"
    quality_dir = tmp_path / "quality"
    timeline_dir.mkdir()
    quality_dir.mkdir()

    _write_csv(
        timeline_dir / "vulnerability_survival.csv",
        [
            _survival_row(
                "ACME",
                "Router",
                "R1",
                "OpenSSL",
                "CVE-OUTLIER",
                "fw_old",
                "fw_new",
                9000,
            ),
            _survival_row(
                "ACME",
                "Router",
                "R1",
                "zlib",
                "CVE-CLEAN",
                "fw_mid",
                "fw_new",
                120,
            ),
            _survival_row(
                "BETA",
                "Gateway",
                "G1",
                "curl",
                "CVE-LONG",
                "fw_b1",
                "fw_b2",
                240,
            ),
        ],
    )
    _write_csv(
        timeline_dir / "patch_delays.csv",
        [
            _patch_row(
                "ACME",
                "Router",
                "R1",
                "OpenSSL",
                "CVE-OUTLIER",
                "fw_old",
                "fw_new",
                "PATCHED_CLEAN_VERSION",
                9000,
                8800,
            ),
            _patch_row(
                "ACME",
                "Router",
                "R1",
                "zlib",
                "CVE-CLEAN",
                "fw_mid",
                "fw_new",
                "PATCHED_CLEAN_VERSION",
                20,
                10,
            ),
            _patch_row(
                "BETA",
                "Gateway",
                "G1",
                "curl",
                "CVE-LONG",
                "fw_b1",
                "fw_b2",
                "UNPATCHED",
                "",
                "",
            ),
        ],
    )
    _write_csv(
        quality_dir / "survival_outlier_audit.csv",
        [
            {
                "vendor": "ACME",
                "product": "Router",
                "model": "R1",
                "component": "OpenSSL",
                "vulnerability_id": "CVE-OUTLIER",
                "first_record_id": "fw_old",
                "last_record_id": "fw_new",
                "recommendation": "exclude_or_recompute_without_first_date",
            }
        ],
    )

    result = module.run_clean_rq_measurements(
        timeline_dir=timeline_dir,
        quality_check_dir=quality_dir,
        output_dir=tmp_path / "clean",
        top_n=10,
        name="fixture_clean",
    )

    rq3 = _read_csv(result.csv_paths["rq3_vulnerability_survival_clean"])
    assert rq3[0]["vulnerability_id"] == "CVE-LONG"
    assert {row["vulnerability_id"] for row in rq3} == {"CVE-LONG", "CVE-CLEAN"}

    rq4 = _read_csv(result.csv_paths["rq4_vendor_patch_delay_clean"])
    acme = next(row for row in rq4 if row["vendor"] == "ACME")
    assert acme["patched_vulnerability_count"] == "1"
    assert acme["median_patch_delay_days"] == "20"
    assert acme["median_published_patch_delay_days"] == "10"

    summary = json.loads(result.summary_path.read_text(encoding="utf-8"))
    assert summary["removed_counts"]["survival_rows"] == 1
    assert summary["removed_counts"]["patch_delay_rows"] == 1
    assert summary["clean_statistics"]["max_survival_days"] == 240.0
    assert "<svg" in result.figure_paths["rq3_vulnerability_survival_clean"].read_text(encoding="utf-8")


def _survival_row(vendor, product, model, component, cve, first_record, last_record, days):
    return {
        "vendor": vendor,
        "product": product,
        "model": model,
        "canonical_component": component,
        "canonical_id": f"component:{component.casefold()}",
        "vulnerability_id": cve,
        "mapping_statuses": "[\"CONFIRMED\"]",
        "first_affected_record_id": first_record,
        "first_affected_firmware_version": "1.0",
        "first_seen": "2020-01-01",
        "last_affected_record_id": last_record,
        "last_affected_firmware_version": "2.0",
        "last_seen": "2020-05-01",
        "survival_days": days,
        "affected_firmware_count": 2,
        "affected_versions": "[\"1.0\"]",
        "still_present_latest": True,
        "max_mapping_confidence": 0.9,
        "severity": "HIGH",
        "published_at": "2020-01-01",
        "kev": False,
    }


def _patch_row(vendor, product, model, component, cve, first_record, last_record, status, delay, published_delay):
    return {
        "vendor": vendor,
        "product": product,
        "model": model,
        "canonical_component": component,
        "canonical_id": f"component:{component.casefold()}",
        "vulnerability_id": cve,
        "patch_status": status,
        "patch_basis": "fixture",
        "first_affected_record_id": first_record,
        "first_affected_firmware_version": "1.0",
        "first_seen": "2020-01-01",
        "last_affected_record_id": last_record,
        "last_affected_firmware_version": "2.0",
        "last_seen": "2020-05-01",
        "first_clean_record_id": "fw_clean",
        "first_clean_firmware_version": "3.0",
        "first_clean_release_date": "2020-06-01",
        "clean_component_version": "3.0",
        "patch_delay_days": delay,
        "published_patch_delay_days": published_delay,
        "published_patch_delay_basis": "fixture",
        "affected_firmware_count": 2,
        "affected_versions": "[\"1.0\"]",
        "max_mapping_confidence": 0.9,
        "severity": "HIGH",
        "published_at": "2020-01-01",
        "kev": False,
    }


def _write_csv(path, rows):
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


def _read_csv(path):
    with path.open(newline="", encoding="utf-8") as handle:
        return list(csv.DictReader(handle))
