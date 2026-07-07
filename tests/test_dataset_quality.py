import csv
import json

from firmtrace.cli import main
from firmtrace.evaluation.dataset_quality import generate_dataset_quality_artifacts


def test_dataset_quality_artifacts_generate_vendor_table(tmp_path):
    inputs = _write_quality_inputs(tmp_path)
    out = tmp_path / "quality"

    summary = generate_dataset_quality_artifacts(output_dir=out, name="fixture_quality", **inputs)

    assert summary["name"] == "fixture_quality"
    assert summary["summary"]["analysis_vendor_count"] == 2
    assert summary["summary"]["excluded_nonanalysis_vendors"] == ["Zyxel"]
    assert summary["summary"]["analysis_firmware"] == 3

    rows = _read_csv(out / "dataset_quality_by_vendor.csv")
    acme = next(row for row in rows if row["vendor"] == "ACME")
    assert acme["analysis_firmware"] == "2"
    assert acme["product_timelines"] == "1"
    assert acme["release_date_coverage_pct"] == "50.0"
    assert acme["extraction_usable_pct"] == "100.0"
    assert acme["component_coverage_pct"] == "50.0"
    assert acme["normalized_rows"] == "3"
    assert acme["versioned_normalized_rows"] == "2"
    assert acme["canonical_components"] == "2"
    assert acme["confirmed_cves"] == "2"
    assert acme["patch_delay_computed_pct"] == "50.0"
    assert acme["median_patch_delay_days"] == "152.0"

    assert "\\begin{table*}" in (out / "dataset_quality_by_vendor.tex").read_text(encoding="utf-8")
    assert "| Vendor |" in (out / "dataset_quality_by_vendor.md").read_text(encoding="utf-8")


def test_dataset_quality_cli(tmp_path, capsys):
    inputs = _write_quality_inputs(tmp_path)
    out = tmp_path / "cli-quality"
    argv = [
        "dataset-quality-artifact-run",
        "--output-dir",
        str(out),
        "--name",
        "cli_quality",
    ]
    for option, path in inputs.items():
        argv.extend(["--" + option.replace("_", "-"), str(path)])

    assert main(argv) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["csv"].endswith("dataset_quality_by_vendor.csv")
    assert (out / "dataset_quality_summary.json").exists()


def _write_quality_inputs(tmp_path):
    timeline_releases = tmp_path / "timeline_releases.csv"
    patch_delays = tmp_path / "patch_delays.csv"
    vendor_patch_delay_summary = tmp_path / "vendor_patch_delay_summary.csv"
    firmware_cve_index = tmp_path / "firmware_cve_index.csv"
    extraction_by_vendor = tmp_path / "extraction_by_vendor.csv"
    component_coverage_by_vendor = tmp_path / "component_coverage_by_vendor.csv"
    normalization_coverage_by_vendor = tmp_path / "normalization_coverage_by_vendor.csv"
    normalized_top1_components = tmp_path / "normalized_top1_components.csv"
    component_quality_by_vendor = tmp_path / "component_quality_by_vendor.csv"

    _write_csv(
        timeline_releases,
        [
            _release("fw_1", "ACME", "RouterX", "RX-1", "2020-01-01"),
            _release("fw_2", "ACME", "RouterX", "RX-1", ""),
            _release("fw_3", "BETA", "Gateway", "GW-1", "2021-03-01"),
        ],
    )
    _write_csv(
        patch_delays,
        [
            {"vendor": "ACME", "patch_status": "PATCHED_CLEAN_VERSION", "patch_delay_days": 152},
            {"vendor": "ACME", "patch_status": "UNPATCHED", "patch_delay_days": ""},
            {"vendor": "BETA", "patch_status": "UNPATCHED", "patch_delay_days": ""},
        ],
    )
    _write_csv(
        vendor_patch_delay_summary,
        [
            {
                "vendor": "ACME",
                "patched_vulnerability_count": 1,
                "unknown_vulnerability_count": 0,
                "unpatched_vulnerability_count": 1,
                "median_patch_delay_days": 152,
                "mean_patch_delay_days": 152,
                "max_patch_delay_days": 152,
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
                "product_count": 1,
                "vulnerability_count": 1,
            },
        ],
    )
    _write_csv(
        firmware_cve_index,
        [
            {"vendor": "ACME", "record_id": "fw_1", "vulnerability_id": "CVE-2020-0001"},
            {"vendor": "ACME", "record_id": "fw_2", "vulnerability_id": "CVE-2020-0001"},
            {"vendor": "ACME", "record_id": "fw_2", "vulnerability_id": "CVE-2020-0002"},
            {"vendor": "BETA", "record_id": "fw_3", "vulnerability_id": "CVE-2020-0003"},
        ],
    )
    _write_csv(
        extraction_by_vendor,
        [
            {"vendor": "ACME", "total": 4, "full": 3, "partial": 1, "failed": 0, "full_rate": 0.75, "usable_rate": 1.0},
            {"vendor": "BETA", "total": 2, "full": 1, "partial": 0, "failed": 1, "full_rate": 0.5, "usable_rate": 0.5},
            {"vendor": "Zyxel", "total": 1, "full": 1, "partial": 0, "failed": 0, "full_rate": 1.0, "usable_rate": 1.0},
        ],
    )
    _write_csv(
        component_coverage_by_vendor,
        [
            {
                "vendor": "ACME",
                "firmware_total": 4,
                "firmware_with_components": 2,
                "missing_source": 0,
                "errors": 0,
                "components_detected": 3,
                "avg_components_per_firmware": 0.75,
                "coverage_rate": 0.5,
            },
            {
                "vendor": "BETA",
                "firmware_total": 2,
                "firmware_with_components": 1,
                "missing_source": 0,
                "errors": 0,
                "components_detected": 1,
                "avg_components_per_firmware": 0.5,
                "coverage_rate": 0.5,
            },
        ],
    )
    _write_csv(
        component_quality_by_vendor,
        [
            {
                "vendor": "ACME",
                "firmware_total": 4,
                "firmware_with_components": 2,
                "firmware_without_components": 2,
                "identification_rows": 3,
                "suspicious_version_rows": 0,
                "unknown_version_rows": 1,
                "avg_components_per_firmware": 0.75,
            }
        ],
    )
    _write_csv(
        normalization_coverage_by_vendor,
        [
            {
                "vendor": "ACME",
                "identification_rows": 3,
                "top1_rows": 3,
                "exact_alias_rows": 3,
                "fuzzy_alias_rows": 0,
                "unknown_rows": 0,
                "unknown_version_rows": 1,
                "unmatched_rows": 0,
                "coverage_rate": 1.0,
            },
            {
                "vendor": "BETA",
                "identification_rows": 1,
                "top1_rows": 1,
                "exact_alias_rows": 1,
                "fuzzy_alias_rows": 0,
                "unknown_rows": 0,
                "unknown_version_rows": 0,
                "unmatched_rows": 0,
                "coverage_rate": 1.0,
            },
        ],
    )
    _write_csv(
        normalized_top1_components,
        [
            _normalized("ACME", "fw_1", "OpenSSL", "1.0.1u"),
            _normalized("ACME", "fw_1", "zlib", "unknown"),
            _normalized("ACME", "fw_2", "OpenSSL", "1.0.2"),
            _normalized("BETA", "fw_3", "zlib", "1.2.11"),
        ],
    )
    return {
        "timeline_releases": timeline_releases,
        "patch_delays": patch_delays,
        "vendor_patch_delay_summary": vendor_patch_delay_summary,
        "firmware_cve_index": firmware_cve_index,
        "extraction_by_vendor": extraction_by_vendor,
        "component_coverage_by_vendor": component_coverage_by_vendor,
        "normalization_coverage_by_vendor": normalization_coverage_by_vendor,
        "normalized_top1_components": normalized_top1_components,
        "component_quality_by_vendor": component_quality_by_vendor,
    }


def _release(record_id, vendor, product, model, release_date):
    return {
        "timeline_key": f"{vendor}::{product}::{model}",
        "vendor": vendor,
        "product": product,
        "model": model,
        "record_id": record_id,
        "firmware_version": "1.0.0",
        "release_date": release_date,
        "collected_at": "",
        "sort_index": 0,
        "component_count": 1,
    }


def _normalized(vendor, record_id, component, version):
    return {
        "vendor": vendor,
        "record_id": record_id,
        "canonical_component": component,
        "canonical_id": f"component:{component.casefold()}",
        "raw_version": version,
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
