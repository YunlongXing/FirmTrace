import csv
import importlib.util
import json
from pathlib import Path
import sys


def _load_module():
    script = Path(__file__).resolve().parents[1] / "scripts" / "generate_robustness_package.py"
    spec = importlib.util.spec_from_file_location("generate_robustness_package", script)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def test_generate_robustness_package_writes_sensitivity_tables(tmp_path):
    module = _load_module()
    raw = _measurement_dir(
        tmp_path / "raw",
        rq2={"vulnerability_id": "CVE-RAW", "vendor_count": "7", "firmware_count": "700", "propagation_span_days": "7000"},
        rq3={"vulnerability_id": "CVE-LONG", "survival_days": "3000", "affected_firmware_count": "5"},
        rq4={"vendor": "QNAP", "median_patch_delay_days": "100", "unpatched_vulnerability_count": "20"},
        rq5=[
            {"canonical_component": "OpenSSL", "vendor_count": "9", "product_count": "100", "firmware_count": "4000", "vulnerability_count": "200"},
            {"canonical_component": "Linux kernel", "vendor_count": "8", "product_count": "50", "firmware_count": "3000", "vulnerability_count": "100"},
        ],
    )
    primary = _measurement_dir(
        tmp_path / "primary",
        rq2={"vulnerability_id": "CVE-PRIMARY", "vendor_count": "6", "firmware_count": "124", "propagation_span_days": "5137"},
        rq3={"vulnerability_id": "CVE-CLEAN", "survival_days": "1739", "affected_firmware_count": "3"},
        rq4={"vendor": "Linksys", "median_patch_delay_days": "677", "unpatched_vulnerability_count": "272"},
        rq5=[
            {"canonical_component": "OpenSSL", "vendor_count": "9", "product_count": "100", "firmware_count": "4000", "vulnerability_count": "200"},
            {"canonical_component": "curl", "vendor_count": "6", "product_count": "80", "firmware_count": "800", "vulnerability_count": "50"},
        ],
    )
    cp = _measurement_dir(
        tmp_path / "confirmed_potential",
        rq2={"vulnerability_id": "CVE-UPPER", "vendor_count": "8", "firmware_count": "900", "propagation_span_days": "6000"},
    )
    date_dir = tmp_path / "date"
    _write_csv(
        date_dir / "date_quality_sensitivity_summary.csv",
        [
            {"profile": "all_dates", "survival_observation_count": "10", "survival_max_days": "3000", "survival_median_days": "50", "patch_delay_rows": "8", "patch_delay_median_days": "10", "published_patch_delay_median_days": "20"},
            {"profile": "confidence_ge_0_7", "survival_observation_count": "8", "survival_max_days": "2000", "survival_median_days": "40", "patch_delay_rows": "6", "patch_delay_median_days": "12", "published_patch_delay_median_days": "22"},
            {"profile": "conservative_no_embedded_pre2010", "survival_observation_count": "7", "survival_max_days": "1739", "survival_median_days": "35", "patch_delay_rows": "5", "patch_delay_median_days": "13", "published_patch_delay_median_days": "23"},
        ],
    )
    vendor_dir = tmp_path / "vendor"
    _write_csv(
        vendor_dir / "vendor_dominance_summary.csv",
        [
            {"vendor": "QNAP", "firmware_count": "1000", "firmware_cve_share_pct": "50.00"},
            {"vendor": "Linksys", "firmware_count": "100", "firmware_cve_share_pct": "5.00"},
        ],
    )
    _write_csv(
        vendor_dir / "leave_one_vendor_out.csv",
        [
            {"excluded_vendor": "ALL", "top_component": "OpenSSL", "top_vulnerability": "CVE-PRIMARY"},
            {"excluded_vendor": "QNAP", "top_component": "OpenSSL", "top_vulnerability": "CVE-OTHER"},
            {"excluded_vendor": "Linksys", "top_component": "OpenSSL", "top_vulnerability": "CVE-PRIMARY"},
        ],
    )
    _write_csv(vendor_dir / "vendor_balanced_component_reuse.csv", [{"canonical_component": "OpenSSL"}])
    _write_csv(vendor_dir / "vendor_balanced_vulnerability_propagation.csv", [{"vulnerability_id": "CVE-PRIMARY"}])
    vuln = tmp_path / "vuln.json"
    _write_json(vuln, {"mapping_status_counts": {"CONFIRMED": 10, "POTENTIAL": 2}, "unique_vulnerabilities": 4})
    norm = tmp_path / "norm.json"
    _write_json(norm, {"top1_rows": 20, "versioned_top1_rows": 12})

    summary = module.generate_robustness_package(
        output_dir=tmp_path / "out",
        name="fixture_robustness",
        raw_measurement_dir=raw,
        primary_measurement_dir=primary,
        confirmed_potential_measurement_dir=cp,
        date_quality_dir=date_dir,
        vendor_sensitivity_dir=vendor_dir,
        vulnerability_summary=vuln,
        normalization_summary=norm,
    )

    assert summary["overview_rows"] == 7
    overview = _read_csv(tmp_path / "out" / "robustness_overview.csv")
    assert overview[0]["analysis"] == "RQ2 date bounding"
    assert "CVE-PRIMARY" in overview[0]["variant_result"]
    stability = _read_csv(tmp_path / "out" / "vendor_leave_one_out_stability.csv")
    component = next(row for row in stability if row["metric"] == "top_component")
    vulnerability = next(row for row in stability if row["metric"] == "top_vulnerability")
    assert component["stable_rows"] == "2"
    assert vulnerability["stable_rows"] == "1"
    userspace = _read_csv(tmp_path / "out" / "userspace_vs_all_components.csv")
    assert {row["profile"] for row in userspace} == {"all_components", "userspace_only"}
    readme = (tmp_path / "out" / "ROBUSTNESS_PACKAGE.md").read_text(encoding="utf-8")
    assert "confirmed_potential" in readme


def _measurement_dir(root: Path, *, rq2=None, rq3=None, rq4=None, rq5=None):
    csv_dir = root / "csv"
    csv_dir.mkdir(parents=True)
    _write_json(root / "summary.json", {"reports": {}})
    _write_csv(csv_dir / "rq1_component_reuse.csv", [{"canonical_component": "OpenSSL", "vendor_count": "9", "firmware_count": "4000"}])
    _write_csv(csv_dir / "rq2_vulnerability_propagation.csv", [rq2 or {}])
    _write_csv(csv_dir / "rq3_vulnerability_survival.csv", [rq3 or {}])
    _write_csv(csv_dir / "rq4_vendor_patch_delay.csv", [rq4 or {}])
    _write_csv(csv_dir / "rq5_dominant_components.csv", rq5 or [{"canonical_component": "OpenSSL"}])
    return root


def _write_json(path, payload):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, sort_keys=True), encoding="utf-8")


def _write_csv(path, rows):
    path.parent.mkdir(parents=True, exist_ok=True)
    fields = []
    for row in rows:
        for key in row:
            if key not in fields:
                fields.append(key)
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)


def _read_csv(path):
    with path.open(newline="", encoding="utf-8") as handle:
        return list(csv.DictReader(handle))
