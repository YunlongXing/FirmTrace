import csv
import importlib.util
import json
from pathlib import Path
import sys


def _load_module():
    script = Path(__file__).resolve().parents[1] / "scripts" / "generate_sensitivity_ablation_summary.py"
    spec = importlib.util.spec_from_file_location("generate_sensitivity_ablation_summary", script)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def test_sensitivity_ablation_summary_writes_rows(tmp_path):
    module = _load_module()
    date_quality = _csv(
        tmp_path / "date.csv",
        [
            {
                "profile": "all_dates",
                "survival_observation_count": "10",
                "survival_max_days": "20",
                "patch_delay_rows": "8",
                "patch_delay_median_days": "2",
            }
        ],
    )
    variant = tmp_path / "rq2_variant"
    (variant / "csv").mkdir(parents=True)
    _json(
        variant / "summary.json",
        {
            "filters": {"min_date_confidence": 0.7, "max_published_date": "2025-12-31"},
            "clean_counts": {"firmware_cve_rows": 7},
        },
    )
    _csv(
        variant / "csv" / "rq2_vulnerability_propagation_clean_date_bounded.csv",
        [{"vulnerability_id": "CVE-1", "vendor_count": "2", "product_count": "3", "firmware_count": "4"}],
    )
    vuln = _json(
        tmp_path / "vuln.json",
        {
            "mapping_status_counts": {"CONFIRMED": 5, "POTENTIAL": 1},
            "unique_vulnerabilities": 4,
            "mapping_rows": 6,
            "removed_mapping_rows": 2,
            "source_mapping_rows": 8,
        },
    )
    norm = _json(
        tmp_path / "norm.json",
        {"top1_rows": 10, "versioned_top1_rows": 6, "unknown_version_top1_rows": 4},
    )
    meas = tmp_path / "meas"
    (meas / "csv").mkdir(parents=True)
    _csv(
        meas / "csv" / "rq5_dominant_components.csv",
        [{"canonical_component": "OpenSSL", "firmware_count": "5", "vendor_count": "2", "product_count": "3", "vulnerability_count": "4"}],
    )

    summary = module.generate_sensitivity_ablation_summary(
        output_dir=tmp_path / "out",
        name="test_ablation",
        date_quality_summary=date_quality,
        rq2_variant_dirs=[variant],
        vulnerability_summary=vuln,
        normalization_summary=norm,
        measurement_dir=meas,
    )

    assert summary["rows"] == 6
    rows = _read_csv(tmp_path / "out" / "sensitivity_ablation_summary.csv")
    assert rows[1]["analysis"] == "RQ2 propagation"


def _json(path, payload):
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


def _csv(path, rows):
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
    return path


def _read_csv(path):
    with path.open(newline="", encoding="utf-8") as handle:
        return list(csv.DictReader(handle))
