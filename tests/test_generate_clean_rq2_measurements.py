import csv
import importlib.util
import json
from pathlib import Path
import sys


def _load_module():
    script = Path(__file__).resolve().parents[1] / "scripts" / "generate_clean_rq2_measurements.py"
    spec = importlib.util.spec_from_file_location("generate_clean_rq2_measurements", script)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def test_clean_rq2_filters_date_quality_and_publication_cutoff(tmp_path):
    module = _load_module()
    graph_dir = tmp_path / "graph"
    timeline_dir = tmp_path / "timeline"
    graph_dir.mkdir()
    timeline_dir.mkdir()

    _write_csv(
        timeline_dir / "timeline_releases.csv",
        [
            _release("fw_good_a", "ACME", "2020-01-01", "existing_metadata", "1.0"),
            _release("fw_good_b", "BETA", "2020-06-01", "existing_metadata", "0.9"),
            _release("fw_old", "ACME", "2005-01-01", "existing_metadata", "1.0"),
            _release("fw_low_conf", "ACME", "2021-01-01", "http_last_modified", "0.4"),
            _release("fw_future_cve", "ACME", "2021-06-01", "existing_metadata", "1.0"),
        ],
    )
    _write_csv(
        graph_dir / "vulnerability_propagation_summary.csv",
        [
            _propagation("CVE-2020-0001", "2020-04-01T00:00:00", "HIGH"),
            _propagation("CVE-2010-0001", "2010-01-01T00:00:00", "LOW"),
            _propagation("CVE-2026-0001", "2026-03-01T00:00:00", "MEDIUM"),
        ],
    )
    _write_csv(
        graph_dir / "firmware_cve_index.csv",
        [
            _firmware_cve("CVE-2020-0001", "fw_good_a", "ACME", "Router", "R1", "2020-01-01"),
            _firmware_cve("CVE-2020-0001", "fw_good_b", "BETA", "Gateway", "G1", "2020-06-01"),
            _firmware_cve("CVE-2010-0001", "fw_old", "ACME", "Router", "R1", "2005-01-01"),
            _firmware_cve("CVE-2020-0001", "fw_low_conf", "ACME", "Router", "R1", "2021-01-01"),
            _firmware_cve("CVE-2026-0001", "fw_future_cve", "ACME", "Router", "R1", "2021-06-01"),
        ],
    )

    result = module.run_clean_rq2_measurements(
        graph_dir=graph_dir,
        timeline_dir=timeline_dir,
        output_dir=tmp_path / "clean_rq2",
        max_published_date=module.date(2025, 12, 31),
        top_n=10,
    )

    rows = _read_csv(result.csv_paths["rq2_vulnerability_propagation_clean_date_bounded"])
    assert rows == [
        {
            "vulnerability_id": "CVE-2020-0001",
            "vendor_count": "2",
            "product_count": "2",
            "firmware_count": "2",
            "component_count": "1",
            "components": "OpenSSL",
            "first_seen": "2020-01-01",
            "last_seen": "2020-06-01",
            "propagation_span_days": "152",
            "severity": "HIGH",
            "published_at": "2020-04-01T00:00:00",
            "kev": "false",
        }
    ]

    summary = json.loads(result.summary_path.read_text(encoding="utf-8"))
    assert summary["removed_reason_counts"]["release_before_min_date"] == 1
    assert summary["removed_reason_counts"]["date_confidence_below_threshold"] == 1
    assert summary["removed_reason_counts"]["cve_published_after_cutoff"] == 1


def _release(record_id, vendor, release_date, source, confidence):
    return {
        "timeline_key": f"{vendor}::product::model",
        "vendor": vendor,
        "product": "product",
        "model": "model",
        "record_id": record_id,
        "firmware_version": "1.0",
        "release_date": release_date,
        "date_source": source,
        "date_confidence": confidence,
        "date_evidence": "test",
        "collected_at": "",
        "sort_index": "0",
        "component_count": "1",
    }


def _propagation(cve, published_at, severity):
    return {
        "vulnerability_id": cve,
        "vendor_count": "1",
        "product_count": "1",
        "firmware_count": "1",
        "component_count": "1",
        "severity": severity,
        "published_at": published_at,
        "kev": "False",
        "components": json.dumps(["OpenSSL"]),
    }


def _firmware_cve(cve, record_id, vendor, product, model, release_date):
    return {
        "vulnerability_id": cve,
        "record_id": record_id,
        "vendor": vendor,
        "product": product,
        "model": model,
        "firmware_version": "1.0",
        "release_date": release_date,
        "components": json.dumps(["OpenSSL"]),
        "component_versions": json.dumps(["1.0.2"]),
        "mapping_statuses": json.dumps(["CONFIRMED"]),
        "max_confidence": "0.95",
    }


def _write_csv(path, rows):
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


def _read_csv(path):
    with path.open(newline="", encoding="utf-8") as handle:
        return list(csv.DictReader(handle))
