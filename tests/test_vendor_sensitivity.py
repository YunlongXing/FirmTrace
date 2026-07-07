import csv
import json
from pathlib import Path

from firmtrace.evaluation.vendor_sensitivity import generate_vendor_sensitivity_artifacts


def test_vendor_sensitivity_outputs_dominance_and_balanced_samples(tmp_path):
    timeline = tmp_path / "timeline"
    graph = tmp_path / "graph"
    timeline.mkdir()
    graph.mkdir()
    _write_csv(
        timeline / "timeline_releases.csv",
        ["vendor", "record_id", "release_date", "collected_at"],
        [
            {"vendor": "VendorA", "record_id": "a1", "release_date": "2020-01-01", "collected_at": ""},
            {"vendor": "VendorA", "record_id": "a2", "release_date": "2021-01-01", "collected_at": ""},
            {"vendor": "VendorB", "record_id": "b1", "release_date": "2020-06-01", "collected_at": ""},
        ],
    )
    _write_csv(
        timeline / "component_version_evolution.csv",
        ["vendor", "record_id", "canonical_component", "canonical_id", "component_version"],
        [
            {"vendor": "VendorA", "record_id": "a1", "canonical_component": "zlib", "canonical_id": "pkg:generic/zlib", "component_version": "1.2.8"},
            {"vendor": "VendorA", "record_id": "a2", "canonical_component": "OpenSSL", "canonical_id": "pkg:generic/openssl", "component_version": "1.0.2"},
            {"vendor": "VendorB", "record_id": "b1", "canonical_component": "zlib", "canonical_id": "pkg:generic/zlib", "component_version": "1.2.11"},
        ],
    )
    _write_csv(
        graph / "firmware_cve_index.csv",
        ["vendor", "record_id", "vulnerability_id", "components"],
        [
            {"vendor": "VendorA", "record_id": "a1", "vulnerability_id": "CVE-1", "components": json.dumps(["zlib"])},
            {"vendor": "VendorA", "record_id": "a2", "vulnerability_id": "CVE-2", "components": json.dumps(["OpenSSL"])},
            {"vendor": "VendorB", "record_id": "b1", "vulnerability_id": "CVE-1", "components": json.dumps(["zlib"])},
        ],
    )

    summary = generate_vendor_sensitivity_artifacts(
        timeline_run_dir=str(timeline),
        graph_run_dir=str(graph),
        output_dir=str(tmp_path / "out"),
        name="unit_vendor_sensitivity",
        top_n=10,
    )

    assert summary["output_counts"]["vendors"] == 2
    assert summary["filters"]["effective_per_vendor_limit"] == 1
    dominance = _read_csv(Path(summary["outputs"]["vendor_dominance_csv"]))
    assert dominance[0]["vendor"] == "VendorA"
    assert dominance[0]["firmware_count"] == "2"
    assert dominance[0]["firmware_share_pct"] == "66.67"
    balanced_components = _read_csv(Path(summary["outputs"]["vendor_balanced_component_reuse_csv"]))
    assert balanced_components[0]["canonical_component"] == "zlib"
    assert balanced_components[0]["vendor_count"] == "2"
    leave_one_out = _read_csv(Path(summary["outputs"]["leave_one_vendor_out_csv"]))
    no_vendor_a = next(row for row in leave_one_out if row["excluded_vendor"] == "VendorA")
    assert no_vendor_a["remaining_vendor_count"] == "1"
    assert no_vendor_a["top_component"] == "zlib"

    filtered_summary = generate_vendor_sensitivity_artifacts(
        timeline_run_dir=str(timeline),
        graph_run_dir=str(graph),
        output_dir=str(tmp_path / "out_filtered"),
        name="unit_vendor_sensitivity_filtered",
        min_balanced_vendor_firmware=2,
        top_n=10,
    )

    assert filtered_summary["filters"]["min_balanced_vendor_firmware"] == 2
    assert filtered_summary["filters"]["effective_per_vendor_limit"] == 2
    assert filtered_summary["output_counts"]["balanced_eligible_vendors"] == 1
    assert filtered_summary["output_counts"]["balanced_record_ids"] == 2
    filtered_components = _read_csv(Path(filtered_summary["outputs"]["vendor_balanced_component_reuse_csv"]))
    assert {row["canonical_component"] for row in filtered_components} == {"OpenSSL", "zlib"}


def _write_csv(path, fieldnames, rows):
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)


def _read_csv(path):
    with path.open(newline="", encoding="utf-8") as handle:
        return list(csv.DictReader(handle))
