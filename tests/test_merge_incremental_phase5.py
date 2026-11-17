import csv
import json

import pytest

from scripts.merge_incremental_phase5 import merge, rows


def write_jsonl(path, items):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("".join(json.dumps(row) + "\n" for row in items), encoding="utf-8")


def fixture_paths(tmp_path):
    paths = {name: tmp_path / name for name in (
        "baseline_normalized", "delta_normalized", "baseline_phase5", "delta_phase5",
        "retry_normalized", "retry_phase5")}
    write_jsonl(paths["baseline_normalized"] / "normalized_top1_components.jsonl",
                [{"normalization_index": 10, "record_id": "old"}])
    write_jsonl(paths["delta_normalized"] / "normalized_top1_components.jsonl", [
        {"normalization_index": 1, "record_id": "new"},
        {"normalization_index": 2, "record_id": "new"},
    ])
    write_jsonl(paths["retry_normalized"] / "normalized_top1_components.jsonl",
                [{"normalization_index": 1, "record_id": "new"}])
    write_jsonl(paths["retry_normalized"] / "nonretryable_query_errors.jsonl",
                [{"error": "HTTPError:404", "row_count": "3"}])
    write_jsonl(paths["baseline_phase5"] / "merged_vulnerability_mappings.jsonl",
                [{"normalization_index": 10, "record_id": "old", "mapping_index": 1,
                  "vulnerability_id": "CVE-A", "mapping_status": "VERSION_RANGE_MATCH"}])
    write_jsonl(paths["delta_phase5"] / "merged_vulnerability_mappings.jsonl", [
        {"normalization_index": 1, "record_id": "new", "mapping_index": 1,
         "vulnerability_id": "CVE-B", "mapping_status": "CONTEXT_UNKNOWN", "runtime_conditions_json": "{}"},
        {"normalization_index": 2, "record_id": "new", "mapping_index": 2,
         "vulnerability_id": "CVE-C", "mapping_status": "AMBIGUOUS_IDENTITY"},
    ])
    write_jsonl(paths["retry_phase5"] / "merged_vulnerability_mappings.jsonl",
                [{"normalization_index": 1, "record_id": "new", "mapping_index": 1,
                  "vulnerability_id": "CVE-B", "mapping_status": "VERSION_RANGE_MATCH",
                  "runtime_conditions_json": "{\"checked\":true}"}])
    with (paths["baseline_phase5"] / "vulnerability_query_errors.csv").open("w", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=["error", "row_count"])
        writer.writeheader()
        writer.writerow({"error": "HTTPError:404", "row_count": 2})
    return paths


def test_retry_replaces_delta_rows_and_preserves_modern_fields(tmp_path):
    paths = fixture_paths(tmp_path)
    summary = merge(**paths, output=tmp_path / "out")
    assert summary["normalized_rows_total"] == 3
    assert summary["mapping_rows"] == {"baseline": 1, "delta_replaced_by_retry": 1,
                                       "delta": 1, "retry": 1}
    assert summary["mapping_rows_total"] == 3
    assert summary["unresolved_query_error_rows"] == 2
    assert summary["unresolved_query_affected_observations"] == 5
    mappings = list(rows(tmp_path / "out/vulnerability_phase5_combined/merged_vulnerability_mappings.jsonl"))
    assert [row["normalization_index"] for row in mappings] == [10, 12, 11]
    assert mappings[-1]["runtime_conditions_json"] == '{"checked":true}'
    assert mappings[-1]["source_run"] == "retry"
    assert [row["mapping_index"] for row in mappings] == [1, 2, 3]


def test_firmware_overlap_rejected(tmp_path):
    paths = fixture_paths(tmp_path)
    write_jsonl(paths["delta_normalized"] / "normalized_top1_components.jsonl",
                [{"normalization_index": 1, "record_id": "old"}])
    with pytest.raises(ValueError, match="firmware overlap"):
        merge(**paths, output=tmp_path / "out")
