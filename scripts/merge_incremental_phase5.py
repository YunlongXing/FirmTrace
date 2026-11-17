"""Merge a disjoint firmware delta with a completed Phase 5 query retry.

Retry observations replace all mapping rows for their delta normalization
indices. The output preserves modern mapping statuses and condition fields.
"""

from __future__ import annotations

import argparse
import csv
import json
from collections import Counter
from pathlib import Path


def rows(path: Path):
    with path.open(encoding="utf-8") as handle:
        for line in handle:
            if line.strip():
                yield json.loads(line)


def write_row(handle, row):
    handle.write(json.dumps(row, sort_keys=True) + "\n")


def merge(*, baseline_normalized: Path, delta_normalized: Path,
          baseline_phase5: Path, delta_phase5: Path, retry_normalized: Path,
          retry_phase5: Path, output: Path) -> dict:
    if output.exists():
        raise FileExistsError(output)
    normalized_output = output / "normalization_combined"
    phase5_output = output / "vulnerability_phase5_combined"
    normalized_output.mkdir(parents=True)
    phase5_output.mkdir()

    baseline_ids = set()
    baseline_indices = set()
    normalization_counts = Counter()
    max_index = 0
    with (normalized_output / "normalized_top1_components.jsonl").open("w", encoding="utf-8") as handle:
        for row in rows(baseline_normalized / "normalized_top1_components.jsonl"):
            index = int(row["normalization_index"])
            if index in baseline_indices:
                raise ValueError(f"duplicate baseline normalization index: {index}")
            baseline_indices.add(index)
            baseline_ids.add(row["record_id"])
            max_index = max(max_index, index)
            normalization_counts["baseline"] += 1
            write_row(handle, row)
        delta_index_map = {}
        delta_record_ids = set()
        for row in rows(delta_normalized / "normalized_top1_components.jsonl"):
            old_index = int(row["normalization_index"])
            if old_index in delta_index_map:
                raise ValueError(f"duplicate delta normalization index: {old_index}")
            if row["record_id"] in baseline_ids:
                raise ValueError(f"baseline/delta firmware overlap: {row['record_id']}")
            new_index = max_index + old_index
            delta_index_map[old_index] = new_index
            delta_record_ids.add(row["record_id"])
            item = dict(row)
            item["normalization_index"] = new_index
            normalization_counts["delta"] += 1
            write_row(handle, item)

    retry_indices = set()
    for row in rows(retry_normalized / "normalized_top1_components.jsonl"):
        index = int(row["normalization_index"])
        if index not in delta_index_map:
            raise ValueError(f"retry index not in delta normalization: {index}")
        retry_indices.add(index)

    unresolved_errors = []
    baseline_errors = baseline_phase5 / "vulnerability_query_errors.csv"
    if baseline_errors.exists():
        with baseline_errors.open(newline="", encoding="utf-8") as handle:
            unresolved_errors.extend({**row, "merge_source": "baseline"} for row in csv.DictReader(handle))
    retry_errors = retry_normalized / "nonretryable_query_errors.jsonl"
    if retry_errors.exists():
        unresolved_errors.extend({**row, "merge_source": "delta"} for row in rows(retry_errors))
    with (phase5_output / "unresolved_query_errors.jsonl").open("w", encoding="utf-8") as handle:
        for row in unresolved_errors:
            write_row(handle, row)

    mapping_counts = Counter()
    status_counts = Counter()
    unique_cves = set()
    with (phase5_output / "merged_vulnerability_mappings.jsonl").open("w", encoding="utf-8") as handle:
        for source, directory in (("baseline", baseline_phase5), ("delta", delta_phase5), ("retry", retry_phase5)):
            for row in rows(directory / "merged_vulnerability_mappings.jsonl"):
                item = dict(row)
                old_index = int(item["normalization_index"])
                if source == "baseline":
                    if old_index not in baseline_indices:
                        raise ValueError(f"baseline mapping index missing: {old_index}")
                    if item["record_id"] not in baseline_ids:
                        raise ValueError("baseline mapping firmware mismatch")
                else:
                    if old_index not in delta_index_map:
                        raise ValueError(f"delta mapping index missing: {old_index}")
                    if item["record_id"] not in delta_record_ids:
                        raise ValueError("delta mapping firmware mismatch")
                    if source == "delta" and old_index in retry_indices:
                        mapping_counts["delta_replaced_by_retry"] += 1
                        continue
                    if source == "retry" and old_index not in retry_indices:
                        raise ValueError("retry mapping index not in retry input")
                    item["normalization_index"] = delta_index_map[old_index]
                item["source_run"] = source
                item["original_mapping_index"] = item.get("mapping_index")
                item["mapping_index"] = sum(mapping_counts[key] for key in ("baseline", "delta", "retry")) + 1
                mapping_counts[source] += 1
                status_counts[item.get("mapping_status") or "UNKNOWN"] += 1
                if item.get("vulnerability_id"):
                    unique_cves.add(item["vulnerability_id"])
                write_row(handle, item)

    summary = {
        "construction": "disjoint baseline plus filtered delta; completed retry replaces delta observations",
        "normalization_rows": dict(normalization_counts),
        "normalized_rows_total": sum(normalization_counts.values()),
        "retry_observation_indices": len(retry_indices),
        "mapping_rows": dict(mapping_counts),
        "mapping_rows_total": sum(mapping_counts[key] for key in ("baseline", "delta", "retry")),
        "mapping_status_counts": dict(status_counts),
        "unique_vulnerabilities": len(unique_cves),
        "normalization_index_offset": max_index,
        "baseline_record_count": len(baseline_ids),
        "delta_record_count": len(delta_record_ids),
        "unresolved_query_error_rows": len(unresolved_errors),
        "unresolved_query_affected_observations": sum(int(row.get("row_count") or 0) for row in unresolved_errors),
    }
    (output / "merge_summary.json").write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    (phase5_output / "vulnerability_batch_run_summary.json").write_text(json.dumps({
        "name": "incremental_phase5_combined",
        "normalized_run_dir": str(normalized_output),
        "top1_path": str(normalized_output / "normalized_top1_components.jsonl"),
        "output_root": str(phase5_output),
        "mapping_rows": summary["mapping_rows_total"],
        "mapping_status_counts": summary["mapping_status_counts"],
        "unique_vulnerabilities": summary["unique_vulnerabilities"],
        "query_error_rows": summary["unresolved_query_error_rows"],
        "unresolved_query_affected_observations": summary["unresolved_query_affected_observations"],
        "merge_summary": str(output / "merge_summary.json"),
    }, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return summary


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("baseline-normalized", "delta-normalized", "baseline-phase5", "delta-phase5",
                 "retry-normalized", "retry-phase5", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(merge(**{key: getattr(args, key) for key in (
        "baseline_normalized", "delta_normalized", "baseline_phase5", "delta_phase5",
        "retry_normalized", "retry_phase5", "output")}), indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
