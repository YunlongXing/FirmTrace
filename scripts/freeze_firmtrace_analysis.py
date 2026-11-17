"""Add immutable analysis-run inputs to a private FIRMTRACE dataset freeze.

This keeps the historical and incremental runs separate. It deliberately omits
paper text, figures, raw firmware, and third-party unpacker source code.
"""

from __future__ import annotations

import argparse
from hashlib import sha256
import json
from pathlib import Path
import subprocess


OLD_ROOT = Path("/home/dragon/firmtrace_experiments/reports/metadata_baseline_v2_plus_vendor_expansion_20260606")
NEW_ROOT = Path("/workspace/dragon/firmtrace-scale/results/scale_batch2_materialization_20260912_214221")
OLD_PREFIX = "scale10k_plus_selected9k_gap_priority_plus_synology_expanded_20260705"


def selected_files() -> list[tuple[str, Path]]:
    old = {
        "phase3/base_component_evidence": OLD_ROOT / "component_runs/scale10k_available4809_plus_qnap_ubi_payload_second_stage_20260630_phase3_combined/component_identifications.jsonl",
        "phase3/synology_component_evidence": OLD_ROOT / f"component_runs/{OLD_PREFIX}_synology_phase3_merged/component_identifications.jsonl",
        "phase4/normalized_components": OLD_ROOT / f"normalization_runs/{OLD_PREFIX}_phase4_top1_precision_filtered/normalized_top1_components.jsonl",
        "phase5/vulnerability_mappings": OLD_ROOT / f"vulnerability_mapping_runs/{OLD_PREFIX}_phase5_combined_delta/merged_vulnerability_mappings.jsonl",
        "phase6/timeline_releases": OLD_ROOT / f"timeline_runs/{OLD_PREFIX}_phase6_confirmed/timeline_releases.csv",
        "phase6/component_version_evolution": OLD_ROOT / f"timeline_runs/{OLD_PREFIX}_phase6_confirmed/component_version_evolution.csv",
        "phase6/patch_delays": OLD_ROOT / f"timeline_runs/{OLD_PREFIX}_phase6_confirmed/patch_delays.csv",
        "phase6/vulnerability_survival": OLD_ROOT / f"timeline_runs/{OLD_PREFIX}_phase6_confirmed/vulnerability_survival.csv",
        "phase7/nodes": OLD_ROOT / f"graph_runs/{OLD_PREFIX}_phase7_confirmed/nodes.csv",
        "phase7/edges": OLD_ROOT / f"graph_runs/{OLD_PREFIX}_phase7_confirmed/edges.csv",
    }
    new = {
        "phase3/component_evidence": NEW_ROOT / "component_runs/merged/component_identifications.jsonl",
        "phase4/normalized_components": NEW_ROOT / "combined_incremental_20261028/normalization_combined/normalized_top1_components.jsonl",
        "phase5/vulnerability_mappings": NEW_ROOT / "combined_incremental_20261028/vulnerability_phase5_combined/merged_vulnerability_mappings.jsonl",
        "phase5/unresolved_query_errors": NEW_ROOT / "combined_incremental_20261028/vulnerability_phase5_combined/unresolved_query_errors.jsonl",
        "phase6/timeline_releases": NEW_ROOT / "combined_incremental_20261028/timeline_phase6/timeline_releases.csv",
        "phase6/component_version_evolution": NEW_ROOT / "combined_incremental_20261028/timeline_phase6/component_version_evolution.csv",
        "phase6/patch_delays": NEW_ROOT / "combined_incremental_20261028/timeline_phase6/patch_delays.csv",
        "phase6/vulnerability_survival": NEW_ROOT / "combined_incremental_20261028/timeline_phase6/vulnerability_survival.csv",
        "phase7/nodes": NEW_ROOT / "combined_incremental_20261028/graph_phase7/nodes.csv",
        "phase7/edges": NEW_ROOT / "combined_incremental_20261028/graph_phase7/edges.csv",
    }
    result = []
    for run, entries in (("historical_20260705", old), ("incremental_20261028", new)):
        result.extend((f"{run}/{name}", path) for name, path in entries.items())
    for run, root in (
        ("historical_20260705", OLD_ROOT / f"measurement_runs/{OLD_PREFIX}_phase8_confirmed"),
        ("incremental_20261028", NEW_ROOT / "combined_incremental_20261028/measurements_phase8"),
    ):
        result.append((f"{run}/phase8/summary", root / "summary.json"))
        result.extend((f"{run}/phase8/{path.stem}", path) for path in sorted((root / "csv").glob("*.csv")))
    return result


def digest(path: Path) -> str:
    result = sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(4 * 1024 * 1024), b""):
            result.update(chunk)
    return result.hexdigest()


def freeze(output_dir: Path) -> dict:
    if not (output_dir / "firmtrace_collection.sqlite").exists():
        raise FileNotFoundError("collection freeze missing")
    if (output_dir / "analysis_manifest.json").exists():
        raise FileExistsError("analysis freeze already exists")
    entries = []
    for label, source in selected_files():
        if not source.is_file():
            raise FileNotFoundError(source)
        target = output_dir / "analysis" / f"{label}{source.suffix}.zst"
        target.parent.mkdir(parents=True, exist_ok=True)
        if target.exists():
            raise FileExistsError(target)
        with target.open("wb") as handle:
            subprocess.run(["zstd", "-T4", "-3", "-q", "-c", str(source)], stdout=handle, check=True)
        subprocess.run(["zstd", "-tq", str(target)], check=True)
        entry = {
            "label": label,
            "file": str(target.relative_to(output_dir)),
            "source_path": str(source),
            "source_size_bytes": source.stat().st_size,
            "source_sha256": digest(source),
            "compressed_size_bytes": target.stat().st_size,
            "compressed_sha256": digest(target),
        }
        entries.append(entry)
        print(json.dumps({"frozen": label, "compressed_bytes": entry["compressed_size_bytes"]}), flush=True)
    manifest = {
        "schema_version": "1.0.0",
        "scope": "private analysis snapshots; runs must not be summed without record-level deduplication",
        "limitations": [
            "VERSION_RANGE_MATCH is an advisory association, not verified exploitability.",
            "The incremental time-analysis run predates separate official-date overlays and must not be represented as a final cross-vendor patch-delay comparison.",
            "Synology ABI pilot was a negative control and is excluded.",
        ],
        "files": entries,
    }
    manifest_path = output_dir / "analysis_manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    with (output_dir / "SHA256SUMS").open("a", encoding="utf-8") as handle:
        for entry in entries:
            handle.write(f"{entry['compressed_sha256']}  {entry['file']}\n")
        handle.write(f"{digest(manifest_path)}  analysis_manifest.json\n")
    return {"files": len(entries), "compressed_bytes": sum(e["compressed_size_bytes"] for e in entries)}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(freeze(args.output_dir), indent=2))


if __name__ == "__main__":
    main()
