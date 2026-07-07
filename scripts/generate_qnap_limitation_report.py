#!/usr/bin/env python3
"""Generate an appendix-ready QNAP escalation limitation table."""

from __future__ import annotations

import argparse
import csv
import json
from pathlib import Path
from typing import Any, Dict, List


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run-root", required=True, help="QNAP escalation run root")
    parser.add_argument("--output-dir", required=True)
    parser.add_argument("--name", default="qnap_escalation_limitation")
    args = parser.parse_args()

    rows = build_rows(Path(args.run_root))
    write_outputs(rows, output_dir=Path(args.output_dir), name=args.name, run_root=Path(args.run_root))
    return 0


def build_rows(run_root: Path) -> List[Dict[str, Any]]:
    extraction_base = run_root / "extraction_runs"
    if not extraction_base.exists():
        return []
    shard_names = {
        path.name
        for path in extraction_base.iterdir()
        if path.is_dir() and (path / "extraction_manifest_run_summary.json").exists()
    }

    rows: List[Dict[str, Any]] = []
    for shard in sorted(shard_names):
        extraction = load_json(run_root / "extraction_runs" / shard / "extraction_manifest_run_summary.json")
        component = load_json(_matching_artifact_dir(run_root / "component_runs", shard, "component_run_summary.json"))
        audit = load_json(_matching_artifact_dir(run_root / "content_audits", shard, "qnap_content_audit_summary.json"))
        row = {
            "shard": shard,
            "selected_records": extraction.get("selected_record_rows", ""),
            "full": extraction.get("full", ""),
            "partial": extraction.get("partial", ""),
            "failed": extraction.get("failed", ""),
            "extraction_success_rate": extraction.get("success_rate", ""),
            "extracted_files": extraction.get("total_number_of_files", ""),
            "extracted_size": extraction.get("total_extracted_size", ""),
            "phase3_attempted": component.get("attempted_firmware", ""),
            "firmware_with_components": component.get("firmware_with_components", ""),
            "component_identifications": component.get("total_identifications", ""),
            "unique_components": component.get("unique_components", ""),
            "phase3_coverage_rate": component.get("coverage_rate", ""),
            "audit_source_exists": audit.get("source_exists", ""),
            "audit_total_files": audit.get("total_files", ""),
            "audit_total_elf_files": audit.get("total_elf_files", ""),
            "audit_qnap_markers": audit.get("total_qnap_markers", ""),
            "audit_userspace_landmarks": audit.get("total_userspace_landmarks", ""),
            "audit_component_markers": audit.get("total_component_markers", ""),
            "audit_classification_counts_json": json.dumps(audit.get("classification_counts", {}), sort_keys=True),
        }
        row["recommendation"] = recommendation(row)
        rows.append(row)
    return rows


def _matching_artifact_dir(base: Path, shard: str, filename: str) -> Path:
    exact = base / shard / filename
    if exact.exists():
        return exact
    if not base.exists():
        return exact
    candidates = [
        path / filename
        for path in base.iterdir()
        if path.is_dir() and path.name.startswith(f"{shard}_") and (path / filename).exists()
    ]
    if not candidates:
        return exact
    return max(candidates, key=lambda path: path.stat().st_mtime)


def recommendation(row: Dict[str, Any]) -> str:
    coverage = float(row["phase3_coverage_rate"] or 0)
    landmarks = int(row["audit_userspace_landmarks"] or 0)
    source_exists = int(row["audit_source_exists"] or 0)
    if source_exists and landmarks == 0 and coverage < 0.02:
        return "stop_deep_escalation_package_wrapper_heavy"
    if coverage < 0.02:
        return "low_component_yield_limit_future_escalation"
    return "retain_targeted_samples_only"


def write_outputs(rows: List[Dict[str, Any]], *, output_dir: Path, name: str, run_root: Path) -> None:
    output_dir.mkdir(parents=True, exist_ok=True)
    fields = list(rows[0].keys()) if rows else []
    write_csv(output_dir / "qnap_limitation_table.csv", rows, fields)
    summary = {
        "name": name,
        "run_root": str(run_root),
        "rows": len(rows),
        "recommendation_counts": count_by(rows, "recommendation"),
        "outputs": {
            "csv": str(output_dir / "qnap_limitation_table.csv"),
            "json": str(output_dir / "qnap_limitation_summary.json"),
            "markdown": str(output_dir / "qnap_limitation_table.md"),
        },
    }
    (output_dir / "qnap_limitation_summary.json").write_text(
        json.dumps(summary, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    (output_dir / "qnap_limitation_table.md").write_text(markdown(rows, summary), encoding="utf-8")


def markdown(rows: List[Dict[str, Any]], summary: Dict[str, Any]) -> str:
    lines = [
        f"# QNAP Escalation Limitation: {summary['name']}",
        "",
        "| Shard | Phase 2 | Phase 3 | Audit | Recommendation |",
        "|---|---:|---:|---:|---|",
    ]
    for row in rows:
        phase2 = f"{row['full']}F/{row['partial']}P/{row['failed']}X"
        phase3 = f"{row['firmware_with_components']}/{row['phase3_attempted']} fw, {row['component_identifications']} ids"
        audit = f"ELF {row['audit_total_elf_files']}, landmarks {row['audit_userspace_landmarks']}"
        lines.append(f"| `{row['shard']}` | {phase2} | {phase3} | {audit} | `{row['recommendation']}` |")
    lines.append("")
    return "\n".join(lines)


def load_json(path: Path) -> Dict[str, Any]:
    if not path.exists():
        return {}
    return json.loads(path.read_text(encoding="utf-8"))


def write_csv(path: Path, rows: List[Dict[str, Any]], fields: List[str]) -> None:
    if not fields:
        path.write_text("", encoding="utf-8")
        return
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)


def count_by(rows: List[Dict[str, Any]], key: str) -> Dict[str, int]:
    counts: Dict[str, int] = {}
    for row in rows:
        value = str(row.get(key) or "")
        counts[value] = counts.get(value, 0) + 1
    return counts


if __name__ == "__main__":
    raise SystemExit(main())
