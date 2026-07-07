"""Merge sharded component-identification run artifacts."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, Iterable, List, Sequence

from firmtrace.collection.download_runs import write_csv, write_json, write_jsonl
from firmtrace.collection.records import utc_now_iso
from firmtrace.components.manifest_runner import (
    EVIDENCE_TYPE_FIELDS,
    FIRMWARE_SUMMARY_FIELDS,
    IDENTIFICATION_FIELDS,
    _csv_safe,
    _evidence_type_coverage,
    _markdown,
    _ratio,
    _top_components,
    _vendor_coverage,
)


def merge_component_identification_runs(
    *,
    run_dirs: Sequence[str],
    output_dir: str,
    name: str = "merged_component_identification_run",
) -> Dict[str, Any]:
    """Merge one or more component-identification run directories.

    This is intended for vendor-sharded full runs. It preserves Phase 3 row
    provenance while producing a standard run artifact directory that can be
    consumed by the existing audit and downstream normalization commands.
    """

    if not run_dirs:
        raise ValueError("at least one run_dir is required")

    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    run_paths = [Path(run_dir) for run_dir in run_dirs]
    for run_path in run_paths:
        if not run_path.exists():
            raise FileNotFoundError(f"missing component run directory: {run_path}")

    identification_rows = _merged_identifications(run_paths)
    firmware_rows = sorted(_load_all(run_paths, "component_firmware_summary.jsonl"), key=_manifest_sort_key)
    selected_rows = sorted(_load_all(run_paths, "selected_component_manifest.jsonl"), key=_manifest_sort_key)
    error_rows = _error_rows(firmware_rows)
    shard_summaries = _load_shard_summaries(run_paths)
    vendor_rows = _vendor_coverage(firmware_rows)
    evidence_rows = _evidence_type_coverage(firmware_rows, identification_rows)
    top_rows = _top_components(identification_rows)

    generated_at = utc_now_iso()
    outputs = {
        "summary_json": str(out / "component_run_summary.json"),
        "identifications_jsonl": str(out / "component_identifications.jsonl"),
        "identifications_csv": str(out / "component_identifications.csv"),
        "firmware_summary_jsonl": str(out / "component_firmware_summary.jsonl"),
        "firmware_summary_csv": str(out / "component_firmware_summary.csv"),
        "selected_manifest_jsonl": str(out / "selected_component_manifest.jsonl"),
        "selected_manifest_csv": str(out / "selected_component_manifest.csv"),
        "vendor_coverage_csv": str(out / "component_coverage_by_vendor.csv"),
        "evidence_type_coverage_csv": str(out / "component_coverage_by_evidence_type.csv"),
        "top_components_csv": str(out / "component_top_components.csv"),
        "errors_csv": str(out / "component_identification_errors.csv"),
        "markdown": str(out / "component_identification_run.md"),
    }
    summary = {
        "name": name,
        "generated_at": generated_at,
        "started_at": min((row.get("started_at") for row in shard_summaries if row.get("started_at")), default=generated_at),
        "finished_at": generated_at,
        "manifest_path": _common_manifest_path(shard_summaries),
        "output_dir": str(out),
        "filters": {"merged_shards": [str(path) for path in run_paths]},
        "execution": {"merge": True, "shard_count": len(run_paths)},
        "input_manifest_rows": len(selected_rows),
        "selected_manifest_rows": len(selected_rows),
        "attempted_firmware": len(firmware_rows),
        "firmware_with_components": sum(1 for row in firmware_rows if int(row["component_count"]) > 0),
        "missing_source": sum(1 for row in firmware_rows if row["identification_status"] == "MISSING_SOURCE"),
        "errors": sum(1 for row in firmware_rows if row["identification_status"] == "ERROR"),
        "issue_rows": len(error_rows),
        "total_identifications": len(identification_rows),
        "unique_components": len({row["component_name"] for row in identification_rows}),
        "unique_component_versions": len({(row["component_name"], row["version"]) for row in identification_rows}),
        "coverage_rate": _ratio(sum(1 for row in firmware_rows if int(row["component_count"]) > 0), len(firmware_rows)),
        "vendor_coverage": vendor_rows,
        "evidence_type_coverage": evidence_rows,
        "shards": shard_summaries,
        "outputs": outputs,
    }

    write_json(Path(outputs["summary_json"]), summary)
    write_jsonl(Path(outputs["identifications_jsonl"]), identification_rows)
    write_jsonl(Path(outputs["firmware_summary_jsonl"]), firmware_rows)
    write_jsonl(Path(outputs["selected_manifest_jsonl"]), selected_rows)
    write_csv(Path(outputs["identifications_csv"]), identification_rows, IDENTIFICATION_FIELDS)
    write_csv(Path(outputs["firmware_summary_csv"]), firmware_rows, FIRMWARE_SUMMARY_FIELDS)
    write_csv(Path(outputs["selected_manifest_csv"]), [_csv_safe(row) for row in selected_rows])
    write_csv(Path(outputs["vendor_coverage_csv"]), vendor_rows)
    write_csv(Path(outputs["evidence_type_coverage_csv"]), evidence_rows)
    write_csv(Path(outputs["top_components_csv"]), top_rows)
    write_csv(Path(outputs["errors_csv"]), error_rows)
    Path(outputs["markdown"]).write_text(_markdown(summary), encoding="utf-8")
    return summary


def _merged_identifications(run_paths: Sequence[Path]) -> List[Dict[str, Any]]:
    rows = _load_all(run_paths, "component_identifications.jsonl")
    for index, row in enumerate(rows, start=1):
        row["identification_index"] = index
    return rows


def _load_all(run_paths: Sequence[Path], filename: str) -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []
    for run_path in run_paths:
        path = run_path / filename
        if not path.exists():
            raise FileNotFoundError(f"missing {filename}: {path}")
        rows.extend(_load_jsonl(path))
    return rows


def _load_jsonl(path: Path) -> List[Dict[str, Any]]:
    rows = []
    with path.open("r", encoding="utf-8") as handle:
        for line in handle:
            if line.strip():
                rows.append(json.loads(line))
    return rows


def _load_shard_summaries(run_paths: Sequence[Path]) -> List[Dict[str, Any]]:
    summaries = []
    for run_path in run_paths:
        path = run_path / "component_run_summary.json"
        summary: Dict[str, Any] = {"run_dir": str(run_path), "summary_exists": path.exists()}
        if path.exists():
            loaded = json.loads(path.read_text(encoding="utf-8"))
            summary.update(
                {
                    "name": loaded.get("name") or run_path.name,
                    "manifest_path": loaded.get("manifest_path") or "",
                    "output_dir": loaded.get("output_dir") or str(run_path),
                    "started_at": loaded.get("started_at") or "",
                    "finished_at": loaded.get("finished_at") or "",
                    "selected_manifest_rows": loaded.get("selected_manifest_rows") or 0,
                    "attempted_firmware": loaded.get("attempted_firmware") or 0,
                    "firmware_with_components": loaded.get("firmware_with_components") or 0,
                    "total_identifications": loaded.get("total_identifications") or 0,
                    "errors": loaded.get("errors") or 0,
                    "missing_source": loaded.get("missing_source") or 0,
                }
            )
        summaries.append(summary)
    return summaries


def _error_rows(firmware_rows: Iterable[Dict[str, Any]]) -> List[Dict[str, Any]]:
    rows = []
    for row in firmware_rows:
        error = str(row.get("error") or "")
        if not error:
            continue
        rows.append(
            {
                "manifest_index": row.get("manifest_index") or "",
                "record_id": row.get("record_id") or "",
                "vendor": row.get("vendor") or "UNKNOWN",
                "product": row.get("product") or "",
                "model": row.get("model") or "",
                "source_root": row.get("source_root") or "",
                "extraction_status": row.get("extraction_status") or "",
                "filesystem_type": row.get("filesystem_type") or "UNKNOWN",
                "error": error,
            }
        )
    return rows


def _manifest_sort_key(row: Dict[str, Any]) -> tuple[int, str]:
    try:
        index = int(row.get("manifest_index") or 0)
    except (TypeError, ValueError):
        index = 0
    return index, str(row.get("record_id") or "")


def _common_manifest_path(summaries: Sequence[Dict[str, Any]]) -> str:
    values = {str(row.get("manifest_path") or "") for row in summaries if row.get("manifest_path")}
    return values.pop() if len(values) == 1 else ""
