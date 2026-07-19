"""Run vulnerability mapping in resumable component/vendor batches."""

from __future__ import annotations

from collections import Counter, defaultdict
import json
import re
import traceback
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from firmtrace.collection.download_runs import write_csv, write_json, write_jsonl
from firmtrace.collection.records import utc_now_iso
from firmtrace.vulnerabilities.clients import VulnerabilitySourceBundle
from firmtrace.vulnerabilities.records import normalize_mapping_status
from firmtrace.vulnerabilities.run_mapper import MAPPING_FIELDS, map_vulnerability_run
from firmtrace.vulnerabilities.versioning import is_unknown_version


BATCH_SUMMARY_FIELDS = [
    "batch_id",
    "batch_component",
    "batch_vendor",
    "output_dir",
    "selected_rows",
    "mappable_rows",
    "unique_query_components",
    "queried_components",
    "query_error_rows",
    "mapping_rows",
    "unique_vulnerabilities",
    "version_range_match_mappings",
    "context_compatible_mappings",
    "validated_exposure_mappings",
    "ambiguous_mappings",
    "confirmed_mappings",
    "potential_mappings",
    "status",
    "error",
]

STATUS_SUMMARY_FIELDS = [
    "group_type",
    "group_value",
    "mapping_rows",
    "version_range_match_mappings",
    "context_compatible_mappings",
    "validated_exposure_mappings",
    "ambiguous_mappings",
    "confirmed_mappings",
    "potential_mappings",
    "unique_vulnerabilities",
]


def map_vulnerability_component_vendor_batches(
    *,
    normalized_run_dir: str,
    output_root: str,
    name: str = "vulnerability_component_vendor_batches",
    sources: Optional[VulnerabilitySourceBundle] = None,
    min_component_confidence: float = 0.0,
    query_delay_seconds: float = 0.0,
    components: Optional[Sequence[str]] = None,
    exclude_components: Optional[Sequence[str]] = None,
    vendors: Optional[Sequence[str]] = None,
    include_unknown_versions: bool = False,
    resume: bool = True,
) -> Dict[str, Any]:
    """Map all selected versioned components through component/vendor batches."""

    if min_component_confidence < 0.0 or min_component_confidence > 1.0:
        raise ValueError("min_component_confidence must be in [0, 1]")
    if query_delay_seconds < 0.0:
        raise ValueError("query_delay_seconds must be non-negative")

    run_path = Path(normalized_run_dir)
    top1_path = run_path / "normalized_top1_components.jsonl"
    if not top1_path.exists():
        raise FileNotFoundError(f"missing normalized top1 rows: {top1_path}")

    out = Path(output_root)
    out.mkdir(parents=True, exist_ok=True)
    outputs = {
        "summary_json": str(out / "vulnerability_batch_run_summary.json"),
        "batch_summary_csv": str(out / "vulnerability_batch_summary.csv"),
        "batch_errors_csv": str(out / "vulnerability_batch_errors.csv"),
        "merged_mappings_jsonl": str(out / "merged_vulnerability_mappings.jsonl"),
        "merged_mappings_csv": str(out / "merged_vulnerability_mappings.csv"),
        "status_summary_csv": str(out / "confirmed_potential_summary.csv"),
        "top_vulnerabilities_csv": str(out / "top_vulnerabilities.csv"),
        "markdown": str(out / "vulnerability_batch_run.md"),
    }

    all_rows = _load_jsonl(top1_path)
    selected_rows = _select_rows(
        all_rows,
        min_component_confidence=min_component_confidence,
        components={value.casefold() for value in (components or [])},
        exclude_components={value.casefold() for value in (exclude_components or [])},
        vendors={value.casefold() for value in (vendors or [])},
    )
    versioned_rows = selected_rows if include_unknown_versions else [
        row for row in selected_rows if not is_unknown_version(row.get("raw_version"))
    ]
    batches = _batch_keys(versioned_rows)
    source_bundle = sources
    batch_rows: List[Dict[str, Any]] = []
    error_rows: List[Dict[str, Any]] = []
    merged_mappings: List[Dict[str, Any]] = []
    started_at = utc_now_iso()

    for batch_index, (component, vendor) in enumerate(batches, start=1):
        batch_id = f"batch_{batch_index:05d}"
        batch_dir = out / "batches" / f"component={_slug(component)}" / f"vendor={_slug(vendor)}"
        batch_summary_path = batch_dir / "vulnerability_mapping_run_summary.json"
        try:
            if resume and batch_summary_path.exists():
                batch_summary = json.loads(batch_summary_path.read_text(encoding="utf-8"))
            else:
                batch_summary = map_vulnerability_run(
                    normalized_run_dir=str(run_path),
                    output_dir=str(batch_dir),
                    name=f"{name}_{batch_id}_{_slug(component)}_{_slug(vendor)}",
                    sources=source_bundle,
                    min_component_confidence=min_component_confidence,
                    query_delay_seconds=query_delay_seconds,
                    components=[component],
                    vendors=[vendor],
                    include_unknown_versions=include_unknown_versions,
                )
            batch_row = _batch_row(
                batch_id=batch_id,
                component=component,
                vendor=vendor,
                output_dir=batch_dir,
                summary=batch_summary,
                status="COMPLETED",
                error="",
            )
        except Exception as exc:  # pragma: no cover - live source defensive path
            batch_dir.mkdir(parents=True, exist_ok=True)
            error_text = "".join(traceback.format_exception(exc))
            (batch_dir / "batch_exception.txt").write_text(error_text, encoding="utf-8")
            batch_row = _batch_row(
                batch_id=batch_id,
                component=component,
                vendor=vendor,
                output_dir=batch_dir,
                summary={},
                status="FAILED",
                error=str(exc),
            )
            error_rows.append(batch_row)
        batch_rows.append(batch_row)
        merged_mappings.extend(_load_batch_mappings(batch_dir, batch_id, component, vendor))

    status_counts = Counter(row.get("mapping_status") for row in merged_mappings)
    status_summary = _status_summary(merged_mappings)
    top_vulnerabilities = _top_vulnerabilities(merged_mappings)
    finished_at = utc_now_iso()
    summary = {
        "name": name,
        "generated_at": finished_at,
        "started_at": started_at,
        "finished_at": finished_at,
        "normalized_run_dir": str(run_path),
        "top1_path": str(top1_path),
        "output_root": str(out),
        "filters": {
            "min_component_confidence": min_component_confidence,
            "query_delay_seconds": query_delay_seconds,
            "components": list(components or []),
            "exclude_components": list(exclude_components or []),
            "vendors": list(vendors or []),
            "include_unknown_versions": include_unknown_versions,
            "resume": resume,
        },
        "input_rows": len(all_rows),
        "selected_rows": len(selected_rows),
        "versioned_rows": len(versioned_rows),
        "skipped_unknown_version_rows": 0 if include_unknown_versions else len(selected_rows) - len(versioned_rows),
        "global_unique_query_components": len(_query_keys(versioned_rows)),
        "batch_count": len(batch_rows),
        "completed_batches": sum(1 for row in batch_rows if row["status"] == "COMPLETED"),
        "failed_batches": sum(1 for row in batch_rows if row["status"] == "FAILED"),
        "query_error_rows": sum(int(row.get("query_error_rows") or 0) for row in batch_rows),
        "mapping_rows": len(merged_mappings),
        "unique_vulnerabilities": len({row.get("vulnerability_id") for row in merged_mappings}),
        "mapping_status_counts": dict(status_counts),
        "outputs": outputs,
    }

    write_json(Path(outputs["summary_json"]), summary)
    write_csv(Path(outputs["batch_summary_csv"]), batch_rows, BATCH_SUMMARY_FIELDS)
    write_csv(Path(outputs["batch_errors_csv"]), error_rows, BATCH_SUMMARY_FIELDS)
    write_jsonl(Path(outputs["merged_mappings_jsonl"]), merged_mappings)
    write_csv(Path(outputs["merged_mappings_csv"]), merged_mappings, ["batch_id", "batch_component", "batch_vendor"] + MAPPING_FIELDS)
    write_csv(Path(outputs["status_summary_csv"]), status_summary, STATUS_SUMMARY_FIELDS)
    write_csv(Path(outputs["top_vulnerabilities_csv"]), top_vulnerabilities)
    Path(outputs["markdown"]).write_text(_markdown(summary), encoding="utf-8")
    return summary


def _load_jsonl(path: Path) -> List[Dict[str, Any]]:
    rows = []
    with path.open("r", encoding="utf-8") as handle:
        for line in handle:
            if line.strip():
                rows.append(json.loads(line))
    return rows


def _select_rows(
    rows: Sequence[Dict[str, Any]],
    *,
    min_component_confidence: float,
    components: set[str],
    exclude_components: set[str],
    vendors: set[str],
) -> List[Dict[str, Any]]:
    selected = []
    for row in rows:
        confidence = min(
            float(row.get("confidence", 0.0) or 0.0),
            float(row.get("source_component_confidence", 1.0) or 1.0),
        )
        if confidence < min_component_confidence:
            continue
        if components and str(row.get("canonical_component") or "").casefold() not in components:
            continue
        if str(row.get("canonical_component") or "").casefold() in exclude_components:
            continue
        if vendors and str(row.get("vendor") or "").casefold() not in vendors:
            continue
        selected.append(row)
    return selected


def _batch_keys(rows: Sequence[Dict[str, Any]]) -> List[Tuple[str, str]]:
    keys = {
        (str(row.get("canonical_component") or "UNKNOWN"), str(row.get("vendor") or "UNKNOWN"))
        for row in rows
    }
    return sorted(keys, key=lambda item: (item[0].casefold(), item[1].casefold()))


def _query_keys(rows: Iterable[Dict[str, Any]]) -> set[Tuple[str, str, str, str]]:
    return {
        (
            str(row.get("canonical_id") or ""),
            str(row.get("raw_version") or ""),
            str(row.get("purl") or ""),
            str(row.get("cpe") or ""),
        )
        for row in rows
    }


def _batch_row(
    *,
    batch_id: str,
    component: str,
    vendor: str,
    output_dir: Path,
    summary: Dict[str, Any],
    status: str,
    error: str,
) -> Dict[str, Any]:
    status_counts = Counter(
        {normalize_mapping_status(key): value for key, value in (summary.get("mapping_status_counts") or {}).items()}
    )
    return {
        "batch_id": batch_id,
        "batch_component": component,
        "batch_vendor": vendor,
        "output_dir": str(output_dir),
        "selected_rows": summary.get("selected_rows", 0),
        "mappable_rows": summary.get("mappable_rows", 0),
        "unique_query_components": summary.get("unique_query_components", 0),
        "queried_components": summary.get("queried_components", 0),
        "query_error_rows": summary.get("query_error_rows", 0),
        "mapping_rows": summary.get("mapping_rows", 0),
        "unique_vulnerabilities": summary.get("unique_vulnerabilities", 0),
        "version_range_match_mappings": status_counts.get("VERSION_RANGE_MATCH", 0),
        "context_compatible_mappings": status_counts.get("CONTEXT_COMPATIBLE", 0),
        "validated_exposure_mappings": status_counts.get("VALIDATED_EXPOSURE", 0),
        "ambiguous_mappings": status_counts.get("AMBIGUOUS", 0),
        "confirmed_mappings": status_counts.get("VERSION_RANGE_MATCH", 0),
        "potential_mappings": status_counts.get("AMBIGUOUS", 0),
        "status": status,
        "error": error,
    }


def _load_batch_mappings(batch_dir: Path, batch_id: str, component: str, vendor: str) -> List[Dict[str, Any]]:
    path = batch_dir / "vulnerability_mappings.jsonl"
    if not path.exists():
        return []
    rows = []
    for row in _load_jsonl(path):
        enriched = dict(row)
        enriched["batch_id"] = batch_id
        enriched["batch_component"] = component
        enriched["batch_vendor"] = vendor
        rows.append(enriched)
    return rows


def _status_summary(rows: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
    groups: Dict[Tuple[str, str], List[Dict[str, Any]]] = defaultdict(list)
    for row in rows:
        groups[("overall", "ALL")].append(row)
        groups[("component", str(row.get("canonical_component") or "UNKNOWN"))].append(row)
        groups[("vendor", str(row.get("vendor") or "UNKNOWN"))].append(row)
    return [_status_row(group_type, group_value, group_rows) for (group_type, group_value), group_rows in sorted(groups.items())]


def _status_row(group_type: str, group_value: str, rows: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    counts = Counter(normalize_mapping_status(row.get("mapping_status")) for row in rows)
    return {
        "group_type": group_type,
        "group_value": group_value,
        "mapping_rows": len(rows),
        "version_range_match_mappings": counts.get("VERSION_RANGE_MATCH", 0),
        "context_compatible_mappings": counts.get("CONTEXT_COMPATIBLE", 0),
        "validated_exposure_mappings": counts.get("VALIDATED_EXPOSURE", 0),
        "ambiguous_mappings": counts.get("AMBIGUOUS", 0),
        "confirmed_mappings": counts.get("VERSION_RANGE_MATCH", 0),
        "potential_mappings": counts.get("AMBIGUOUS", 0),
        "unique_vulnerabilities": len({row.get("vulnerability_id") for row in rows}),
    }


def _top_vulnerabilities(rows: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
    grouped: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for row in rows:
        grouped[str(row.get("vulnerability_id") or "")].append(row)
    output = []
    for vulnerability_id, vuln_rows in grouped.items():
        if not vulnerability_id:
            continue
        counts = Counter(normalize_mapping_status(row.get("mapping_status")) for row in vuln_rows)
        output.append(
            {
                "vulnerability_id": vulnerability_id,
                "mapping_rows": len(vuln_rows),
                "version_range_match_mappings": counts.get("VERSION_RANGE_MATCH", 0),
                "context_compatible_mappings": counts.get("CONTEXT_COMPATIBLE", 0),
                "validated_exposure_mappings": counts.get("VALIDATED_EXPOSURE", 0),
                "ambiguous_mappings": counts.get("AMBIGUOUS", 0),
                "confirmed_mappings": counts.get("VERSION_RANGE_MATCH", 0),
                "potential_mappings": counts.get("AMBIGUOUS", 0),
                "vendors": len({row.get("vendor") for row in vuln_rows}),
                "firmware": len({row.get("record_id") for row in vuln_rows}),
                "components": len({row.get("canonical_component") for row in vuln_rows}),
            }
        )
    return sorted(output, key=lambda row: (-int(row["mapping_rows"]), row["vulnerability_id"]))


def _slug(value: str) -> str:
    slug = re.sub(r"[^A-Za-z0-9._-]+", "_", value.strip().lower()).strip("_")
    return slug or "unknown"


def _markdown(summary: Dict[str, Any]) -> str:
    lines = [
        f"# {summary['name']}",
        "",
        f"- generated_at: `{summary['generated_at']}`",
        f"- normalized_run_dir: `{summary['normalized_run_dir']}`",
        f"- selected_rows: {summary['selected_rows']}",
        f"- versioned_rows: {summary['versioned_rows']}",
        f"- global_unique_query_components: {summary['global_unique_query_components']}",
        f"- batch_count: {summary['batch_count']}",
        f"- completed_batches: {summary['completed_batches']}",
        f"- failed_batches: {summary['failed_batches']}",
        f"- query_error_rows: {summary['query_error_rows']}",
        f"- mapping_rows: {summary['mapping_rows']}",
        f"- mapping_status_counts: `{json.dumps(summary['mapping_status_counts'], sort_keys=True)}`",
        "",
        "## Outputs",
        "",
    ]
    for key, value in summary["outputs"].items():
        lines.append(f"- {key}: `{value}`")
    lines.append("")
    return "\n".join(lines)
