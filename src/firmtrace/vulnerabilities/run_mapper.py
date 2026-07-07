"""Map normalized component run artifacts to vulnerability mappings."""

from __future__ import annotations

from collections import Counter, defaultdict
import json
from pathlib import Path
from time import sleep
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from firmtrace.collection.download_runs import write_csv, write_json, write_jsonl
from firmtrace.collection.records import utc_now_iso
from firmtrace.vulnerabilities.clients import VulnerabilitySourceBundle
from firmtrace.vulnerabilities.mapper import VulnerabilityMapper
from firmtrace.vulnerabilities.versioning import is_unknown_version


MAPPING_FIELDS = [
    "mapping_index",
    "normalization_index",
    "identification_index",
    "identification_id",
    "record_id",
    "extraction_id",
    "vendor",
    "product",
    "model",
    "firmware_version",
    "canonical_component",
    "canonical_id",
    "version",
    "purl",
    "cpe",
    "source_component_confidence",
    "normalization_confidence",
    "component_confidence",
    "vulnerability_id",
    "mapping_status",
    "match_method",
    "confidence",
    "epss_score",
    "epss_percentile",
    "kev",
    "severity",
    "published_at",
    "mapped_at",
    "evidence_json",
    "metadata_json",
]

ERROR_FIELDS = [
    "canonical_component",
    "canonical_id",
    "version",
    "purl",
    "cpe",
    "row_count",
    "error",
]


def map_vulnerability_run(
    *,
    normalized_run_dir: str,
    output_dir: str,
    name: str = "vulnerability_mapping_run",
    sources: Optional[VulnerabilitySourceBundle] = None,
    limit: Optional[int] = None,
    max_unique_queries: Optional[int] = None,
    min_component_confidence: float = 0.0,
    query_delay_seconds: float = 0.0,
    canonical_ids: Optional[Sequence[str]] = None,
    components: Optional[Sequence[str]] = None,
    vendors: Optional[Sequence[str]] = None,
    versions: Optional[Sequence[str]] = None,
    include_unknown_versions: bool = False,
) -> Dict[str, Any]:
    """Map a normalized run's top-1 component rows to vulnerabilities."""

    if limit is not None and limit < 0:
        raise ValueError("limit must be non-negative")
    if max_unique_queries is not None and max_unique_queries < 0:
        raise ValueError("max_unique_queries must be non-negative")
    if min_component_confidence < 0.0 or min_component_confidence > 1.0:
        raise ValueError("min_component_confidence must be in [0, 1]")
    if query_delay_seconds < 0.0:
        raise ValueError("query_delay_seconds must be non-negative")

    run_path = Path(normalized_run_dir)
    top1_path = run_path / "normalized_top1_components.jsonl"
    if not top1_path.exists():
        raise FileNotFoundError(f"missing normalized top1 rows: {top1_path}")

    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    outputs = {
        "summary_json": str(out / "vulnerability_mapping_run_summary.json"),
        "mappings_jsonl": str(out / "vulnerability_mappings.jsonl"),
        "mappings_csv": str(out / "vulnerability_mappings.csv"),
        "query_components_jsonl": str(out / "vulnerability_query_components.jsonl"),
        "errors_csv": str(out / "vulnerability_mapping_errors.csv"),
        "vendor_coverage_csv": str(out / "vulnerability_mapping_coverage_by_vendor.csv"),
        "component_coverage_csv": str(out / "vulnerability_mapping_coverage_by_component.csv"),
        "top_vulnerabilities_csv": str(out / "top_vulnerabilities.csv"),
        "markdown": str(out / "vulnerability_mapping_run.md"),
    }

    all_rows = _load_jsonl(top1_path)
    selected_rows = _select_rows(
        all_rows,
        limit=limit,
        min_component_confidence=min_component_confidence,
        canonical_ids=set(canonical_ids or []),
        components={value.casefold() for value in (components or [])},
        vendors={value.casefold() for value in (vendors or [])},
        versions=set(versions or []),
    )
    skipped_unknown = [row for row in selected_rows if is_unknown_version(row.get("raw_version"))]
    mappable_rows = selected_rows if include_unknown_versions else [row for row in selected_rows if not is_unknown_version(row.get("raw_version"))]
    grouped = _group_rows(mappable_rows)
    query_items = list(grouped.items())
    if max_unique_queries is not None:
        query_items = query_items[:max_unique_queries]

    mapper = VulnerabilityMapper(sources=sources)
    started_at = utc_now_iso()
    mapping_rows: List[Dict[str, Any]] = []
    error_rows: List[Dict[str, Any]] = []
    query_component_rows: List[Dict[str, Any]] = []

    for query_index, (key, rows) in enumerate(query_items):
        if query_index > 0 and query_delay_seconds:
            sleep(query_delay_seconds)
        query_component_rows.append(_query_component_row(key, rows))
        component = _component_for_mapper(rows[0])
        try:
            mappings = mapper.map_component(component)
        except Exception as exc:  # pragma: no cover - live source defensive path
            error_rows.append(_error_row(key, rows, exc))
            continue
        for row in rows:
            for mapping in mappings:
                mapping_rows.append(_mapping_row(len(mapping_rows) + 1, row, mapping.to_dict()))

    finished_at = utc_now_iso()
    vendor_rows = _vendor_coverage(selected_rows, mapping_rows)
    component_rows = _component_coverage(selected_rows, mapping_rows)
    top_vuln_rows = _top_vulnerabilities(mapping_rows)
    status_counts = Counter(row["mapping_status"] for row in mapping_rows)
    summary = {
        "name": name,
        "generated_at": finished_at,
        "started_at": started_at,
        "finished_at": finished_at,
        "normalized_run_dir": str(run_path),
        "top1_path": str(top1_path),
        "output_dir": str(out),
        "filters": {
            "limit": limit,
            "max_unique_queries": max_unique_queries,
            "min_component_confidence": min_component_confidence,
            "query_delay_seconds": query_delay_seconds,
            "canonical_ids": list(canonical_ids or []),
            "components": list(components or []),
            "vendors": list(vendors or []),
            "versions": list(versions or []),
            "include_unknown_versions": include_unknown_versions,
        },
        "input_rows": len(all_rows),
        "selected_rows": len(selected_rows),
        "skipped_unknown_version_rows": 0 if include_unknown_versions else len(skipped_unknown),
        "mappable_rows": len(mappable_rows),
        "unique_query_components": len(grouped),
        "queried_components": len(query_items),
        "query_error_rows": len(error_rows),
        "mapping_rows": len(mapping_rows),
        "unique_vulnerabilities": len({row["vulnerability_id"] for row in mapping_rows}),
        "mapping_status_counts": dict(status_counts),
        "vendor_coverage": vendor_rows,
        "component_coverage": component_rows,
        "outputs": outputs,
    }

    write_json(Path(outputs["summary_json"]), summary)
    write_jsonl(Path(outputs["mappings_jsonl"]), mapping_rows)
    write_jsonl(Path(outputs["query_components_jsonl"]), query_component_rows)
    write_csv(Path(outputs["mappings_csv"]), mapping_rows, MAPPING_FIELDS)
    write_csv(Path(outputs["errors_csv"]), error_rows, ERROR_FIELDS)
    write_csv(Path(outputs["vendor_coverage_csv"]), vendor_rows)
    write_csv(Path(outputs["component_coverage_csv"]), component_rows)
    write_csv(Path(outputs["top_vulnerabilities_csv"]), top_vuln_rows)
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
    limit: Optional[int],
    min_component_confidence: float,
    canonical_ids: set[str],
    components: set[str],
    vendors: set[str],
    versions: set[str],
) -> List[Dict[str, Any]]:
    selected = []
    for row in rows:
        component_confidence = _component_confidence(row)
        if component_confidence < min_component_confidence:
            continue
        if canonical_ids and str(row.get("canonical_id") or "") not in canonical_ids:
            continue
        if components and str(row.get("canonical_component") or "").casefold() not in components:
            continue
        if vendors and str(row.get("vendor") or "").casefold() not in vendors:
            continue
        if versions and str(row.get("raw_version") or "") not in versions:
            continue
        selected.append(row)
        if limit is not None and len(selected) >= limit:
            break
    return selected


def _group_rows(rows: Iterable[Dict[str, Any]]) -> Dict[Tuple[str, str, str, str], List[Dict[str, Any]]]:
    grouped: Dict[Tuple[str, str, str, str], List[Dict[str, Any]]] = defaultdict(list)
    for row in rows:
        key = (
            str(row.get("canonical_id") or ""),
            str(row.get("raw_version") or ""),
            str(row.get("purl") or ""),
            str(row.get("cpe") or ""),
        )
        grouped[key].append(row)
    return dict(sorted(grouped.items(), key=lambda item: (item[0][0], item[0][1], item[0][2], item[0][3])))


def _component_for_mapper(row: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "normalized_id": _normalized_id(row),
        "identification_id": row.get("identification_id") or "",
        "record_id": row.get("record_id") or "",
        "extraction_id": row.get("extraction_id") or "",
        "canonical_component": row.get("canonical_component") or "",
        "canonical_id": row.get("canonical_id") or "",
        "raw_version": row.get("raw_version") or row.get("version"),
        "version": row.get("raw_version") or row.get("version"),
        "purl": row.get("purl") or "",
        "cpe": row.get("cpe") or "",
        "confidence": _component_confidence(row),
    }


def _mapping_row(index: int, row: Dict[str, Any], mapping: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "mapping_index": index,
        "normalization_index": row.get("normalization_index") or "",
        "identification_index": row.get("identification_index") or "",
        "identification_id": row.get("identification_id") or "",
        "record_id": row.get("record_id") or "",
        "extraction_id": row.get("extraction_id") or "",
        "vendor": row.get("vendor") or "UNKNOWN",
        "product": row.get("product") or "",
        "model": row.get("model") or "",
        "firmware_version": row.get("firmware_version") or "",
        "canonical_component": row.get("canonical_component") or mapping.get("canonical_component") or "",
        "canonical_id": row.get("canonical_id") or mapping.get("canonical_id") or "",
        "version": row.get("raw_version") or mapping.get("version") or "",
        "purl": row.get("purl") or mapping.get("purl") or "",
        "cpe": row.get("cpe") or mapping.get("cpe") or "",
        "source_component_confidence": row.get("source_component_confidence") or 0.0,
        "normalization_confidence": row.get("confidence") or 0.0,
        "component_confidence": _component_confidence(row),
        "vulnerability_id": mapping.get("vulnerability_id") or "",
        "mapping_status": mapping.get("mapping_status") or "",
        "match_method": mapping.get("match_method") or "",
        "confidence": mapping.get("confidence") or 0.0,
        "epss_score": mapping.get("epss_score"),
        "epss_percentile": mapping.get("epss_percentile"),
        "kev": bool(mapping.get("kev")),
        "severity": mapping.get("severity") or "",
        "published_at": mapping.get("published_at") or "",
        "mapped_at": mapping.get("mapped_at") or "",
        "evidence_json": json.dumps(mapping.get("evidence") or [], sort_keys=True),
        "metadata_json": json.dumps(mapping.get("metadata") or {}, sort_keys=True),
    }


def _query_component_row(key: Tuple[str, str, str, str], rows: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    first = rows[0]
    return {
        "canonical_component": first.get("canonical_component") or "",
        "canonical_id": key[0],
        "version": key[1],
        "purl": key[2],
        "cpe": key[3],
        "row_count": len(rows),
        "vendor_count": len({row.get("vendor") or "UNKNOWN" for row in rows}),
        "firmware_count": len({row.get("record_id") or "" for row in rows}),
        "component_confidence": _component_confidence(first),
    }


def _error_row(key: Tuple[str, str, str, str], rows: Sequence[Dict[str, Any]], exc: Exception) -> Dict[str, Any]:
    first = rows[0]
    return {
        "canonical_component": first.get("canonical_component") or "",
        "canonical_id": key[0],
        "version": key[1],
        "purl": key[2],
        "cpe": key[3],
        "row_count": len(rows),
        "error": f"{type(exc).__name__}:{exc}",
    }


def _vendor_coverage(selected_rows: Iterable[Dict[str, Any]], mapping_rows: Iterable[Dict[str, Any]]) -> List[Dict[str, Any]]:
    by_vendor: Dict[str, Dict[str, Any]] = defaultdict(lambda: defaultdict(int))
    for row in selected_rows:
        vendor = str(row.get("vendor") or "UNKNOWN")
        by_vendor[vendor]["selected_rows"] += 1
        if is_unknown_version(row.get("raw_version")):
            by_vendor[vendor]["unknown_version_rows"] += 1
    vuln_sets: Dict[str, set[str]] = defaultdict(set)
    for row in mapping_rows:
        vendor = str(row.get("vendor") or "UNKNOWN")
        by_vendor[vendor]["mapping_rows"] += 1
        by_vendor[vendor][f"{str(row.get('mapping_status') or '').casefold()}_rows"] += 1
        vuln_sets[vendor].add(str(row.get("vulnerability_id") or ""))
    return [
        {
            "vendor": vendor,
            "selected_rows": values["selected_rows"],
            "unknown_version_rows": values["unknown_version_rows"],
            "mapping_rows": values["mapping_rows"],
            "confirmed_rows": values["confirmed_rows"],
            "potential_rows": values["potential_rows"],
            "unique_vulnerabilities": len(vuln_sets[vendor]),
            "mapping_rate": _ratio(values["mapping_rows"], values["selected_rows"]),
        }
        for vendor, values in sorted(by_vendor.items())
    ]


def _component_coverage(selected_rows: Iterable[Dict[str, Any]], mapping_rows: Iterable[Dict[str, Any]]) -> List[Dict[str, Any]]:
    by_component: Dict[str, Dict[str, Any]] = defaultdict(lambda: defaultdict(int))
    for row in selected_rows:
        component = str(row.get("canonical_component") or "UNKNOWN")
        by_component[component]["selected_rows"] += 1
        if is_unknown_version(row.get("raw_version")):
            by_component[component]["unknown_version_rows"] += 1
    vuln_sets: Dict[str, set[str]] = defaultdict(set)
    for row in mapping_rows:
        component = str(row.get("canonical_component") or "UNKNOWN")
        by_component[component]["mapping_rows"] += 1
        by_component[component][f"{str(row.get('mapping_status') or '').casefold()}_rows"] += 1
        vuln_sets[component].add(str(row.get("vulnerability_id") or ""))
    return [
        {
            "canonical_component": component,
            "selected_rows": values["selected_rows"],
            "unknown_version_rows": values["unknown_version_rows"],
            "mapping_rows": values["mapping_rows"],
            "confirmed_rows": values["confirmed_rows"],
            "potential_rows": values["potential_rows"],
            "unique_vulnerabilities": len(vuln_sets[component]),
            "mapping_rate": _ratio(values["mapping_rows"], values["selected_rows"]),
        }
        for component, values in sorted(by_component.items())
    ]


def _top_vulnerabilities(rows: Iterable[Dict[str, Any]]) -> List[Dict[str, Any]]:
    grouped: Dict[str, Dict[str, Any]] = defaultdict(lambda: defaultdict(int))
    firmware_sets: Dict[str, set[str]] = defaultdict(set)
    vendor_sets: Dict[str, set[str]] = defaultdict(set)
    component_sets: Dict[str, set[str]] = defaultdict(set)
    for row in rows:
        vuln = str(row.get("vulnerability_id") or "")
        grouped[vuln]["mapping_rows"] += 1
        grouped[vuln][f"{str(row.get('mapping_status') or '').casefold()}_rows"] += 1
        firmware_sets[vuln].add(str(row.get("record_id") or ""))
        vendor_sets[vuln].add(str(row.get("vendor") or "UNKNOWN"))
        component_sets[vuln].add(str(row.get("canonical_component") or ""))
    output = []
    for vuln, values in grouped.items():
        output.append(
            {
                "vulnerability_id": vuln,
                "mapping_rows": values["mapping_rows"],
                "confirmed_rows": values["confirmed_rows"],
                "potential_rows": values["potential_rows"],
                "firmware_count": len(firmware_sets[vuln]),
                "vendor_count": len(vendor_sets[vuln]),
                "component_count": len(component_sets[vuln]),
            }
        )
    return sorted(output, key=lambda row: (-int(row["firmware_count"]), row["vulnerability_id"]))


def _component_confidence(row: Dict[str, Any]) -> float:
    values = []
    for key in ("source_component_confidence", "confidence"):
        try:
            values.append(float(row.get(key)))
        except (TypeError, ValueError):
            continue
    return round(min(values), 4) if values else 0.0


def _normalized_id(row: Dict[str, Any]) -> str:
    return f"norm_{row.get('normalization_index') or row.get('identification_index') or row.get('record_id')}"


def _markdown(summary: Dict[str, Any]) -> str:
    lines = [
        f"# {summary['name']}",
        "",
        f"- generated_at: `{summary['generated_at']}`",
        f"- normalized_run_dir: `{summary['normalized_run_dir']}`",
        f"- selected_rows: {summary['selected_rows']}",
        f"- skipped_unknown_version_rows: {summary['skipped_unknown_version_rows']}",
        f"- unique_query_components: {summary['unique_query_components']}",
        f"- queried_components: {summary['queried_components']}",
        f"- query_error_rows: {summary['query_error_rows']}",
        f"- mapping_rows: {summary['mapping_rows']}",
        f"- unique_vulnerabilities: {summary['unique_vulnerabilities']}",
        f"- mapping_status_counts: `{json.dumps(summary['mapping_status_counts'], sort_keys=True)}`",
        "",
        "## Outputs",
        "",
    ]
    for key, value in summary["outputs"].items():
        lines.append(f"- {key}: `{value}`")
    lines.append("")
    return "\n".join(lines)


def _ratio(numerator: int, denominator: int) -> float:
    if denominator <= 0:
        return 0.0
    return round(numerator / denominator, 6)
