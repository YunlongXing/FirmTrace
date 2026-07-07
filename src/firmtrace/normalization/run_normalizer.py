"""Normalize component-identification run artifacts."""

from __future__ import annotations

from collections import Counter, defaultdict
import json
from pathlib import Path
from statistics import mean
from typing import Any, Dict, Iterable, List, Optional

from firmtrace.collection.download_runs import write_csv, write_json, write_jsonl
from firmtrace.collection.records import utc_now_iso
from firmtrace.normalization.normalizer import ComponentNormalizer


NORMALIZED_COMPONENT_FIELDS = [
    "normalization_index",
    "identification_index",
    "identification_id",
    "record_id",
    "extraction_id",
    "vendor",
    "product",
    "model",
    "firmware_version",
    "extraction_status",
    "filesystem_type",
    "raw_name",
    "raw_version",
    "source_component_confidence",
    "canonical_component",
    "canonical_id",
    "purl",
    "cpe",
    "confidence",
    "rank",
    "match_type",
    "match_score",
    "aliases_json",
    "metadata_json",
    "normalized_at",
]

UNMATCHED_FIELDS = [
    "identification_index",
    "identification_id",
    "record_id",
    "vendor",
    "product",
    "model",
    "firmware_version",
    "raw_name",
    "raw_version",
    "source_component_confidence",
    "reason",
]


def normalize_component_identification_run(
    *,
    run_dir: str,
    output_dir: str,
    name: str = "component_normalization_run",
    top_k: int = 3,
    min_confidence: float = 0.0,
    include_unknown: bool = False,
) -> Dict[str, Any]:
    """Normalize a Phase 3 component-identification run directory."""

    if top_k <= 0:
        raise ValueError("top_k must be positive")
    if min_confidence < 0.0 or min_confidence > 1.0:
        raise ValueError("min_confidence must be in [0, 1]")

    run_path = Path(run_dir)
    identifications_path = run_path / "component_identifications.jsonl"
    if not identifications_path.exists():
        raise FileNotFoundError(f"missing component identifications: {identifications_path}")

    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    outputs = {
        "summary_json": str(out / "normalization_run_summary.json"),
        "normalized_jsonl": str(out / "normalized_components.jsonl"),
        "normalized_csv": str(out / "normalized_components.csv"),
        "top1_jsonl": str(out / "normalized_top1_components.jsonl"),
        "top1_csv": str(out / "normalized_top1_components.csv"),
        "unmatched_csv": str(out / "normalization_unmatched.csv"),
        "vendor_coverage_csv": str(out / "normalization_coverage_by_vendor.csv"),
        "component_coverage_csv": str(out / "normalization_coverage_by_component.csv"),
        "top_components_csv": str(out / "normalized_top_components.csv"),
        "alias_database_json": str(out / "normalization_alias_database.json"),
        "markdown": str(out / "normalization_run.md"),
    }

    normalizer = ComponentNormalizer()
    started_at = utc_now_iso()
    identification_rows = _load_jsonl(identifications_path)
    normalized_rows: List[Dict[str, Any]] = []
    top1_rows: List[Dict[str, Any]] = []
    unmatched_rows: List[Dict[str, Any]] = []
    by_identification: Dict[str, List[Dict[str, Any]]] = defaultdict(list)

    for row in identification_rows:
        results = normalizer.normalize(
            raw_name=str(row.get("component_name") or ""),
            raw_version=row.get("version"),
            top_k=top_k,
            min_confidence=min_confidence,
            identification_id=str(row.get("identification_id") or ""),
            record_id=str(row.get("record_id") or ""),
            extraction_id=str(row.get("extraction_id") or ""),
        )
        if not include_unknown:
            results = [result for result in results if result.match_type != "unknown"]
        if not results:
            unmatched_rows.append(_unmatched_row(row, "no_alias_candidate"))
            continue
        for result in results:
            normalized_row = _normalized_row(len(normalized_rows) + 1, row, result.to_dict())
            normalized_rows.append(normalized_row)
            by_identification[_identification_key(row)].append(normalized_row)

    for rows in by_identification.values():
        ranked = sorted(rows, key=lambda item: (int(item["rank"]), -float(item["confidence"])))
        top1_rows.append(ranked[0])

    finished_at = utc_now_iso()
    vendor_rows = _vendor_coverage(identification_rows, top1_rows, unmatched_rows)
    component_rows = _component_coverage(identification_rows, top1_rows, unmatched_rows)
    top_component_rows = _top_components(top1_rows)
    summary = {
        "name": name,
        "generated_at": finished_at,
        "started_at": started_at,
        "finished_at": finished_at,
        "run_dir": str(run_path),
        "identifications_path": str(identifications_path),
        "output_dir": str(out),
        "filters": {
            "top_k": top_k,
            "min_confidence": min_confidence,
            "include_unknown": include_unknown,
        },
        "input_identification_rows": len(identification_rows),
        "normalized_candidate_rows": len(normalized_rows),
        "top1_rows": len(top1_rows),
        "unmatched_rows": len(unmatched_rows),
        "normalization_coverage_rate": _ratio(len(top1_rows), len(identification_rows)),
        "unique_raw_components": len({row.get("component_name") for row in identification_rows}),
        "unique_canonical_components": len({row.get("canonical_component") for row in top1_rows}),
        "unique_canonical_versions": len({(row.get("canonical_id"), row.get("raw_version")) for row in top1_rows}),
        "match_type_counts": dict(Counter(row["match_type"] for row in normalized_rows)),
        "versioned_top1_rows": sum(1 for row in top1_rows if not _unknown_version(row.get("raw_version"))),
        "unknown_version_top1_rows": sum(1 for row in top1_rows if _unknown_version(row.get("raw_version"))),
        "purl_rows": sum(1 for row in top1_rows if row.get("purl")),
        "cpe_rows": sum(1 for row in top1_rows if row.get("cpe")),
        "vendor_coverage": vendor_rows,
        "component_coverage": component_rows,
        "outputs": outputs,
    }

    write_json(Path(outputs["summary_json"]), summary)
    write_jsonl(Path(outputs["normalized_jsonl"]), normalized_rows)
    write_jsonl(Path(outputs["top1_jsonl"]), top1_rows)
    write_csv(Path(outputs["normalized_csv"]), normalized_rows, NORMALIZED_COMPONENT_FIELDS)
    write_csv(Path(outputs["top1_csv"]), top1_rows, NORMALIZED_COMPONENT_FIELDS)
    write_csv(Path(outputs["unmatched_csv"]), unmatched_rows, UNMATCHED_FIELDS)
    write_csv(Path(outputs["vendor_coverage_csv"]), vendor_rows)
    write_csv(Path(outputs["component_coverage_csv"]), component_rows)
    write_csv(Path(outputs["top_components_csv"]), top_component_rows)
    write_json(Path(outputs["alias_database_json"]), {"entries": normalizer.alias_database.to_jsonable()})
    Path(outputs["markdown"]).write_text(_markdown(summary), encoding="utf-8")
    return summary


def _load_jsonl(path: Path) -> List[Dict[str, Any]]:
    rows = []
    with path.open("r", encoding="utf-8") as handle:
        for line in handle:
            if line.strip():
                rows.append(json.loads(line))
    return rows


def _normalized_row(index: int, source: Dict[str, Any], normalized: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "normalization_index": index,
        "identification_index": source.get("identification_index") or "",
        "identification_id": source.get("identification_id") or "",
        "record_id": source.get("record_id") or "",
        "extraction_id": source.get("extraction_id") or "",
        "vendor": source.get("vendor") or "UNKNOWN",
        "product": source.get("product") or "",
        "model": source.get("model") or "",
        "firmware_version": source.get("firmware_version") or "",
        "extraction_status": source.get("extraction_status") or "",
        "filesystem_type": source.get("filesystem_type") or "UNKNOWN",
        "raw_name": normalized.get("raw_name") or "",
        "raw_version": normalized.get("raw_version") or "unknown",
        "source_component_confidence": source.get("confidence") or 0.0,
        "canonical_component": normalized.get("canonical_component") or "",
        "canonical_id": normalized.get("canonical_id") or "",
        "purl": normalized.get("purl") or "",
        "cpe": normalized.get("cpe") or "",
        "confidence": normalized.get("confidence") or 0.0,
        "rank": normalized.get("rank") or 1,
        "match_type": normalized.get("match_type") or "",
        "match_score": normalized.get("match_score") or 0.0,
        "aliases_json": json.dumps(normalized.get("aliases") or [], sort_keys=True),
        "metadata_json": json.dumps(normalized.get("metadata") or {}, sort_keys=True),
        "normalized_at": normalized.get("normalized_at") or "",
    }


def _unmatched_row(source: Dict[str, Any], reason: str) -> Dict[str, Any]:
    return {
        "identification_index": source.get("identification_index") or "",
        "identification_id": source.get("identification_id") or "",
        "record_id": source.get("record_id") or "",
        "vendor": source.get("vendor") or "UNKNOWN",
        "product": source.get("product") or "",
        "model": source.get("model") or "",
        "firmware_version": source.get("firmware_version") or "",
        "raw_name": source.get("component_name") or "",
        "raw_version": source.get("version") or "unknown",
        "source_component_confidence": source.get("confidence") or 0.0,
        "reason": reason,
    }


def _identification_key(row: Dict[str, Any]) -> str:
    value = row.get("identification_id") or row.get("identification_index")
    if value:
        return str(value)
    return "|".join(
        str(row.get(key) or "")
        for key in ("record_id", "component_name", "version", "source_root")
    )


def _vendor_coverage(
    identification_rows: Iterable[Dict[str, Any]],
    top1_rows: Iterable[Dict[str, Any]],
    unmatched_rows: Iterable[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    by_vendor: Dict[str, Dict[str, int]] = defaultdict(lambda: defaultdict(int))
    for row in identification_rows:
        by_vendor[str(row.get("vendor") or "UNKNOWN")]["identification_rows"] += 1
    for row in top1_rows:
        vendor = str(row.get("vendor") or "UNKNOWN")
        by_vendor[vendor]["top1_rows"] += 1
        by_vendor[vendor][f"{row.get('match_type')}_rows"] += 1
        if _unknown_version(row.get("raw_version")):
            by_vendor[vendor]["unknown_version_rows"] += 1
    for row in unmatched_rows:
        by_vendor[str(row.get("vendor") or "UNKNOWN")]["unmatched_rows"] += 1
    return [
        {
            "vendor": vendor,
            "identification_rows": values["identification_rows"],
            "top1_rows": values["top1_rows"],
            "exact_alias_rows": values["exact_alias_rows"],
            "fuzzy_alias_rows": values["fuzzy_alias_rows"],
            "unknown_rows": values["unknown_rows"],
            "unknown_version_rows": values["unknown_version_rows"],
            "unmatched_rows": values["unmatched_rows"],
            "coverage_rate": _ratio(values["top1_rows"], values["identification_rows"]),
        }
        for vendor, values in sorted(by_vendor.items())
    ]


def _component_coverage(
    identification_rows: Iterable[Dict[str, Any]],
    top1_rows: Iterable[Dict[str, Any]],
    unmatched_rows: Iterable[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    by_component: Dict[str, Dict[str, int]] = defaultdict(lambda: defaultdict(int))
    for row in identification_rows:
        by_component[str(row.get("component_name") or "UNKNOWN")]["identification_rows"] += 1
    for row in top1_rows:
        raw_name = str(row.get("raw_name") or "UNKNOWN")
        by_component[raw_name]["top1_rows"] += 1
        by_component[raw_name][f"{row.get('match_type')}_rows"] += 1
    for row in unmatched_rows:
        by_component[str(row.get("raw_name") or "UNKNOWN")]["unmatched_rows"] += 1
    return [
        {
            "raw_name": raw_name,
            "identification_rows": values["identification_rows"],
            "top1_rows": values["top1_rows"],
            "exact_alias_rows": values["exact_alias_rows"],
            "fuzzy_alias_rows": values["fuzzy_alias_rows"],
            "unknown_rows": values["unknown_rows"],
            "unmatched_rows": values["unmatched_rows"],
            "coverage_rate": _ratio(values["top1_rows"], values["identification_rows"]),
        }
        for raw_name, values in sorted(by_component.items())
    ]


def _top_components(rows: Iterable[Dict[str, Any]]) -> List[Dict[str, Any]]:
    grouped: Dict[tuple[str, str], Dict[str, Any]] = {}
    confidences: Dict[tuple[str, str], List[float]] = defaultdict(list)
    for row in rows:
        key = (str(row.get("canonical_component") or ""), str(row.get("raw_version") or "unknown"))
        item = grouped.setdefault(
            key,
            {
                "canonical_component": key[0],
                "canonical_id": row.get("canonical_id") or "",
                "raw_version": key[1],
                "firmware_count": set(),
                "vendor_count": set(),
                "identification_count": 0,
            },
        )
        item["firmware_count"].add(row.get("record_id") or "")
        item["vendor_count"].add(row.get("vendor") or "UNKNOWN")
        item["identification_count"] += 1
        confidences[key].append(float(row.get("confidence") or 0.0))
    output = []
    for key, item in grouped.items():
        output.append(
            {
                "canonical_component": item["canonical_component"],
                "canonical_id": item["canonical_id"],
                "raw_version": item["raw_version"],
                "firmware_count": len(item["firmware_count"]),
                "vendor_count": len(item["vendor_count"]),
                "identification_count": item["identification_count"],
                "mean_confidence": round(mean(confidences[key]), 6) if confidences[key] else 0.0,
                "max_confidence": round(max(confidences[key]), 6) if confidences[key] else 0.0,
            }
        )
    return sorted(output, key=lambda row: (-int(row["firmware_count"]), row["canonical_component"], row["raw_version"]))


def _markdown(summary: Dict[str, Any]) -> str:
    lines = [
        f"# {summary['name']}",
        "",
        f"- generated_at: `{summary['generated_at']}`",
        f"- run_dir: `{summary['run_dir']}`",
        f"- input_identification_rows: {summary['input_identification_rows']}",
        f"- top1_rows: {summary['top1_rows']}",
        f"- normalized_candidate_rows: {summary['normalized_candidate_rows']}",
        f"- unmatched_rows: {summary['unmatched_rows']}",
        f"- normalization_coverage_rate: {summary['normalization_coverage_rate']}",
        f"- unique_canonical_components: {summary['unique_canonical_components']}",
        f"- unique_canonical_versions: {summary['unique_canonical_versions']}",
        f"- match_type_counts: `{json.dumps(summary['match_type_counts'], sort_keys=True)}`",
        "",
        "## Outputs",
        "",
    ]
    for key, value in summary["outputs"].items():
        lines.append(f"- {key}: `{value}`")
    lines.append("")
    return "\n".join(lines)


def _unknown_version(version: Any) -> bool:
    if version is None:
        return True
    return str(version).strip().casefold() in {"", "unknown", "*", "-", "n/a", "none", "null"}


def _ratio(numerator: int, denominator: int) -> float:
    if denominator <= 0:
        return 0.0
    return round(numerator / denominator, 6)
