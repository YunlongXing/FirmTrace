#!/usr/bin/env python3
"""Merge multiple Phase 4 normalized component run artifacts.

The script preserves the artifact shape emitted by ``normalize-component-run``
and ``component-precision-filter-run`` while recomputing run-level summaries
after concatenating several normalized runs.
"""

from __future__ import annotations

import argparse
import csv
import json
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Sequence, Tuple


UNKNOWN_VERSIONS = {
    "",
    "-",
    "?",
    "n/a",
    "na",
    "none",
    "not available",
    "not_applicable",
    "null",
    "unk",
    "unknown",
}


def main() -> int:
    args = _parse_args()
    sources = [_parse_source(spec) for spec in args.source]
    output_dir = Path(args.output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    normalized_rows, top1_rows, source_summaries = _merge_sources(
        sources,
        dedupe_record_id_prefer_first=args.dedupe_record_id_prefer_first,
    )
    normalized_fields = _field_order(normalized_rows)
    top1_fields = _field_order(top1_rows)

    write_jsonl(output_dir / "normalized_components.jsonl", normalized_rows)
    write_csv(output_dir / "normalized_components.csv", normalized_rows, normalized_fields)
    write_jsonl(output_dir / "normalized_top1_components.jsonl", top1_rows)
    write_csv(output_dir / "normalized_top1_components.csv", top1_rows, top1_fields)
    write_csv(output_dir / "normalized_top_components.csv", _top_components(top1_rows), TOP_COMPONENT_FIELDS)
    write_csv(
        output_dir / "normalization_coverage_by_vendor.csv",
        _coverage_by_vendor(top1_rows),
        VENDOR_COVERAGE_FIELDS,
    )
    write_csv(
        output_dir / "normalization_coverage_by_component.csv",
        _coverage_by_component(top1_rows),
        COMPONENT_COVERAGE_FIELDS,
    )
    _write_alias_database(output_dir / "normalization_alias_database.json", sources)

    summary = _summary(args.name, output_dir, normalized_rows, top1_rows, source_summaries)
    write_json(output_dir / "normalization_run_summary.json", summary)
    (output_dir / "normalization_run.md").write_text(_markdown(summary), encoding="utf-8")
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


def _parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--source",
        action="append",
        required=True,
        help="Source run as LABEL=PATH. May be repeated.",
    )
    parser.add_argument("--output-dir", required=True)
    parser.add_argument("--name", default="combined_normalization_run")
    parser.add_argument(
        "--dedupe-record-id-prefer-first",
        action="store_true",
        help=(
            "Skip rows from later sources when their record_id appeared in an "
            "earlier source. This keeps firmware-level measurements from "
            "double-counting reprocessed firmware."
        ),
    )
    return parser.parse_args()


def _parse_source(spec: str) -> Tuple[str, Path]:
    if "=" not in spec:
        raise SystemExit(f"--source must be LABEL=PATH, got: {spec}")
    label, path = spec.split("=", 1)
    label = label.strip()
    if not label:
        raise SystemExit(f"--source label is empty: {spec}")
    return label, Path(path)


def _merge_sources(
    sources: Sequence[Tuple[str, Path]],
    *,
    dedupe_record_id_prefer_first: bool = False,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], List[Dict[str, Any]]]:
    normalized_rows: List[Dict[str, Any]] = []
    top1_rows: List[Dict[str, Any]] = []
    source_summaries: List[Dict[str, Any]] = []
    seen_record_ids: set[str] = set()
    next_index = 1

    for label, path in sources:
        source_normalized = list(read_jsonl(path / "normalized_components.jsonl"))
        source_top1 = list(read_jsonl(path / "normalized_top1_components.jsonl"))
        source_record_ids = _record_ids(source_top1 or source_normalized)
        skipped_record_ids: set[str] = set()
        if dedupe_record_id_prefer_first:
            skipped_record_ids = source_record_ids & seen_record_ids
            if skipped_record_ids:
                source_normalized = [
                    row for row in source_normalized if _row_record_id(row) not in skipped_record_ids
                ]
                source_top1 = [row for row in source_top1 if _row_record_id(row) not in skipped_record_ids]
            seen_record_ids.update(source_record_ids - skipped_record_ids)
        index_map: Dict[str, int] = {}
        source_start = next_index

        for row in source_normalized:
            item = dict(row)
            old_index = _index_key(item.get("normalization_index"))
            item["normalization_index"] = next_index
            if old_index:
                index_map[old_index] = next_index
            next_index += 1
            normalized_rows.append(item)

        for row in source_top1:
            item = dict(row)
            old_index = _index_key(item.get("normalization_index"))
            if old_index and old_index in index_map:
                item["normalization_index"] = index_map[old_index]
            else:
                item["normalization_index"] = next_index
                next_index += 1
            top1_rows.append(item)

        source_summary = _load_source_summary(path)
        source_summaries.append(
            {
                "label": label,
                "path": str(path),
                "normalized_rows": len(source_normalized),
                "top1_rows": len(source_top1),
                "input_record_ids": len(source_record_ids),
                "skipped_duplicate_record_ids": len(skipped_record_ids),
                "start_normalization_index": source_start,
                "end_normalization_index": next_index - 1,
                "source_summary_name": source_summary.get("name"),
            }
        )

    return normalized_rows, top1_rows, source_summaries


def _record_ids(rows: Sequence[Dict[str, Any]]) -> set[str]:
    return {record_id for row in rows if (record_id := _row_record_id(row))}


def _row_record_id(row: Dict[str, Any]) -> str:
    return str(row.get("record_id") or "")


def _index_key(value: Any) -> str:
    return "" if value is None else str(value)


def _load_source_summary(path: Path) -> Dict[str, Any]:
    summary_path = path / "normalization_run_summary.json"
    if not summary_path.exists():
        return {}
    return json.loads(summary_path.read_text(encoding="utf-8"))


def _summary(
    name: str,
    output_dir: Path,
    normalized_rows: Sequence[Dict[str, Any]],
    top1_rows: Sequence[Dict[str, Any]],
    source_summaries: Sequence[Dict[str, Any]],
) -> Dict[str, Any]:
    component_rows = [row for row in top1_rows if row.get("canonical_component")]
    versioned_rows = [row for row in top1_rows if not _is_unknown_version(row.get("raw_version") or row.get("version"))]
    match_type_counts = Counter(str(row.get("match_type") or "unknown") for row in top1_rows)
    return {
        "name": name,
        "generated_at": utc_now(),
        "output_dir": str(output_dir),
        "sources": list(source_summaries),
        "input_identification_rows": len(normalized_rows),
        "normalized_candidate_rows": len(normalized_rows),
        "top1_rows": len(top1_rows),
        "normalization_coverage_rate": _ratio(len(top1_rows), len(normalized_rows)),
        "match_type_counts": dict(match_type_counts),
        "unmatched_rows": sum(1 for row in top1_rows if str(row.get("match_type") or "").lower() == "unmatched"),
        "unknown_version_top1_rows": len(top1_rows) - len(versioned_rows),
        "versioned_top1_rows": len(versioned_rows),
        "unique_raw_components": len({row.get("raw_name") for row in top1_rows if row.get("raw_name")}),
        "unique_canonical_components": len({row.get("canonical_id") for row in component_rows if row.get("canonical_id")}),
        "unique_canonical_versions": len(
            {
                (row.get("canonical_id"), row.get("raw_version") or row.get("version"))
                for row in versioned_rows
                if row.get("canonical_id")
            }
        ),
        "unique_firmware": len({row.get("record_id") for row in top1_rows if row.get("record_id")}),
        "unique_vendors": len({row.get("vendor") for row in top1_rows if row.get("vendor")}),
        "purl_rows": sum(1 for row in top1_rows if row.get("purl")),
        "cpe_rows": sum(1 for row in top1_rows if row.get("cpe")),
        "outputs": {
            "normalized_components_jsonl": str(output_dir / "normalized_components.jsonl"),
            "normalized_components_csv": str(output_dir / "normalized_components.csv"),
            "normalized_top1_components_jsonl": str(output_dir / "normalized_top1_components.jsonl"),
            "normalized_top1_components_csv": str(output_dir / "normalized_top1_components.csv"),
            "normalized_top_components_csv": str(output_dir / "normalized_top_components.csv"),
            "coverage_by_vendor_csv": str(output_dir / "normalization_coverage_by_vendor.csv"),
            "coverage_by_component_csv": str(output_dir / "normalization_coverage_by_component.csv"),
            "alias_database_json": str(output_dir / "normalization_alias_database.json"),
            "summary_json": str(output_dir / "normalization_run_summary.json"),
            "markdown": str(output_dir / "normalization_run.md"),
        },
    }


def _top_components(rows: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
    grouped: Dict[Tuple[str, str, str], List[Dict[str, Any]]] = defaultdict(list)
    for row in rows:
        key = (
            str(row.get("canonical_component") or "UNKNOWN"),
            str(row.get("canonical_id") or ""),
            str(row.get("raw_version") or row.get("version") or "unknown"),
        )
        grouped[key].append(row)
    output = []
    for (component, canonical_id, version), group_rows in grouped.items():
        confidences = [_float(row.get("confidence")) for row in group_rows]
        output.append(
            {
                "canonical_component": component,
                "canonical_id": canonical_id,
                "raw_version": version,
                "firmware_count": len({row.get("record_id") for row in group_rows if row.get("record_id")}),
                "vendor_count": len({row.get("vendor") for row in group_rows if row.get("vendor")}),
                "identification_count": len(group_rows),
                "mean_confidence": round(sum(confidences) / len(confidences), 6) if confidences else "",
                "max_confidence": max(confidences) if confidences else "",
            }
        )
    return sorted(
        output,
        key=lambda row: (-int(row["identification_count"]), str(row["canonical_component"]), str(row["raw_version"])),
    )


def _coverage_by_vendor(rows: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
    grouped: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for row in rows:
        grouped[str(row.get("vendor") or "UNKNOWN")].append(row)
    return [_coverage_vendor_row(vendor, group_rows) for vendor, group_rows in sorted(grouped.items())]


def _coverage_vendor_row(vendor: str, rows: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    match_counts = Counter(str(row.get("match_type") or "unknown") for row in rows)
    unknown_versions = sum(1 for row in rows if _is_unknown_version(row.get("raw_version") or row.get("version")))
    unknown_rows = match_counts.get("unknown", 0)
    unmatched_rows = match_counts.get("unmatched", 0)
    return {
        "vendor": vendor,
        "identification_rows": len(rows),
        "top1_rows": len(rows),
        "exact_alias_rows": match_counts.get("exact_alias", 0),
        "fuzzy_alias_rows": match_counts.get("fuzzy_alias", 0),
        "unknown_rows": unknown_rows,
        "unknown_version_rows": unknown_versions,
        "unmatched_rows": unmatched_rows,
        "coverage_rate": _ratio(len(rows) - unmatched_rows, len(rows)),
    }


def _coverage_by_component(rows: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
    grouped: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for row in rows:
        grouped[str(row.get("raw_name") or "UNKNOWN")].append(row)
    return [_coverage_component_row(raw_name, group_rows) for raw_name, group_rows in sorted(grouped.items())]


def _coverage_component_row(raw_name: str, rows: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    match_counts = Counter(str(row.get("match_type") or "unknown") for row in rows)
    unmatched_rows = match_counts.get("unmatched", 0)
    return {
        "raw_name": raw_name,
        "identification_rows": len(rows),
        "top1_rows": len(rows),
        "exact_alias_rows": match_counts.get("exact_alias", 0),
        "fuzzy_alias_rows": match_counts.get("fuzzy_alias", 0),
        "unknown_rows": match_counts.get("unknown", 0),
        "unmatched_rows": unmatched_rows,
        "coverage_rate": _ratio(len(rows) - unmatched_rows, len(rows)),
    }


def _write_alias_database(path: Path, sources: Sequence[Tuple[str, Path]]) -> None:
    entries_by_id: Dict[str, Dict[str, Any]] = {}
    for _label, source_path in sources:
        alias_path = source_path / "normalization_alias_database.json"
        if not alias_path.exists():
            continue
        data = json.loads(alias_path.read_text(encoding="utf-8"))
        for entry in data.get("entries", []):
            canonical_id = str(entry.get("canonical_id") or entry.get("canonical_component") or "")
            if canonical_id and canonical_id not in entries_by_id:
                entries_by_id[canonical_id] = entry
    write_json(path, {"entries": list(entries_by_id.values())})


def _markdown(summary: Dict[str, Any]) -> str:
    lines = [
        "# Combined Phase 4 Normalization Run",
        "",
        f"- name: {summary['name']}",
        f"- top1_rows: {summary['top1_rows']}",
        f"- input_identification_rows: {summary['input_identification_rows']}",
        f"- normalization_coverage_rate: {summary['normalization_coverage_rate']}",
        f"- unique_vendors: {summary['unique_vendors']}",
        f"- unique_firmware: {summary['unique_firmware']}",
        f"- unique_canonical_components: {summary['unique_canonical_components']}",
        f"- unique_canonical_versions: {summary['unique_canonical_versions']}",
        f"- versioned_top1_rows: {summary['versioned_top1_rows']}",
        f"- unknown_version_top1_rows: {summary['unknown_version_top1_rows']}",
        f"- purl_rows: {summary['purl_rows']}",
        f"- cpe_rows: {summary['cpe_rows']}",
        "",
        "## Sources",
    ]
    for source in summary["sources"]:
        lines.append(f"- {source['label']}: {source['top1_rows']} top1 rows from {source['path']}")
    return "\n".join(lines) + "\n"


def _field_order(rows: Sequence[Dict[str, Any]]) -> List[str]:
    preferred = [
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
        "canonical_component",
        "canonical_id",
        "rank",
        "confidence",
        "match_type",
        "match_score",
        "purl",
        "cpe",
        "source_component_confidence",
        "aliases_json",
        "metadata_json",
        "normalized_at",
        "precision_filter_action",
        "precision_filter_reason",
        "precision_filter_rule",
    ]
    seen = set()
    fields = []
    for field in preferred:
        if any(field in row for row in rows):
            fields.append(field)
            seen.add(field)
    for row in rows:
        for field in row:
            if field not in seen:
                fields.append(field)
                seen.add(field)
    return fields


def _is_unknown_version(value: Any) -> bool:
    return str(value or "").strip().casefold() in UNKNOWN_VERSIONS


def _ratio(numerator: int, denominator: int) -> float:
    return round(numerator / denominator, 6) if denominator else 0.0


def _float(value: Any) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return 0.0


def read_jsonl(path: Path) -> Iterable[Dict[str, Any]]:
    with path.open("r", encoding="utf-8") as handle:
        for line in handle:
            if line.strip():
                yield json.loads(line)


def write_jsonl(path: Path, rows: Iterable[Dict[str, Any]]) -> None:
    with path.open("w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, sort_keys=True) + "\n")


def write_csv(path: Path, rows: Iterable[Dict[str, Any]], fields: Sequence[str]) -> None:
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(fields), extrasaction="ignore")
        writer.writeheader()
        for row in rows:
            writer.writerow({field: row.get(field, "") for field in fields})


def write_json(path: Path, data: Dict[str, Any]) -> None:
    path.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


TOP_COMPONENT_FIELDS = [
    "canonical_component",
    "canonical_id",
    "raw_version",
    "firmware_count",
    "vendor_count",
    "identification_count",
    "mean_confidence",
    "max_confidence",
]

VENDOR_COVERAGE_FIELDS = [
    "vendor",
    "identification_rows",
    "top1_rows",
    "exact_alias_rows",
    "fuzzy_alias_rows",
    "unknown_rows",
    "unknown_version_rows",
    "unmatched_rows",
    "coverage_rate",
]

COMPONENT_COVERAGE_FIELDS = [
    "raw_name",
    "identification_rows",
    "top1_rows",
    "exact_alias_rows",
    "fuzzy_alias_rows",
    "unknown_rows",
    "unmatched_rows",
    "coverage_rate",
]


if __name__ == "__main__":
    raise SystemExit(main())
