"""Vendor dominance and balanced-sampling sensitivity artifacts."""

from __future__ import annotations

import csv
import json
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence

from firmtrace.collection.download_runs import write_csv, write_json
from firmtrace.collection.records import utc_now_iso


VENDOR_DOMINANCE_FIELDS = [
    "vendor",
    "firmware_count",
    "firmware_share_pct",
    "dated_firmware_count",
    "date_coverage_pct",
    "component_observation_count",
    "component_observation_share_pct",
    "canonical_component_count",
    "firmware_cve_rows",
    "firmware_cve_share_pct",
    "unique_cve_count",
]

LEAVE_ONE_OUT_FIELDS = [
    "excluded_vendor",
    "remaining_vendor_count",
    "remaining_firmware_count",
    "remaining_component_observations",
    "remaining_firmware_cve_rows",
    "top_component",
    "top_component_firmware_count",
    "top_component_vendor_count",
    "top_vulnerability",
    "top_vulnerability_firmware_count",
    "top_vulnerability_vendor_count",
]

BALANCED_COMPONENT_FIELDS = [
    "canonical_component",
    "canonical_id",
    "vendor_count",
    "firmware_count",
    "version_count",
    "versions",
]

BALANCED_VULNERABILITY_FIELDS = [
    "vulnerability_id",
    "vendor_count",
    "firmware_count",
    "component_count",
    "components",
]


def generate_vendor_sensitivity_artifacts(
    *,
    timeline_run_dir: str,
    graph_run_dir: str,
    output_dir: str,
    name: str = "vendor_sensitivity",
    per_vendor_limit: Optional[int] = None,
    min_balanced_vendor_firmware: int = 1,
    top_n: int = 25,
) -> Dict[str, Any]:
    """Generate vendor dominance, leave-one-out, and balanced-sampling reports."""

    if per_vendor_limit is not None and per_vendor_limit <= 0:
        raise ValueError("per_vendor_limit must be positive")
    if min_balanced_vendor_firmware <= 0:
        raise ValueError("min_balanced_vendor_firmware must be positive")
    if top_n < 0:
        raise ValueError("top_n must be non-negative")

    timeline_dir = Path(timeline_run_dir)
    graph_dir = Path(graph_run_dir)
    paths = {
        "timeline_releases": timeline_dir / "timeline_releases.csv",
        "component_evolution": timeline_dir / "component_version_evolution.csv",
        "firmware_cve_index": graph_dir / "firmware_cve_index.csv",
    }
    missing = [str(path) for path in paths.values() if not path.exists()]
    if missing:
        raise FileNotFoundError("missing vendor sensitivity inputs: " + ", ".join(missing))

    releases = _load_csv(paths["timeline_releases"])
    components = _load_csv(paths["component_evolution"])
    firmware_cves = _load_csv(paths["firmware_cve_index"])

    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    started_at = utc_now_iso()

    dominance_rows = _vendor_dominance_rows(releases, components, firmware_cves)
    leave_one_out_rows = _leave_one_vendor_out_rows(releases, components, firmware_cves)
    balanced_record_ids, effective_limit, eligible_vendor_count = _balanced_record_ids(
        releases,
        per_vendor_limit=per_vendor_limit,
        min_vendor_firmware=min_balanced_vendor_firmware,
    )
    balanced_components = _balanced_component_rows(components, balanced_record_ids, top_n=top_n)
    balanced_vulnerabilities = _balanced_vulnerability_rows(firmware_cves, balanced_record_ids, top_n=top_n)

    outputs = {
        "summary_json": str(out / "vendor_sensitivity_summary.json"),
        "vendor_dominance_csv": str(out / "vendor_dominance_summary.csv"),
        "leave_one_vendor_out_csv": str(out / "leave_one_vendor_out.csv"),
        "vendor_balanced_component_reuse_csv": str(out / "vendor_balanced_component_reuse.csv"),
        "vendor_balanced_vulnerability_propagation_csv": str(out / "vendor_balanced_vulnerability_propagation.csv"),
        "markdown": str(out / "vendor_sensitivity.md"),
    }
    summary = {
        "name": name,
        "generated_at": utc_now_iso(),
        "started_at": started_at,
        "finished_at": utc_now_iso(),
        "timeline_run_dir": str(timeline_dir),
        "graph_run_dir": str(graph_dir),
        "output_dir": str(out),
        "filters": {
            "per_vendor_limit": per_vendor_limit,
            "min_balanced_vendor_firmware": min_balanced_vendor_firmware,
            "effective_per_vendor_limit": effective_limit,
            "top_n": top_n,
        },
        "input_counts": {
            "timeline_releases": len(releases),
            "component_evolution_rows": len(components),
            "firmware_cve_rows": len(firmware_cves),
        },
        "output_counts": {
            "vendors": len(dominance_rows),
            "balanced_eligible_vendors": eligible_vendor_count,
            "leave_one_out_rows": len(leave_one_out_rows),
            "balanced_record_ids": len(balanced_record_ids),
            "balanced_component_rows": len(balanced_components),
            "balanced_vulnerability_rows": len(balanced_vulnerabilities),
        },
        "outputs": outputs,
    }

    write_csv(Path(outputs["vendor_dominance_csv"]), dominance_rows, VENDOR_DOMINANCE_FIELDS)
    write_csv(Path(outputs["leave_one_vendor_out_csv"]), leave_one_out_rows, LEAVE_ONE_OUT_FIELDS)
    write_csv(Path(outputs["vendor_balanced_component_reuse_csv"]), balanced_components, BALANCED_COMPONENT_FIELDS)
    write_csv(Path(outputs["vendor_balanced_vulnerability_propagation_csv"]), balanced_vulnerabilities, BALANCED_VULNERABILITY_FIELDS)
    write_json(Path(outputs["summary_json"]), summary)
    Path(outputs["markdown"]).write_text(_markdown(summary, dominance_rows, leave_one_out_rows), encoding="utf-8")
    return summary


def _vendor_dominance_rows(
    releases: Sequence[Dict[str, Any]],
    components: Sequence[Dict[str, Any]],
    firmware_cves: Sequence[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    release_ids_by_vendor: Dict[str, set[str]] = defaultdict(set)
    dated_by_vendor: Counter[str] = Counter()
    for row in releases:
        vendor = _vendor(row)
        record_id = _record_id(row)
        if not vendor or not record_id:
            continue
        release_ids_by_vendor[vendor].add(record_id)
        if row.get("release_date"):
            dated_by_vendor[vendor] += 1

    component_rows_by_vendor: Counter[str] = Counter()
    components_by_vendor: Dict[str, set[str]] = defaultdict(set)
    for row in components:
        vendor = _vendor(row)
        if not vendor:
            continue
        component_rows_by_vendor[vendor] += 1
        canonical = row.get("canonical_id") or row.get("canonical_component")
        if canonical:
            components_by_vendor[vendor].add(str(canonical))

    cve_rows_by_vendor: Counter[str] = Counter()
    cves_by_vendor: Dict[str, set[str]] = defaultdict(set)
    for row in firmware_cves:
        vendor = _vendor(row)
        cve = row.get("vulnerability_id")
        if not vendor or not cve:
            continue
        cve_rows_by_vendor[vendor] += 1
        cves_by_vendor[vendor].add(str(cve))

    total_firmware = sum(len(values) for values in release_ids_by_vendor.values())
    total_component_rows = sum(component_rows_by_vendor.values())
    total_firmware_cve_rows = sum(cve_rows_by_vendor.values())
    vendors = sorted(set(release_ids_by_vendor) | set(component_rows_by_vendor) | set(cve_rows_by_vendor))
    rows = []
    for vendor in vendors:
        firmware_count = len(release_ids_by_vendor[vendor])
        component_count = int(component_rows_by_vendor[vendor])
        cve_rows = int(cve_rows_by_vendor[vendor])
        rows.append(
            {
                "vendor": vendor,
                "firmware_count": firmware_count,
                "firmware_share_pct": _pct(firmware_count, total_firmware),
                "dated_firmware_count": int(dated_by_vendor[vendor]),
                "date_coverage_pct": _pct(dated_by_vendor[vendor], firmware_count),
                "component_observation_count": component_count,
                "component_observation_share_pct": _pct(component_count, total_component_rows),
                "canonical_component_count": len(components_by_vendor[vendor]),
                "firmware_cve_rows": cve_rows,
                "firmware_cve_share_pct": _pct(cve_rows, total_firmware_cve_rows),
                "unique_cve_count": len(cves_by_vendor[vendor]),
            }
        )
    return sorted(rows, key=lambda row: (-int(row["firmware_count"]), str(row["vendor"]).casefold()))


def _leave_one_vendor_out_rows(
    releases: Sequence[Dict[str, Any]],
    components: Sequence[Dict[str, Any]],
    firmware_cves: Sequence[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    vendors = sorted({_vendor(row) for row in releases if _vendor(row)})
    rows = [_leave_one_row("ALL", releases, components, firmware_cves)]
    for vendor in vendors:
        filtered_releases = [row for row in releases if _vendor(row) != vendor]
        remaining_record_ids = {_record_id(row) for row in filtered_releases if _record_id(row)}
        filtered_components = [row for row in components if _record_id(row) in remaining_record_ids]
        filtered_cves = [row for row in firmware_cves if _record_id(row) in remaining_record_ids]
        rows.append(_leave_one_row(vendor, filtered_releases, filtered_components, filtered_cves))
    return rows


def _leave_one_row(
    excluded_vendor: str,
    releases: Sequence[Dict[str, Any]],
    components: Sequence[Dict[str, Any]],
    firmware_cves: Sequence[Dict[str, Any]],
) -> Dict[str, Any]:
    remaining_vendors = {_vendor(row) for row in releases if _vendor(row)}
    remaining_records = {_record_id(row) for row in releases if _record_id(row)}
    top_component = _top_component(components)
    top_vulnerability = _top_vulnerability(firmware_cves)
    return {
        "excluded_vendor": excluded_vendor,
        "remaining_vendor_count": len(remaining_vendors),
        "remaining_firmware_count": len(remaining_records),
        "remaining_component_observations": len(components),
        "remaining_firmware_cve_rows": len(firmware_cves),
        "top_component": top_component.get("canonical_component", ""),
        "top_component_firmware_count": top_component.get("firmware_count", 0),
        "top_component_vendor_count": top_component.get("vendor_count", 0),
        "top_vulnerability": top_vulnerability.get("vulnerability_id", ""),
        "top_vulnerability_firmware_count": top_vulnerability.get("firmware_count", 0),
        "top_vulnerability_vendor_count": top_vulnerability.get("vendor_count", 0),
    }


def _balanced_record_ids(
    releases: Sequence[Dict[str, Any]],
    *,
    per_vendor_limit: Optional[int],
    min_vendor_firmware: int = 1,
) -> tuple[set[str], int, int]:
    by_vendor: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for row in releases:
        vendor = _vendor(row)
        record_id = _record_id(row)
        if vendor and record_id:
            by_vendor[vendor].append(row)
    by_vendor = {
        vendor: rows
        for vendor, rows in by_vendor.items()
        if len(rows) >= min_vendor_firmware
    }
    if not by_vendor:
        return set(), 0, 0
    effective_limit = per_vendor_limit or min(len(rows) for rows in by_vendor.values() if rows)
    selected = set()
    for rows in by_vendor.values():
        ordered = sorted(rows, key=lambda row: (row.get("release_date") or "9999-99-99", row.get("collected_at") or "", _record_id(row)))
        for row in ordered[:effective_limit]:
            selected.add(_record_id(row))
    return selected, effective_limit, len(by_vendor)


def _balanced_component_rows(
    components: Sequence[Dict[str, Any]],
    record_ids: set[str],
    *,
    top_n: int,
) -> List[Dict[str, Any]]:
    grouped: Dict[str, Dict[str, Any]] = {}
    for row in components:
        record_id = _record_id(row)
        if record_id not in record_ids:
            continue
        canonical_id = str(row.get("canonical_id") or row.get("canonical_component") or "")
        if not canonical_id:
            continue
        entry = grouped.setdefault(
            canonical_id,
            {
                "canonical_component": row.get("canonical_component") or canonical_id,
                "canonical_id": canonical_id,
                "vendors": set(),
                "firmware": set(),
                "versions": set(),
            },
        )
        entry["vendors"].add(_vendor(row))
        entry["firmware"].add(record_id)
        version = row.get("component_version") or row.get("raw_version") or row.get("version")
        if version:
            entry["versions"].add(str(version))
    rows = [
        {
            "canonical_component": entry["canonical_component"],
            "canonical_id": entry["canonical_id"],
            "vendor_count": len(_nonempty(entry["vendors"])),
            "firmware_count": len(_nonempty(entry["firmware"])),
            "version_count": len(_nonempty(entry["versions"])),
            "versions": json.dumps(sorted(_nonempty(entry["versions"]))),
        }
        for entry in grouped.values()
    ]
    return sorted(rows, key=lambda row: (-int(row["vendor_count"]), -int(row["firmware_count"]), str(row["canonical_component"]).casefold()))[:top_n]


def _balanced_vulnerability_rows(
    firmware_cves: Sequence[Dict[str, Any]],
    record_ids: set[str],
    *,
    top_n: int,
) -> List[Dict[str, Any]]:
    grouped: Dict[str, Dict[str, Any]] = {}
    for row in firmware_cves:
        record_id = _record_id(row)
        cve = str(row.get("vulnerability_id") or "")
        if record_id not in record_ids or not cve:
            continue
        entry = grouped.setdefault(cve, {"vendors": set(), "firmware": set(), "components": set()})
        entry["vendors"].add(_vendor(row))
        entry["firmware"].add(record_id)
        for component in _components_from_cell(row.get("components")):
            entry["components"].add(component)
    rows = [
        {
            "vulnerability_id": cve,
            "vendor_count": len(_nonempty(entry["vendors"])),
            "firmware_count": len(_nonempty(entry["firmware"])),
            "component_count": len(_nonempty(entry["components"])),
            "components": json.dumps(sorted(_nonempty(entry["components"]))),
        }
        for cve, entry in grouped.items()
    ]
    return sorted(rows, key=lambda row: (-int(row["vendor_count"]), -int(row["firmware_count"]), str(row["vulnerability_id"])))[:top_n]


def _top_component(components: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    grouped = _balanced_component_rows(components, {_record_id(row) for row in components if _record_id(row)}, top_n=1)
    return grouped[0] if grouped else {}


def _top_vulnerability(firmware_cves: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    grouped = _balanced_vulnerability_rows(
        firmware_cves,
        {_record_id(row) for row in firmware_cves if _record_id(row)},
        top_n=1,
    )
    return grouped[0] if grouped else {}


def _components_from_cell(value: Any) -> List[str]:
    if value in (None, ""):
        return []
    if isinstance(value, list):
        return [str(item) for item in value if item]
    text = str(value)
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError:
        return [part.strip() for part in text.split(";") if part.strip()]
    if isinstance(parsed, list):
        return [str(item) for item in parsed if item]
    return [text]


def _load_csv(path: Path) -> List[Dict[str, Any]]:
    with path.open(newline="", encoding="utf-8") as handle:
        return [dict(row) for row in csv.DictReader(handle)]


def _vendor(row: Dict[str, Any]) -> str:
    return str(row.get("vendor") or "").strip()


def _record_id(row: Dict[str, Any]) -> str:
    return str(row.get("record_id") or "").strip()


def _nonempty(values: Iterable[Any]) -> List[Any]:
    return [value for value in values if value not in (None, "")]


def _pct(numerator: Any, denominator: Any) -> float:
    try:
        num = float(numerator)
        den = float(denominator)
    except (TypeError, ValueError):
        return 0.0
    if den == 0:
        return 0.0
    return round((num / den) * 100.0, 2)


def _markdown(summary: Dict[str, Any], dominance_rows: Sequence[Dict[str, Any]], leave_one_out_rows: Sequence[Dict[str, Any]]) -> str:
    top_vendor = dominance_rows[0]["vendor"] if dominance_rows else "NONE"
    baseline = leave_one_out_rows[0] if leave_one_out_rows else {}
    return "\n".join(
        [
            f"# {summary['name']}",
            "",
            f"- Vendors: {summary['output_counts']['vendors']}",
            f"- Balanced firmware sample: {summary['output_counts']['balanced_record_ids']}",
            f"- Balanced eligible vendors: {summary['output_counts']['balanced_eligible_vendors']}",
            f"- Min balanced vendor firmware: {summary['filters']['min_balanced_vendor_firmware']}",
            f"- Effective per-vendor limit: {summary['filters']['effective_per_vendor_limit']}",
            f"- Largest firmware-share vendor: {top_vendor}",
            f"- Baseline top component: {baseline.get('top_component', '')}",
            f"- Baseline top vulnerability: {baseline.get('top_vulnerability', '')}",
            "",
        ]
    )
