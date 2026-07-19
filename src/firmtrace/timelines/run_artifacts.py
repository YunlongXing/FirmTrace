"""Build Phase 6 timeline and patch-delay artifacts from run directories."""

from __future__ import annotations

import csv
import json
from collections import Counter, defaultdict
from datetime import date
from pathlib import Path
from statistics import mean, median
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from firmtrace.collection.download_runs import write_csv, write_json, write_jsonl
from firmtrace.collection.records import utc_now_iso
from firmtrace.timelines.builder import FirmwareTimelineBuilder
from firmtrace.vulnerabilities.records import mapping_status_set, normalize_mapping_status
from firmtrace.vulnerabilities.versioning import is_unknown_version

CLEAN_VERSION_TRANSITION = "CLEAN_VERSION_TRANSITION"
CLEAN_BACKPORT_EVIDENCE = "CLEAN_BACKPORT_EVIDENCE"
UNKNOWN_TRANSITION_COMPONENT_ABSENT = "UNKNOWN_TRANSITION_COMPONENT_ABSENT"
UNKNOWN_TRANSITION_PARTIAL_EXTRACTION = "UNKNOWN_TRANSITION_PARTIAL_EXTRACTION"
UNKNOWN_TRANSITION_KNOWN_TO_UNKNOWN = "UNKNOWN_TRANSITION_KNOWN_TO_UNKNOWN"
PATCHED_UNKNOWN_DATE = "PATCHED_UNKNOWN_DATE"
RIGHT_CENSORED_NO_CLEAN = "RIGHT_CENSORED_NO_CLEAN"

PATCHED_CLEAN_VERSION = CLEAN_VERSION_TRANSITION
PATCHED_REMOVED_COMPONENT = UNKNOWN_TRANSITION_COMPONENT_ABSENT
UNKNOWN_VERSION_AFTER_AFFECTED = UNKNOWN_TRANSITION_KNOWN_TO_UNKNOWN
UNPATCHED = RIGHT_CENSORED_NO_CLEAN

TIMELINE_RELEASE_FIELDS = [
    "timeline_key",
    "vendor",
    "product",
    "model",
    "record_id",
    "firmware_version",
    "release_date",
    "date_source",
    "date_confidence",
    "date_evidence",
    "collected_at",
    "sort_index",
    "component_count",
]

COMPONENT_LIFECYCLE_FIELDS = [
    "timeline_key",
    "vendor",
    "product",
    "model",
    "canonical_component",
    "canonical_id",
    "first_seen",
    "last_seen",
    "introduced_record_id",
    "removed_record_id",
    "removed_at",
    "lifetime_days",
    "version_count",
    "versions",
    "release_observations",
]

COMPONENT_EVENT_FIELDS = [
    "timeline_key",
    "vendor",
    "product",
    "model",
    "event_type",
    "record_id",
    "firmware_version",
    "release_date",
    "canonical_component",
    "canonical_id",
    "from_version",
    "to_version",
]

VERSION_EVOLUTION_FIELDS = [
    "timeline_key",
    "vendor",
    "product",
    "model",
    "canonical_component",
    "canonical_id",
    "record_id",
    "firmware_version",
    "release_date",
    "component_version",
    "confidence",
    "normalized_id",
]

VULNERABILITY_SURVIVAL_FIELDS = [
    "vendor",
    "product",
    "model",
    "canonical_component",
    "canonical_id",
    "vulnerability_id",
    "mapping_statuses",
    "first_affected_record_id",
    "first_affected_firmware_version",
    "first_seen",
    "first_seen_date_source",
    "first_seen_date_confidence",
    "first_seen_date_evidence",
    "last_affected_record_id",
    "last_affected_firmware_version",
    "last_seen",
    "last_seen_date_source",
    "last_seen_date_confidence",
    "last_seen_date_evidence",
    "survival_days",
    "affected_firmware_count",
    "affected_versions",
    "still_present_latest",
    "max_mapping_confidence",
    "severity",
    "published_at",
    "kev",
]

PATCH_DELAY_FIELDS = [
    "vendor",
    "product",
    "model",
    "canonical_component",
    "canonical_id",
    "vulnerability_id",
    "patch_status",
    "patch_basis",
    "first_affected_record_id",
    "first_affected_firmware_version",
    "first_seen",
    "first_seen_date_source",
    "first_seen_date_confidence",
    "first_seen_date_evidence",
    "last_affected_record_id",
    "last_affected_firmware_version",
    "last_seen",
    "last_seen_date_source",
    "last_seen_date_confidence",
    "last_seen_date_evidence",
    "first_clean_record_id",
    "first_clean_firmware_version",
    "first_clean_release_date",
    "first_clean_date_source",
    "first_clean_date_confidence",
    "first_clean_date_evidence",
    "clean_component_version",
    "patch_delay_days",
    "published_patch_delay_days",
    "published_patch_delay_basis",
    "vulnerability_age_at_introduction_days",
    "first_post_disclosure_affected_record_id",
    "first_post_disclosure_affected_release_date",
    "observed_remediation_latency_days",
    "disclosure_to_clean_interval_days",
    "disclosure_to_clean_basis",
    "is_right_censored",
    "transition_status",
    "clean_transition_type",
    "affected_firmware_count",
    "affected_versions",
    "max_mapping_confidence",
    "severity",
    "published_at",
    "kev",
]

VENDOR_PATCH_DELAY_FIELDS = [
    "vendor",
    "patched_vulnerability_count",
    "unknown_vulnerability_count",
    "unpatched_vulnerability_count",
    "median_patch_delay_days",
    "mean_patch_delay_days",
    "max_patch_delay_days",
    "published_delay_observation_count",
    "median_published_patch_delay_days",
    "mean_published_patch_delay_days",
    "max_published_patch_delay_days",
    "product_count",
    "vulnerability_count",
]

PRODUCT_SUMMARY_FIELDS = [
    "timeline_key",
    "vendor",
    "product",
    "model",
    "release_count",
    "component_count",
    "first_release_date",
    "last_release_date",
]


def build_timeline_artifacts(
    *,
    normalized_run_dir: str,
    output_dir: str,
    name: str = "firmware_timeline_artifact_run",
    vulnerability_mapping_dir: Optional[str] = None,
    vulnerability_mappings_file: Optional[str] = None,
    metadata_records: Optional[str] = None,
    min_component_confidence: float = 0.0,
    min_mapping_confidence: float = 0.0,
    mapping_statuses: Optional[Sequence[str]] = None,
) -> Dict[str, Any]:
    """Build full-run firmware timelines and vulnerability patch-delay rows.

    The artifact runner is intentionally independent of SQLite so Phase 6 can
    consume frozen Phase 4/5 outputs from remote experiment runs.
    """

    if min_component_confidence < 0.0 or min_component_confidence > 1.0:
        raise ValueError("min_component_confidence must be in [0, 1]")
    if min_mapping_confidence < 0.0 or min_mapping_confidence > 1.0:
        raise ValueError("min_mapping_confidence must be in [0, 1]")

    normalized_path = Path(normalized_run_dir) / "normalized_top1_components.jsonl"
    if not normalized_path.exists():
        raise FileNotFoundError(f"missing normalized top1 rows: {normalized_path}")

    mapping_path = _resolve_mapping_path(vulnerability_mapping_dir, vulnerability_mappings_file)
    metadata_by_record = _load_metadata_records(Path(metadata_records)) if metadata_records else {}
    statuses = _normalize_mapping_statuses(mapping_statuses)

    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    outputs = {
        "summary_json": str(out / "timeline_run_summary.json"),
        "product_timelines_jsonl": str(out / "product_timelines.jsonl"),
        "product_summary_csv": str(out / "product_timeline_summary.csv"),
        "timeline_releases_csv": str(out / "timeline_releases.csv"),
        "component_lifecycles_csv": str(out / "component_lifecycles.csv"),
        "component_events_csv": str(out / "component_events.csv"),
        "component_version_evolution_csv": str(out / "component_version_evolution.csv"),
        "vulnerability_survival_csv": str(out / "vulnerability_survival.csv"),
        "patch_delays_csv": str(out / "patch_delays.csv"),
        "vendor_patch_delay_summary_csv": str(out / "vendor_patch_delay_summary.csv"),
        "markdown": str(out / "timeline_run.md"),
    }

    started_at = utc_now_iso()
    normalized_rows = _load_jsonl(normalized_path)
    selected_components = [
        row
        for row in normalized_rows
        if _component_confidence(row) >= min_component_confidence and int(row.get("rank") or 1) == 1
    ]
    releases_by_product, components_by_product = _group_timeline_inputs(
        selected_components,
        metadata_by_record=metadata_by_record,
    )

    builder = FirmwareTimelineBuilder()
    timeline_rows: List[Dict[str, Any]] = []
    release_rows: List[Dict[str, Any]] = []
    lifecycle_rows: List[Dict[str, Any]] = []
    event_rows: List[Dict[str, Any]] = []
    evolution_rows: List[Dict[str, Any]] = []
    product_summary_rows: List[Dict[str, Any]] = []
    release_order_by_product: Dict[ProductKey, List[Dict[str, Any]]] = {}
    component_versions_by_release: Dict[Tuple[ProductKey, str, str], str] = {}

    for product_key in sorted(releases_by_product):
        vendor, product, model = product_key
        timeline = builder.build(
            vendor=vendor,
            product=product,
            model=model,
            release_rows=releases_by_product[product_key].values(),
            component_rows=components_by_product.get(product_key, []),
            min_confidence=min_component_confidence,
        )
        timeline_key = _timeline_key(product_key)
        timeline_dict = timeline.to_dict()
        timeline_dict["timeline_key"] = timeline_key
        timeline_rows.append(timeline_dict)
        product_summary_rows.append(
            {
                "timeline_key": timeline_key,
                "vendor": vendor,
                "product": product,
                "model": model,
                "release_count": timeline.release_count,
                "component_count": timeline.component_count,
                "first_release_date": timeline.first_release_date,
                "last_release_date": timeline.last_release_date,
            }
        )
        release_order_by_product[product_key] = []
        for release in timeline.releases:
            release_row = {
                "timeline_key": timeline_key,
                "vendor": vendor,
                "product": product,
                "model": model,
                "record_id": release.record_id,
                "firmware_version": release.firmware_version,
                "release_date": release.release_date,
                "date_source": release.metadata.get("date_source") or "",
                "date_confidence": release.metadata.get("date_confidence"),
                "date_evidence": release.metadata.get("date_evidence") or "",
                "collected_at": release.collected_at,
                "sort_index": release.sort_index,
                "component_count": release.component_count,
            }
            release_rows.append(release_row)
            release_order_by_product[product_key].append(release_row)
        for lifecycle in timeline.component_lifecycles:
            lifecycle_rows.append(
                {
                    "timeline_key": timeline_key,
                    "vendor": vendor,
                    "product": product,
                    "model": model,
                    "canonical_component": lifecycle.canonical_component,
                    "canonical_id": lifecycle.canonical_id,
                    "first_seen": lifecycle.first_seen,
                    "last_seen": lifecycle.last_seen,
                    "introduced_record_id": lifecycle.introduced_record_id,
                    "removed_record_id": lifecycle.removed_record_id,
                    "removed_at": lifecycle.removed_at,
                    "lifetime_days": lifecycle.lifetime_days,
                    "version_count": len(lifecycle.versions),
                    "versions": json.dumps(lifecycle.versions, sort_keys=True),
                    "release_observations": lifecycle.metadata.get("release_observations"),
                }
            )
            for event in lifecycle.events:
                event_rows.append(
                    {
                        "timeline_key": timeline_key,
                        "vendor": vendor,
                        "product": product,
                        "model": model,
                        "event_type": event.event_type,
                        "record_id": event.record_id,
                        "firmware_version": event.firmware_version,
                        "release_date": event.release_date,
                        "canonical_component": event.canonical_component,
                        "canonical_id": event.canonical_id,
                        "from_version": event.from_version,
                        "to_version": event.to_version,
                    }
                )
            for item in lifecycle.version_evolution:
                version = item.get("component_version") or "unknown"
                component_versions_by_release[(product_key, lifecycle.canonical_id, item["record_id"])] = version
                evolution_rows.append(
                    {
                        "timeline_key": timeline_key,
                        "vendor": vendor,
                        "product": product,
                        "model": model,
                        "canonical_component": lifecycle.canonical_component,
                        "canonical_id": lifecycle.canonical_id,
                        "record_id": item["record_id"],
                        "firmware_version": item.get("firmware_version") or "",
                        "release_date": item.get("release_date"),
                        "component_version": version,
                        "confidence": item.get("confidence"),
                        "normalized_id": item.get("normalized_id"),
                    }
                )

    vulnerability_rows = _load_vulnerability_rows(
        mapping_path=mapping_path,
        statuses=statuses,
        min_mapping_confidence=min_mapping_confidence,
    )
    survival_rows, patch_delay_rows = _build_vulnerability_timing_rows(
        vulnerability_rows=vulnerability_rows,
        release_order_by_product=release_order_by_product,
        component_versions_by_release=component_versions_by_release,
    )
    vendor_patch_rows = _vendor_patch_delay_summary(patch_delay_rows)
    finished_at = utc_now_iso()

    summary = {
        "name": name,
        "generated_at": finished_at,
        "started_at": started_at,
        "finished_at": finished_at,
        "normalized_run_dir": str(Path(normalized_run_dir)),
        "normalized_top1_path": str(normalized_path),
        "vulnerability_mapping_path": str(mapping_path) if mapping_path else None,
        "metadata_records": str(Path(metadata_records)) if metadata_records else None,
        "output_dir": str(out),
        "filters": {
            "min_component_confidence": min_component_confidence,
            "min_mapping_confidence": min_mapping_confidence,
            "mapping_statuses": sorted(statuses),
        },
        "input_normalized_rows": len(normalized_rows),
        "selected_component_rows": len(selected_components),
        "metadata_record_rows": len(metadata_by_record),
        "product_timeline_count": len(timeline_rows),
        "release_count": len(release_rows),
        "release_rows_with_dates": sum(1 for row in release_rows if row.get("release_date")),
        "component_lifecycle_count": len(lifecycle_rows),
        "component_event_count": len(event_rows),
        "version_evolution_count": len(evolution_rows),
        "vulnerability_mapping_rows": len(vulnerability_rows),
        "vulnerability_survival_rows": len(survival_rows),
        "patch_delay_rows": len(patch_delay_rows),
        "patch_status_counts": dict(Counter(row["patch_status"] for row in patch_delay_rows)),
        "vendor_patch_delay_rows": len(vendor_patch_rows),
        "outputs": outputs,
    }

    write_json(Path(outputs["summary_json"]), summary)
    write_jsonl(Path(outputs["product_timelines_jsonl"]), timeline_rows)
    write_csv(Path(outputs["product_summary_csv"]), product_summary_rows, PRODUCT_SUMMARY_FIELDS)
    write_csv(Path(outputs["timeline_releases_csv"]), release_rows, TIMELINE_RELEASE_FIELDS)
    write_csv(Path(outputs["component_lifecycles_csv"]), lifecycle_rows, COMPONENT_LIFECYCLE_FIELDS)
    write_csv(Path(outputs["component_events_csv"]), event_rows, COMPONENT_EVENT_FIELDS)
    write_csv(Path(outputs["component_version_evolution_csv"]), evolution_rows, VERSION_EVOLUTION_FIELDS)
    write_csv(Path(outputs["vulnerability_survival_csv"]), survival_rows, VULNERABILITY_SURVIVAL_FIELDS)
    write_csv(Path(outputs["patch_delays_csv"]), patch_delay_rows, PATCH_DELAY_FIELDS)
    write_csv(Path(outputs["vendor_patch_delay_summary_csv"]), vendor_patch_rows, VENDOR_PATCH_DELAY_FIELDS)
    Path(outputs["markdown"]).write_text(_markdown(summary), encoding="utf-8")
    return summary


ProductKey = Tuple[str, str, str]


def _resolve_mapping_path(
    vulnerability_mapping_dir: Optional[str],
    vulnerability_mappings_file: Optional[str],
) -> Optional[Path]:
    if vulnerability_mappings_file:
        path = Path(vulnerability_mappings_file)
        if not path.exists():
            raise FileNotFoundError(f"missing vulnerability mappings file: {path}")
        return path
    if not vulnerability_mapping_dir:
        return None
    run_path = Path(vulnerability_mapping_dir)
    candidates = [
        run_path / "merged_vulnerability_mappings.jsonl",
        run_path / "vulnerability_mappings.jsonl",
    ]
    for path in candidates:
        if path.exists():
            return path
    raise FileNotFoundError(f"missing vulnerability mappings in {run_path}")


def _normalize_mapping_statuses(statuses: Optional[Sequence[str]]) -> set[str]:
    return mapping_status_set(statuses)


def _load_jsonl(path: Path) -> List[Dict[str, Any]]:
    rows = []
    with path.open("r", encoding="utf-8") as handle:
        for line in handle:
            if line.strip():
                rows.append(json.loads(line))
    return rows


def _load_metadata_records(path: Path) -> Dict[str, Dict[str, Any]]:
    if not path.exists():
        raise FileNotFoundError(f"missing metadata records: {path}")
    if path.suffix.casefold() == ".csv":
        with path.open(newline="", encoding="utf-8") as handle:
            rows = list(csv.DictReader(handle))
    else:
        rows = _load_jsonl(path)
    by_record: Dict[str, Dict[str, Any]] = {}
    for row in rows:
        record_id = str(row.get("record_id") or "")
        if record_id:
            by_record[record_id] = row
    return by_record


def _group_timeline_inputs(
    rows: Iterable[Dict[str, Any]],
    *,
    metadata_by_record: Dict[str, Dict[str, Any]],
) -> Tuple[Dict[ProductKey, Dict[str, Dict[str, Any]]], Dict[ProductKey, List[Dict[str, Any]]]]:
    releases_by_product: Dict[ProductKey, Dict[str, Dict[str, Any]]] = defaultdict(dict)
    components_by_product: Dict[ProductKey, List[Dict[str, Any]]] = defaultdict(list)
    for row in rows:
        record_id = str(row.get("record_id") or "")
        if not record_id:
            continue
        metadata = metadata_by_record.get(record_id, {})
        vendor = _first_text(row, metadata, "vendor") or "UNKNOWN"
        product = _first_text(row, metadata, "product")
        model = _first_text(row, metadata, "model")
        product_key = (vendor, product, model)
        release = releases_by_product[product_key].get(record_id)
        if release is None:
            releases_by_product[product_key][record_id] = {
                "record_id": record_id,
                "vendor": vendor,
                "product": product,
                "model": model,
                "firmware_version": _first_text(row, metadata, "firmware_version") or "unknown",
                "release_date": _empty_to_none(_first_text(metadata, row, "release_date")),
                "date_source": _date_source(metadata, row),
                "date_confidence": _date_confidence(metadata, row),
                "date_evidence": _first_text(metadata, row, "date_evidence"),
                "collected_at": _empty_to_none(_first_text(metadata, row, "collected_at")),
                "download_url": _empty_to_none(_first_text(metadata, row, "download_url")),
                "sha256": _empty_to_none(_first_text(metadata, row, "sha256")),
            }
        component_row = dict(row)
        component_row["vendor"] = vendor
        component_row["product"] = product
        component_row["model"] = model
        component_row["firmware_version"] = _first_text(row, metadata, "firmware_version") or "unknown"
        component_row["release_date"] = _empty_to_none(_first_text(metadata, row, "release_date"))
        component_row["confidence"] = _component_confidence(row)
        component_row["version"] = row.get("raw_version") or row.get("version") or "unknown"
        components_by_product[product_key].append(component_row)
    return releases_by_product, components_by_product


def _load_vulnerability_rows(
    *,
    mapping_path: Optional[Path],
    statuses: set[str],
    min_mapping_confidence: float,
) -> List[Dict[str, Any]]:
    if mapping_path is None:
        return []
    selected = []
    seen = set()
    for row in _load_jsonl(mapping_path):
        if normalize_mapping_status(row.get("mapping_status")) not in statuses:
            continue
        try:
            confidence = float(row.get("confidence") or 0.0)
        except (TypeError, ValueError):
            confidence = 0.0
        if confidence < min_mapping_confidence:
            continue
        record_id = str(row.get("record_id") or "")
        canonical_id = str(row.get("canonical_id") or "")
        vulnerability_id = str(row.get("vulnerability_id") or "")
        if not record_id or not canonical_id or not vulnerability_id:
            continue
        key = (record_id, canonical_id, vulnerability_id, str(row.get("mapping_status") or ""), str(row.get("match_method") or ""))
        if key in seen:
            continue
        seen.add(key)
        selected.append(row)
    return selected


def _build_vulnerability_timing_rows(
    *,
    vulnerability_rows: Sequence[Dict[str, Any]],
    release_order_by_product: Dict[ProductKey, List[Dict[str, Any]]],
    component_versions_by_release: Dict[Tuple[ProductKey, str, str], str],
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    grouped: Dict[Tuple[ProductKey, str, str], List[Dict[str, Any]]] = defaultdict(list)
    for row in vulnerability_rows:
        product_key = (
            str(row.get("vendor") or "UNKNOWN"),
            str(row.get("product") or ""),
            str(row.get("model") or ""),
        )
        grouped[(product_key, str(row.get("canonical_id") or ""), str(row.get("vulnerability_id") or ""))].append(row)

    survival_rows: List[Dict[str, Any]] = []
    patch_delay_rows: List[Dict[str, Any]] = []
    for (product_key, canonical_id, vulnerability_id), group in sorted(grouped.items(), key=lambda item: (item[0][0], item[0][1], item[0][2])):
        releases = release_order_by_product.get(product_key, [])
        release_index_by_record = {row["record_id"]: index for index, row in enumerate(releases)}
        affected_record_ids = {str(row.get("record_id") or "") for row in group if row.get("record_id") in release_index_by_record}
        if not affected_record_ids:
            continue
        affected_indexes = sorted(release_index_by_record[record_id] for record_id in affected_record_ids)
        first_release = releases[affected_indexes[0]]
        last_release = releases[affected_indexes[-1]]
        latest_release = releases[-1] if releases else None
        max_confidence = max(_float_or_zero(row.get("confidence")) for row in group)
        affected_versions = _unique_text(row.get("version") for row in group)
        base = {
            "vendor": product_key[0],
            "product": product_key[1],
            "model": product_key[2],
            "canonical_component": str(group[0].get("canonical_component") or ""),
            "canonical_id": canonical_id,
            "vulnerability_id": vulnerability_id,
            "first_affected_record_id": first_release["record_id"],
            "first_affected_firmware_version": first_release.get("firmware_version") or "",
            "first_seen": first_release.get("release_date"),
            "first_seen_date_source": first_release.get("date_source") or "",
            "first_seen_date_confidence": first_release.get("date_confidence"),
            "first_seen_date_evidence": first_release.get("date_evidence") or "",
            "last_affected_record_id": last_release["record_id"],
            "last_affected_firmware_version": last_release.get("firmware_version") or "",
            "last_seen": last_release.get("release_date"),
            "last_seen_date_source": last_release.get("date_source") or "",
            "last_seen_date_confidence": last_release.get("date_confidence"),
            "last_seen_date_evidence": last_release.get("date_evidence") or "",
            "affected_firmware_count": len(affected_record_ids),
            "affected_versions": json.dumps(affected_versions, sort_keys=True),
            "max_mapping_confidence": round(max_confidence, 4),
            "severity": _max_severity(group),
            "published_at": _earliest_date(row.get("published_at") for row in group),
            "kev": any(_truthy(row.get("kev")) for row in group),
        }
        first_post_disclosure = _first_post_disclosure_affected_release(
            releases=releases,
            affected_indexes=affected_indexes,
            published_at=base["published_at"],
        )
        base.update(
            {
                "vulnerability_age_at_introduction_days": _days_between(base.get("published_at"), base.get("first_seen")),
                "first_post_disclosure_affected_record_id": first_post_disclosure.get("record_id") if first_post_disclosure else "",
                "first_post_disclosure_affected_release_date": first_post_disclosure.get("release_date") if first_post_disclosure else None,
            }
        )
        survival_rows.append(
            {
                **_select_fields(base, VULNERABILITY_SURVIVAL_FIELDS),
                "mapping_statuses": json.dumps(_unique_text(row.get("mapping_status") for row in group), sort_keys=True),
                "survival_days": _days_between(base["first_seen"], base["last_seen"]),
                "still_present_latest": bool(latest_release and latest_release["record_id"] in affected_record_ids),
            }
        )
        clean = _first_clean_release_after(
            product_key=product_key,
            canonical_id=canonical_id,
            releases=releases,
            affected_record_ids=affected_record_ids,
            first_affected_index=affected_indexes[0],
            component_versions_by_release=component_versions_by_release,
        )
        patch_delay_rows.append(_patch_delay_row(base, clean))
    survival_rows.sort(
        key=lambda row: (
            -(int(row["survival_days"]) if row["survival_days"] is not None else -1),
            -int(row["affected_firmware_count"]),
            row["vendor"],
            row["vulnerability_id"],
        )
    )
    patch_delay_rows.sort(
        key=lambda row: (
            _patch_status_rank(row["patch_status"]),
            -(int(row["patch_delay_days"]) if row["patch_delay_days"] is not None else -1),
            row["vendor"],
            row["vulnerability_id"],
        )
    )
    return survival_rows, patch_delay_rows


def _first_clean_release_after(
    *,
    product_key: ProductKey,
    canonical_id: str,
    releases: Sequence[Dict[str, Any]],
    affected_record_ids: set[str],
    first_affected_index: int,
    component_versions_by_release: Dict[Tuple[ProductKey, str, str], str],
) -> Optional[Dict[str, Any]]:
    for release in releases[first_affected_index + 1 :]:
        record_id = release["record_id"]
        if record_id in affected_record_ids:
            continue
        version = component_versions_by_release.get((product_key, canonical_id, record_id))
        if version is None:
            return {
                "release": release,
                "status": UNKNOWN_TRANSITION_COMPONENT_ABSENT,
                "basis": "component_absent_after_affected_release_not_demonstrably_clean",
                "clean_component_version": "",
            }
        if is_unknown_version(version):
            return {
                "release": release,
                "status": UNKNOWN_TRANSITION_KNOWN_TO_UNKNOWN,
                "basis": "component_present_with_unknown_version_after_affected_release",
                "clean_component_version": version,
            }
        return {
            "release": release,
            "status": CLEAN_VERSION_TRANSITION,
            "basis": "component_version_present_without_selected_vulnerability_mapping",
            "clean_component_version": version,
        }
    return None


def _patch_delay_row(base: Dict[str, Any], clean: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    row = {
        **base,
        "patch_status": UNPATCHED,
        "patch_basis": "no_demonstrably_clean_release_observed",
        "first_clean_record_id": "",
        "first_clean_firmware_version": "",
        "first_clean_release_date": None,
        "first_clean_date_source": "",
        "first_clean_date_confidence": None,
        "first_clean_date_evidence": "",
        "clean_component_version": "",
        "patch_delay_days": None,
        "published_patch_delay_days": None,
        "published_patch_delay_basis": "missing_clean_release_date",
        "vulnerability_age_at_introduction_days": base.get("vulnerability_age_at_introduction_days"),
        "first_post_disclosure_affected_record_id": base.get("first_post_disclosure_affected_record_id") or "",
        "first_post_disclosure_affected_release_date": base.get("first_post_disclosure_affected_release_date"),
        "observed_remediation_latency_days": None,
        "disclosure_to_clean_interval_days": None,
        "disclosure_to_clean_basis": "no_demonstrably_clean_release_observed",
        "is_right_censored": True,
        "transition_status": RIGHT_CENSORED_NO_CLEAN,
        "clean_transition_type": "",
    }
    if clean is None:
        return row
    release = clean["release"]
    delay = _days_between(base["first_seen"], release.get("release_date"))
    published_delay, published_basis = _published_patch_delay(
        published_at=base.get("published_at"),
        clean_release_date=release.get("release_date"),
    )
    status = clean["status"]
    is_demonstrably_clean = status in {CLEAN_VERSION_TRANSITION, CLEAN_BACKPORT_EVIDENCE}
    if is_demonstrably_clean and delay is None:
        status = PATCHED_UNKNOWN_DATE
        is_demonstrably_clean = False
    if not is_demonstrably_clean:
        published_delay = None
        published_basis = "not_demonstrably_clean"
    first_post_date = base.get("first_post_disclosure_affected_release_date")
    if is_demonstrably_clean and not first_post_date:
        published_delay = None
        published_basis = "no_post_disclosure_affected_release"
    observed_remediation = (
        _days_between(first_post_date, release.get("release_date"))
        if is_demonstrably_clean and first_post_date
        else None
    )
    disclosure_interval = published_delay if is_demonstrably_clean and first_post_date else None
    disclosure_basis = (
        published_basis
        if is_demonstrably_clean and first_post_date
        else "no_post_disclosure_affected_release_or_no_demonstrably_clean_release"
    )
    row.update(
        {
            "patch_status": status,
            "patch_basis": clean["basis"],
            "first_clean_record_id": release["record_id"] if is_demonstrably_clean else "",
            "first_clean_firmware_version": release.get("firmware_version") or "" if is_demonstrably_clean else "",
            "first_clean_release_date": release.get("release_date") if is_demonstrably_clean else None,
            "first_clean_date_source": release.get("date_source") or "" if is_demonstrably_clean else "",
            "first_clean_date_confidence": release.get("date_confidence") if is_demonstrably_clean else None,
            "first_clean_date_evidence": release.get("date_evidence") or "" if is_demonstrably_clean else "",
            "clean_component_version": clean.get("clean_component_version") or "",
            "patch_delay_days": delay if is_demonstrably_clean else None,
            "published_patch_delay_days": published_delay,
            "published_patch_delay_basis": published_basis,
            "observed_remediation_latency_days": observed_remediation,
            "disclosure_to_clean_interval_days": disclosure_interval,
            "disclosure_to_clean_basis": disclosure_basis,
            "is_right_censored": not is_demonstrably_clean,
            "transition_status": status,
            "clean_transition_type": "version_outside_advisory_range" if is_demonstrably_clean else "",
        }
    )
    return row


def _published_patch_delay(*, published_at: Any, clean_release_date: Any) -> Tuple[Optional[int], str]:
    published_date = _parse_date(str(published_at) if published_at else None)
    clean_date = _parse_date(str(clean_release_date) if clean_release_date else None)
    if published_date is None:
        return None, "missing_published_date"
    if clean_date is None:
        return None, "missing_clean_release_date"
    if clean_date <= published_date:
        return 0, "clean_release_before_or_on_publication"
    return (clean_date - published_date).days, "clean_release_after_publication"


def _first_post_disclosure_affected_release(
    *,
    releases: Sequence[Dict[str, Any]],
    affected_indexes: Sequence[int],
    published_at: Any,
) -> Optional[Dict[str, Any]]:
    published_date = _parse_date(str(published_at) if published_at else None)
    if published_date is None:
        return None
    for index in affected_indexes:
        release = releases[index]
        release_date = _parse_date(release.get("release_date"))
        if release_date is not None and release_date >= published_date:
            return release
    return None


def _vendor_patch_delay_summary(rows: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
    grouped: Dict[str, Dict[str, Any]] = defaultdict(
        lambda: {
            "delays": [],
            "published_delays": [],
            "patched": 0,
            "unknown": 0,
            "unpatched": 0,
            "products": set(),
            "vulnerabilities": set(),
        }
    )
    patched_statuses = {CLEAN_VERSION_TRANSITION, CLEAN_BACKPORT_EVIDENCE}
    unknown_statuses = {
        UNKNOWN_TRANSITION_COMPONENT_ABSENT,
        UNKNOWN_TRANSITION_PARTIAL_EXTRACTION,
        UNKNOWN_TRANSITION_KNOWN_TO_UNKNOWN,
        PATCHED_UNKNOWN_DATE,
    }
    for row in rows:
        vendor = row["vendor"]
        stats = grouped[vendor]
        stats["products"].add((row.get("product") or "", row.get("model") or ""))
        stats["vulnerabilities"].add(row["vulnerability_id"])
        if row["patch_status"] in patched_statuses:
            stats["patched"] += 1
            if row.get("observed_remediation_latency_days") is not None:
                stats["delays"].append(int(row["observed_remediation_latency_days"]))
            if row.get("disclosure_to_clean_interval_days") is not None:
                stats["published_delays"].append(int(row["disclosure_to_clean_interval_days"]))
        elif row["patch_status"] in unknown_statuses:
            stats["unknown"] += 1
        else:
            stats["unpatched"] += 1
    output = []
    for vendor, stats in grouped.items():
        delays = stats["delays"]
        published_delays = stats["published_delays"]
        output.append(
            {
                "vendor": vendor,
                "patched_vulnerability_count": stats["patched"],
                "unknown_vulnerability_count": stats["unknown"],
                "unpatched_vulnerability_count": stats["unpatched"],
                "median_patch_delay_days": round(median(delays), 2) if delays else None,
                "mean_patch_delay_days": round(mean(delays), 2) if delays else None,
                "max_patch_delay_days": max(delays) if delays else None,
                "published_delay_observation_count": len(published_delays),
                "median_published_patch_delay_days": round(median(published_delays), 2) if published_delays else None,
                "mean_published_patch_delay_days": round(mean(published_delays), 2) if published_delays else None,
                "max_published_patch_delay_days": max(published_delays) if published_delays else None,
                "product_count": len(stats["products"]),
                "vulnerability_count": len(stats["vulnerabilities"]),
            }
        )
    return sorted(
        output,
        key=lambda row: (
            -(float(row["median_patch_delay_days"]) if row["median_patch_delay_days"] is not None else -1.0),
            -int(row["unpatched_vulnerability_count"]),
            row["vendor"],
        ),
    )


def _timeline_key(product_key: ProductKey) -> str:
    return "::".join(product_key)


def _component_confidence(row: Dict[str, Any]) -> float:
    values = []
    for key in ("source_component_confidence", "confidence"):
        try:
            values.append(float(row.get(key)))
        except (TypeError, ValueError):
            continue
    return round(min(values), 4) if values else 0.0


def _first_text(primary: Dict[str, Any], fallback: Dict[str, Any], key: str) -> str:
    value = primary.get(key)
    if value is None or value == "":
        value = fallback.get(key)
    return str(value or "")


def _date_source(primary: Dict[str, Any], fallback: Dict[str, Any]) -> str:
    source = _first_text(primary, fallback, "date_source")
    if source:
        return source
    return "existing_metadata" if _first_text(primary, fallback, "release_date") else ""


def _date_confidence(primary: Dict[str, Any], fallback: Dict[str, Any]) -> Optional[float]:
    for row in (primary, fallback):
        value = row.get("date_confidence")
        if value in (None, ""):
            continue
        try:
            return round(float(value), 4)
        except (TypeError, ValueError):
            continue
    if _first_text(primary, fallback, "release_date"):
        return 1.0
    return None


def _empty_to_none(value: str) -> Optional[str]:
    return value or None


def _days_between(first: Optional[str], last: Optional[str]) -> Optional[int]:
    first_date = _parse_date(first)
    last_date = _parse_date(last)
    if first_date is None or last_date is None:
        return None
    return (last_date - first_date).days


def _parse_date(value: Optional[str]) -> Optional[date]:
    if not value:
        return None
    try:
        return date.fromisoformat(str(value)[:10])
    except ValueError:
        return None


def _earliest_date(values: Iterable[Any]) -> str:
    parsed = [str(value) for value in values if _parse_date(str(value) if value else None)]
    return min(parsed) if parsed else ""


def _unique_text(values: Iterable[Any]) -> List[str]:
    output = []
    seen = set()
    for value in values:
        text = str(value or "")
        if text and text not in seen:
            seen.add(text)
            output.append(text)
    return output


def _float_or_zero(value: Any) -> float:
    try:
        return float(value or 0.0)
    except (TypeError, ValueError):
        return 0.0


def _truthy(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    return str(value).strip().casefold() in {"1", "true", "yes", "y"}


def _select_fields(row: Dict[str, Any], fields: Sequence[str]) -> Dict[str, Any]:
    return {field: row.get(field) for field in fields if field in row}


def _max_severity(rows: Sequence[Dict[str, Any]]) -> str:
    order = {"CRITICAL": 5, "HIGH": 4, "MEDIUM": 3, "LOW": 2, "NONE": 1}
    best = ""
    best_rank = 0
    for row in rows:
        severity = str(row.get("severity") or "").upper()
        rank = order.get(severity, 0)
        if rank > best_rank:
            best = severity
            best_rank = rank
    return best


def _patch_status_rank(status: str) -> int:
    return {
        UNPATCHED: 0,
        UNKNOWN_TRANSITION_COMPONENT_ABSENT: 1,
        UNKNOWN_TRANSITION_PARTIAL_EXTRACTION: 1,
        UNKNOWN_TRANSITION_KNOWN_TO_UNKNOWN: 1,
        PATCHED_UNKNOWN_DATE: 2,
        CLEAN_VERSION_TRANSITION: 3,
        CLEAN_BACKPORT_EVIDENCE: 4,
    }.get(status, 9)


def _markdown(summary: Dict[str, Any]) -> str:
    lines = [
        f"# {summary['name']}",
        "",
        f"- generated_at: `{summary['generated_at']}`",
        f"- normalized_run_dir: `{summary['normalized_run_dir']}`",
        f"- vulnerability_mapping_path: `{summary['vulnerability_mapping_path']}`",
        f"- metadata_records: `{summary['metadata_records']}`",
        f"- product_timeline_count: {summary['product_timeline_count']}",
        f"- release_count: {summary['release_count']}",
        f"- release_rows_with_dates: {summary['release_rows_with_dates']}",
        f"- component_lifecycle_count: {summary['component_lifecycle_count']}",
        f"- vulnerability_survival_rows: {summary['vulnerability_survival_rows']}",
        f"- patch_delay_rows: {summary['patch_delay_rows']}",
        f"- patch_status_counts: `{json.dumps(summary['patch_status_counts'], sort_keys=True)}`",
        "",
        "## Outputs",
        "",
    ]
    for key, value in summary["outputs"].items():
        lines.append(f"- {key}: `{value}`")
    lines.append("")
    return "\n".join(lines)
