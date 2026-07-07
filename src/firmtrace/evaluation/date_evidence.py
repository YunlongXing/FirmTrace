"""Release-date evidence evaluation and sensitivity artifacts."""

from __future__ import annotations

import csv
import json
import re
import statistics
import zipfile
from collections import Counter
from datetime import date, datetime
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple
from urllib.parse import unquote, urlparse

from firmtrace.collection.download_runs import load_jsonl, write_csv, write_json, write_jsonl
from firmtrace.collection.netgear_release_dates import _valid_date, _zip_release_note_candidates
from firmtrace.collection.records import utc_now_iso


ZIP_VALIDATION_FIELDS = [
    "record_id",
    "vendor",
    "product",
    "model",
    "firmware_version",
    "release_date",
    "date_source",
    "zip_release_date",
    "abs_delta_days",
    "agreement_bucket",
    "zip_candidate_count",
    "zip_candidate_sources",
    "zip_evidence",
    "firmware_path",
]

ZIP_VALIDATION_SOURCE_FIELDS = [
    "date_source",
    "evaluated_rows",
    "exact",
    "within_1_day",
    "within_7_days",
    "within_30_days",
    "over_30_days",
    "median_abs_delta_days",
    "max_abs_delta_days",
]

MISSING_TRIAGE_FIELDS = [
    "record_id",
    "vendor",
    "product",
    "model",
    "firmware_version",
    "download_url",
    "filename",
    "triage_category",
    "triage_reason",
    "candidate_count",
    "candidate_sources",
    "best_candidate_date",
    "best_candidate_source",
    "best_candidate_confidence",
    "api_product",
    "release_notes_url",
    "firmware_path",
    "firmware_path_exists",
    "archive_kind",
]

PATCH_DELAY_METRICS = [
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


def validate_netgear_zip_release_note_dates(
    *,
    manifest: str,
    output_dir: str,
    name: str = "netgear_zip_date_validation",
    as_of_date: Optional[str] = None,
    max_records: Optional[int] = None,
    include_self_evidence: bool = False,
) -> Dict[str, Any]:
    """Compare NETGEAR ZIP release-note mtimes against independently known dates."""

    cutoff = _parse_cutoff(as_of_date)
    rows = load_jsonl(Path(manifest))
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    started_at = utc_now_iso()

    known_rows = [
        row
        for row in rows
        if str(row.get("vendor") or "").casefold() == "netgear"
        and _valid_date(row.get("release_date"), cutoff)
    ]
    skipped_self_evidence = [
        row
        for row in known_rows
        if not include_self_evidence and row.get("date_source") == "netgear_zip_release_note_mtime"
    ]
    eligible_rows = [
        row
        for row in known_rows
        if include_self_evidence or row.get("date_source") != "netgear_zip_release_note_mtime"
    ]
    if max_records is not None:
        eligible_rows = eligible_rows[:max_records]

    validation_rows: List[Dict[str, Any]] = []
    missing_zip_candidate_rows = 0
    for row in eligible_rows:
        release_date = _valid_date(row.get("release_date"), cutoff)
        if not release_date:
            continue
        candidates = _zip_release_note_candidates(row, cutoff=cutoff)
        if not candidates:
            missing_zip_candidate_rows += 1
            continue
        best = _nearest_candidate(release_date, candidates)
        if best is None:
            missing_zip_candidate_rows += 1
            continue
        delta = abs(_days_between(release_date, best.release_date))
        validation_rows.append(
            {
                "record_id": row.get("record_id") or "",
                "vendor": row.get("vendor") or "",
                "product": row.get("product") or "",
                "model": row.get("model") or "",
                "firmware_version": row.get("firmware_version") or "",
                "release_date": release_date,
                "date_source": row.get("date_source") or "",
                "zip_release_date": best.release_date,
                "abs_delta_days": delta,
                "agreement_bucket": _agreement_bucket(delta),
                "zip_candidate_count": len(candidates),
                "zip_candidate_sources": json.dumps(sorted({candidate.source for candidate in candidates})),
                "zip_evidence": best.evidence,
                "firmware_path": row.get("firmware_path") or "",
            }
        )

    bucket_counts = dict(Counter(row["agreement_bucket"] for row in validation_rows))
    by_source_rows = _zip_validation_by_source(validation_rows)
    deltas = [int(row["abs_delta_days"]) for row in validation_rows]
    outputs = {
        "summary_json": str(out / "netgear_zip_date_validation_summary.json"),
        "validation_jsonl": str(out / "netgear_zip_date_validation.jsonl"),
        "validation_csv": str(out / "netgear_zip_date_validation.csv"),
        "validation_by_source_csv": str(out / "netgear_zip_date_validation_by_source.csv"),
        "markdown": str(out / "netgear_zip_date_validation.md"),
    }
    finished_at = utc_now_iso()
    summary = {
        "name": name,
        "generated_at": finished_at,
        "started_at": started_at,
        "finished_at": finished_at,
        "manifest": str(Path(manifest)),
        "filters": {
            "as_of_date": cutoff.isoformat(),
            "max_records": max_records,
            "include_self_evidence": include_self_evidence,
        },
        "netgear_known_date_rows": len(known_rows),
        "eligible_known_date_rows": len(eligible_rows),
        "skipped_self_evidence_rows": len(skipped_self_evidence),
        "evaluated_rows": len(validation_rows),
        "missing_zip_candidate_rows": missing_zip_candidate_rows,
        "bucket_counts": bucket_counts,
        "source_count": len(by_source_rows),
        "exact_or_within_1_day_rows": sum(1 for row in validation_rows if int(row["abs_delta_days"]) <= 1),
        "within_7_day_rows": sum(1 for row in validation_rows if int(row["abs_delta_days"]) <= 7),
        "median_abs_delta_days": statistics.median(deltas) if deltas else None,
        "max_abs_delta_days": max(deltas) if deltas else None,
        "outputs": outputs,
    }
    write_json(Path(outputs["summary_json"]), summary)
    write_jsonl(Path(outputs["validation_jsonl"]), validation_rows)
    write_csv(Path(outputs["validation_csv"]), validation_rows, ZIP_VALIDATION_FIELDS)
    write_csv(Path(outputs["validation_by_source_csv"]), by_source_rows, ZIP_VALIDATION_SOURCE_FIELDS)
    Path(outputs["markdown"]).write_text(_zip_validation_markdown(summary), encoding="utf-8")
    return summary


def triage_netgear_missing_release_dates(
    *,
    backfill_rows: str,
    output_dir: str,
    name: str = "netgear_missing_date_triage",
    manifest: Optional[str] = None,
    plan_records: Optional[str] = None,
) -> Dict[str, Any]:
    """Classify NETGEAR rows that still lack release dates after backfill."""

    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    started_at = utc_now_iso()
    rows = load_jsonl(Path(backfill_rows))
    manifest_by_record = _load_by_record(Path(manifest)) if manifest else {}
    plan_by_record = _load_by_record(Path(plan_records)) if plan_records else {}
    selected = [
        row
        for row in rows
        if str(row.get("vendor") or "").casefold() == "netgear" and not row.get("backfilled_release_date")
    ]

    triage_rows: List[Dict[str, Any]] = []
    for row in selected:
        record_id = str(row.get("record_id") or "")
        merged = dict(plan_by_record.get(record_id, {}))
        merged.update(manifest_by_record.get(record_id, {}))
        merged.update({key: value for key, value in row.items() if value not in (None, "")})
        candidates = _parse_candidates(merged.get("candidates_json"))
        category, reason = _missing_date_category(merged, candidates)
        best = _best_candidate_dict(candidates)
        path = Path(str(merged.get("firmware_path") or ""))
        triage_rows.append(
            {
                "record_id": record_id,
                "vendor": merged.get("vendor") or "",
                "product": merged.get("product") or "",
                "model": merged.get("model") or "",
                "firmware_version": merged.get("firmware_version") or "",
                "download_url": merged.get("download_url") or "",
                "filename": _filename(merged),
                "triage_category": category,
                "triage_reason": reason,
                "candidate_count": len(candidates),
                "candidate_sources": json.dumps(sorted({str(candidate.get("source") or "") for candidate in candidates if candidate.get("source")})),
                "best_candidate_date": best.get("release_date") if best else "",
                "best_candidate_source": best.get("source") if best else "",
                "best_candidate_confidence": best.get("confidence") if best else "",
                "api_product": merged.get("api_product") or "",
                "release_notes_url": merged.get("release_notes_url") or "",
                "firmware_path": str(path) if str(path) else "",
                "firmware_path_exists": path.exists() if str(path) else False,
                "archive_kind": _archive_kind(merged),
            }
        )

    category_counts = dict(Counter(row["triage_category"] for row in triage_rows))
    outputs = {
        "summary_json": str(out / "netgear_missing_date_triage_summary.json"),
        "triage_jsonl": str(out / "netgear_missing_date_triage.jsonl"),
        "triage_csv": str(out / "netgear_missing_date_triage.csv"),
        "markdown": str(out / "netgear_missing_date_triage.md"),
    }
    finished_at = utc_now_iso()
    summary = {
        "name": name,
        "generated_at": finished_at,
        "started_at": started_at,
        "finished_at": finished_at,
        "backfill_rows": str(Path(backfill_rows)),
        "manifest": str(Path(manifest)) if manifest else None,
        "plan_records": str(Path(plan_records)) if plan_records else None,
        "selected_missing_rows": len(selected),
        "triaged_rows": len(triage_rows),
        "category_counts": category_counts,
        "outputs": outputs,
    }
    write_json(Path(outputs["summary_json"]), summary)
    write_jsonl(Path(outputs["triage_jsonl"]), triage_rows)
    write_csv(Path(outputs["triage_csv"]), triage_rows, MISSING_TRIAGE_FIELDS)
    Path(outputs["markdown"]).write_text(_triage_markdown(summary), encoding="utf-8")
    return summary


def compare_patch_delay_sensitivity(
    *,
    variants: Sequence[Tuple[str, str]],
    output_dir: str,
    name: str = "patch_delay_sensitivity",
) -> Dict[str, Any]:
    """Compare RQ4 patch-delay summaries across date evidence variants."""

    if len(variants) < 2:
        raise ValueError("at least two variants are required")
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    started_at = utc_now_iso()

    loaded = [(label, _load_csv(Path(path)), str(Path(path))) for label, path in variants]
    baseline_label, baseline_rows, baseline_path = loaded[0]
    baseline_by_vendor = {_vendor(row): row for row in baseline_rows if _vendor(row)}
    comparison_rows: List[Dict[str, Any]] = []
    long_rows: List[Dict[str, Any]] = []
    changed_counts: Dict[str, int] = {}

    for variant_label, variant_rows, variant_path in loaded[1:]:
        variant_by_vendor = {_vendor(row): row for row in variant_rows if _vendor(row)}
        changed_vendors = 0
        for vendor in sorted(set(baseline_by_vendor) | set(variant_by_vendor)):
            base = baseline_by_vendor.get(vendor, {})
            variant = variant_by_vendor.get(vendor, {})
            row = {
                "vendor": vendor,
                "baseline_label": baseline_label,
                "variant_label": variant_label,
                "baseline_path": baseline_path,
                "variant_path": variant_path,
            }
            changed = False
            for metric in PATCH_DELAY_METRICS:
                base_value = _number_or_blank(base.get(metric))
                variant_value = _number_or_blank(variant.get(metric))
                delta = _delta(base_value, variant_value)
                row[f"baseline_{metric}"] = base_value
                row[f"variant_{metric}"] = variant_value
                row[f"delta_{metric}"] = delta
                long_rows.append(
                    {
                        "vendor": vendor,
                        "baseline_label": baseline_label,
                        "variant_label": variant_label,
                        "metric": metric,
                        "baseline_value": base_value,
                        "variant_value": variant_value,
                        "delta": delta,
                    }
                )
                if delta not in ("", 0, 0.0):
                    changed = True
            row["changed"] = changed
            if changed:
                changed_vendors += 1
            comparison_rows.append(row)
        changed_counts[variant_label] = changed_vendors

    outputs = {
        "summary_json": str(out / "patch_delay_sensitivity_summary.json"),
        "comparison_csv": str(out / "patch_delay_sensitivity.csv"),
        "metric_long_csv": str(out / "patch_delay_sensitivity_long.csv"),
        "markdown": str(out / "patch_delay_sensitivity.md"),
    }
    finished_at = utc_now_iso()
    summary = {
        "name": name,
        "generated_at": finished_at,
        "started_at": started_at,
        "finished_at": finished_at,
        "variants": [{"label": label, "path": path, "rows": len(rows)} for label, rows, path in loaded],
        "baseline_label": baseline_label,
        "comparison_rows": len(comparison_rows),
        "changed_vendor_counts": changed_counts,
        "metrics": PATCH_DELAY_METRICS,
        "outputs": outputs,
    }
    write_json(Path(outputs["summary_json"]), summary)
    write_csv(Path(outputs["comparison_csv"]), comparison_rows, _union_fields(comparison_rows))
    write_csv(Path(outputs["metric_long_csv"]), long_rows, list(long_rows[0]) if long_rows else [])
    Path(outputs["markdown"]).write_text(_sensitivity_markdown(summary), encoding="utf-8")
    return summary


def _parse_cutoff(as_of_date: Optional[str]) -> date:
    if not as_of_date:
        return date.today()
    return datetime.strptime(as_of_date, "%Y-%m-%d").date()


def _nearest_candidate(release_date: str, candidates: Sequence[Any]) -> Optional[Any]:
    valid = [candidate for candidate in candidates if candidate.release_date]
    if not valid:
        return None
    return sorted(valid, key=lambda candidate: (abs(_days_between(release_date, candidate.release_date)), candidate.release_date))[0]


def _days_between(left: str, right: str) -> int:
    left_date = datetime.strptime(left, "%Y-%m-%d").date()
    right_date = datetime.strptime(right, "%Y-%m-%d").date()
    return (right_date - left_date).days


def _agreement_bucket(delta: int) -> str:
    if delta == 0:
        return "exact"
    if delta <= 1:
        return "within_1_day"
    if delta <= 7:
        return "within_7_days"
    if delta <= 30:
        return "within_30_days"
    return "over_30_days"


def _zip_validation_by_source(rows: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
    grouped: Dict[str, List[Dict[str, Any]]] = {}
    for row in rows:
        grouped.setdefault(str(row.get("date_source") or "unknown"), []).append(row)
    output = []
    for source in sorted(grouped):
        source_rows = grouped[source]
        buckets = Counter(str(row.get("agreement_bucket") or "") for row in source_rows)
        deltas = [int(row["abs_delta_days"]) for row in source_rows if str(row.get("abs_delta_days") or "").isdigit()]
        output.append(
            {
                "date_source": source,
                "evaluated_rows": len(source_rows),
                "exact": buckets.get("exact", 0),
                "within_1_day": buckets.get("within_1_day", 0),
                "within_7_days": buckets.get("within_7_days", 0),
                "within_30_days": buckets.get("within_30_days", 0),
                "over_30_days": buckets.get("over_30_days", 0),
                "median_abs_delta_days": statistics.median(deltas) if deltas else "",
                "max_abs_delta_days": max(deltas) if deltas else "",
            }
        )
    return output


def _load_by_record(path: Path) -> Dict[str, Dict[str, Any]]:
    return {str(row.get("record_id")): row for row in load_jsonl(path) if row.get("record_id")}


def _parse_candidates(value: Any) -> List[Dict[str, Any]]:
    if isinstance(value, list):
        return [candidate for candidate in value if isinstance(candidate, dict)]
    if not value:
        return []
    try:
        parsed = json.loads(str(value))
    except json.JSONDecodeError:
        return []
    return [candidate for candidate in parsed if isinstance(candidate, dict)] if isinstance(parsed, list) else []


def _missing_date_category(row: Dict[str, Any], candidates: Sequence[Dict[str, Any]]) -> Tuple[str, str]:
    filename = _filename(row).casefold()
    path = Path(str(row.get("firmware_path") or ""))
    if _looks_auxiliary_package(filename, row):
        return "non_firmware_auxiliary_package", "filename or title indicates MIB, utility, driver, tool, or documentation package"
    if str(path) and not path.exists():
        return "local_blob_missing", "materialized firmware path is unavailable on this host"
    if candidates and not any(_float(candidate.get("confidence")) >= 0.7 for candidate in candidates):
        return "low_confidence_only", "only below-threshold candidates are available"
    if _archive_kind(row) in {"tar", "tar.gz", "tar.bz2", "tar.xz", "gzip", "bzip2"}:
        return "unsupported_archive_for_vendor_zip_mtime", "NETGEAR ZIP release-note mtime extractor does not inspect this archive family"
    if str(path) and path.exists() and zipfile.is_zipfile(path):
        return "zip_without_release_note_mtime", "ZIP exists but no release-note-like entry with usable timestamp was found"
    if row.get("release_notes_url"):
        return "release_notes_without_explicit_date", "release-notes page was available but did not expose an explicit release date"
    if row.get("api_product"):
        return "api_match_without_date_or_release_notes", "vendor API product matched but no structured date or release-note URL was usable"
    return "api_unmatched_no_vendor_evidence", "no high-confidence vendor date evidence matched this row"


def _looks_auxiliary_package(filename: str, row: Dict[str, Any]) -> bool:
    haystack = " ".join(
        [
            filename,
            str(row.get("product") or ""),
            str(row.get("model") or ""),
            str(row.get("firmware_version") or ""),
            str(row.get("download_url") or ""),
        ]
    ).casefold()
    tokens = [
        "mib",
        "mibs",
        "utility",
        "utilities",
        "tool",
        "driver",
        "vpn",
        "genie",
        "app",
        "manual",
        "guide",
        "documentation",
        "sourcecode",
        "source-code",
    ]
    return any(re.search(rf"(^|[^a-z0-9]){re.escape(token)}([^a-z0-9]|$)", haystack) for token in tokens)


def _best_candidate_dict(candidates: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    valid = [candidate for candidate in candidates if candidate.get("release_date")]
    if not valid:
        return {}
    return sorted(valid, key=lambda candidate: (-_float(candidate.get("confidence")), str(candidate.get("release_date") or "")))[0]


def _archive_kind(row: Dict[str, Any]) -> str:
    filename = _filename(row).casefold()
    if filename.endswith(".tar.bz2") or filename.endswith(".tbz2"):
        return "tar.bz2"
    if filename.endswith(".tar.gz") or filename.endswith(".tgz"):
        return "tar.gz"
    if filename.endswith(".tar.xz") or filename.endswith(".txz"):
        return "tar.xz"
    suffix = Path(filename).suffix.casefold()
    return {
        ".zip": "zip",
        ".tar": "tar",
        ".gz": "gzip",
        ".bz2": "bzip2",
        ".bin": "raw-bin",
        ".img": "raw-image",
        ".chk": "netgear-chk",
    }.get(suffix, suffix.lstrip(".") or "unknown")


def _filename(row: Dict[str, Any]) -> str:
    for field in ("firmware_path", "download_url"):
        value = str(row.get(field) or "")
        if not value:
            continue
        if "://" in value:
            name = Path(unquote(urlparse(value).path)).name
        else:
            name = Path(value).name
        if name:
            return name
    return ""


def _load_csv(path: Path) -> List[Dict[str, Any]]:
    with path.open("r", newline="", encoding="utf-8") as handle:
        return list(csv.DictReader(handle))


def _vendor(row: Dict[str, Any]) -> str:
    return str(row.get("vendor") or "").strip()


def _number_or_blank(value: Any) -> Any:
    if value in (None, ""):
        return ""
    try:
        number = float(value)
    except (TypeError, ValueError):
        return value
    if number.is_integer():
        return int(number)
    return number


def _delta(left: Any, right: Any) -> Any:
    if left == "" or right == "":
        return ""
    if isinstance(left, (int, float)) and isinstance(right, (int, float)):
        delta = right - left
        if isinstance(delta, float) and delta.is_integer():
            return int(delta)
        return delta
    return "" if left == right else "changed"


def _float(value: Any) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return 0.0


def _union_fields(rows: Sequence[Dict[str, Any]]) -> List[str]:
    fields: List[str] = []
    seen = set()
    for row in rows:
        for key in row:
            if key not in seen:
                seen.add(key)
                fields.append(key)
    return fields


def _zip_validation_markdown(summary: Dict[str, Any]) -> str:
    lines = [
        f"# NETGEAR ZIP Date Validation: {summary['name']}",
        "",
        f"- eligible known-date rows: {summary['eligible_known_date_rows']}",
        f"- evaluated rows with ZIP release-note candidates: {summary['evaluated_rows']}",
        f"- missing ZIP candidate rows: {summary['missing_zip_candidate_rows']}",
        f"- skipped self-evidence rows: {summary['skipped_self_evidence_rows']}",
        f"- bucket counts: `{json.dumps(summary['bucket_counts'], sort_keys=True)}`",
        f"- median absolute delta days: {summary['median_abs_delta_days']}",
        f"- max absolute delta days: {summary['max_abs_delta_days']}",
        "",
        "Rows whose existing date source is `netgear_zip_release_note_mtime` are excluded by default so the check measures agreement against independent date evidence.",
        "",
    ]
    return "\n".join(lines)


def _triage_markdown(summary: Dict[str, Any]) -> str:
    lines = [
        f"# NETGEAR Missing Date Triage: {summary['name']}",
        "",
        f"- selected missing rows: {summary['selected_missing_rows']}",
        f"- triaged rows: {summary['triaged_rows']}",
        f"- category counts: `{json.dumps(summary['category_counts'], sort_keys=True)}`",
        "",
        "The triage file preserves each row and assigns a reason category instead of dropping unresolved firmware records.",
        "",
    ]
    return "\n".join(lines)


def _sensitivity_markdown(summary: Dict[str, Any]) -> str:
    lines = [
        f"# Patch-Delay Sensitivity: {summary['name']}",
        "",
        f"- baseline: {summary['baseline_label']}",
        f"- variants: {len(summary['variants'])}",
        f"- comparison rows: {summary['comparison_rows']}",
        f"- changed vendor counts: `{json.dumps(summary['changed_vendor_counts'], sort_keys=True)}`",
        "",
        "The CSV reports metric deltas relative to the first variant, making date-evidence assumptions explicit for RQ4.",
        "",
    ]
    return "\n".join(lines)
