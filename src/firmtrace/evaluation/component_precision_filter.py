"""Precision-oriented filtering for normalized component artifacts.

The expanded component signatures intentionally favor recall.  Before Phase 5,
we filter version claims that are likely ABI tags, compatibility strings, or
reference database entries so vulnerability mapping remains precision-oriented.
"""

from __future__ import annotations

from collections import Counter, defaultdict
import json
import re
from pathlib import Path
from statistics import mean
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from firmtrace.collection.download_runs import write_csv, write_json, write_jsonl
from firmtrace.collection.records import utc_now_iso
from firmtrace.normalization.aliases import identifier_version
from firmtrace.normalization.run_normalizer import NORMALIZED_COMPONENT_FIELDS


FILTERED_ROW_FIELDS = NORMALIZED_COMPONENT_FIELDS + [
    "precision_filter_action",
    "precision_filter_reason",
    "precision_filter_rule",
]

FILTER_AUDIT_FIELDS = [
    "action",
    "reason",
    "rule",
    "identification_index",
    "record_id",
    "vendor",
    "product",
    "model",
    "firmware_version",
    "canonical_component",
    "raw_name",
    "raw_version",
    "first_evidence_type",
    "first_evidence_path",
    "first_evidence_matched_text",
]

VERSION_ABI_TAG_PATTERNS: Dict[str, re.Pattern[str]] = {
    "libxml2": re.compile(r"^LIBXML2_\d+(?:[._]\d+)*[A-Za-z]?$"),
    "OpenSSH": re.compile(r"^OpenSSH_\d+(?:[._]\d+)*[A-Za-z]?$"),
    "Expat": re.compile(r"^expat_\d+(?:[._]\d+)*[A-Za-z]?$", re.I),
}

SECURITY_ADVISORY_VERSION_RE = re.compile(r"(?:CVE-\d{4}|vulnerab|security|advisory)", re.I)
HOSTNAME_LIKE_VERSION_RE = re.compile(r"^\d+(?:\.[A-Za-z][A-Za-z0-9-]*){2,}$")

MALFORMED_VERSION_MARKERS = (
    ".default.",
    ".constants",
    "default.constants",
)

SONAME_VERSION_PATTERNS: Dict[str, re.Pattern[str]] = {
    "OpenSSL": re.compile(r"\blib(?:ssl|crypto)\.so\.(\d+(?:\.\d+)*)\b", re.I),
    "libxml2": re.compile(r"\blibxml2\.so\.(\d+(?:\.\d+)*)\b", re.I),
    "zlib": re.compile(r"\blibz\.so\.(\d+(?:\.\d+)*)\b", re.I),
}

REFERENCE_PATH_MARKERS = (
    "nmap-os-db",
    "nmap-service-probes",
    "/share/nmap",
    "/usr/share/nmap",
)

DOCUMENTATION_PATH_MARKERS = (
    "/doc/",
    "/docs/",
    "/usr/share/doc/",
    "changelog",
    "change-log",
    "copyright",
    "license",
    "readme",
    "release-note",
    "release_notes",
)

STRONG_VERSION_SOURCES = {"package_metadata", "file_path"}

DEFAULT_FANOUT_COMPONENTS = {"libxml2", "OpenVPN", "OpenSSH"}


def filter_component_normalization_run(
    *,
    normalized_run_dir: str,
    component_run_dir: str,
    output_dir: str,
    name: str = "component_precision_filtered_normalization",
    fanout_version_threshold: int = 3,
    fanout_components: Optional[Sequence[str]] = None,
    demote_abi_tags: bool = True,
    drop_reference_database_rows: bool = True,
    demote_documentation_rows: bool = True,
) -> Dict[str, Any]:
    """Filter a normalized component run before vulnerability mapping.

    Rows classified as ``drop`` are removed because the component itself is
    likely mentioned by a reference database rather than present in the
    firmware.  Rows classified as ``demote_version`` are preserved for reuse
    analysis but their version is replaced with ``unknown`` so Phase 5 will not
    query version-specific CVEs from weak evidence.
    """

    if fanout_version_threshold < 2:
        raise ValueError("fanout_version_threshold must be at least 2")

    normalized_path = Path(normalized_run_dir)
    component_path = Path(component_run_dir)
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)

    top1_path = normalized_path / "normalized_top1_components.jsonl"
    normalized_components_path = normalized_path / "normalized_components.jsonl"
    identifications_path = component_path / "component_identifications.jsonl"
    if not top1_path.exists():
        raise FileNotFoundError(f"missing normalized top1 rows: {top1_path}")
    if not normalized_components_path.exists():
        raise FileNotFoundError(f"missing normalized component rows: {normalized_components_path}")
    if not identifications_path.exists():
        raise FileNotFoundError(f"missing component identification rows: {identifications_path}")

    started_at = utc_now_iso()
    top1_rows = _load_jsonl(top1_path)
    normalized_rows = _load_jsonl(normalized_components_path)
    identification_rows = _load_jsonl(identifications_path)
    identifications_by_index = {
        _identification_key(row): row
        for row in identification_rows
        if _identification_key(row)
    }
    decisions = _build_decisions(
        identification_rows=identification_rows,
        fanout_version_threshold=fanout_version_threshold,
        fanout_components=set(fanout_components or DEFAULT_FANOUT_COMPONENTS),
        demote_abi_tags=demote_abi_tags,
        drop_reference_database_rows=drop_reference_database_rows,
        demote_documentation_rows=demote_documentation_rows,
    )

    filtered_normalized, normalized_audit = _apply_decisions(normalized_rows, decisions, identifications_by_index)
    filtered_top1, top1_audit = _apply_decisions(top1_rows, decisions, identifications_by_index)
    unmatched_rows = _optional_load_csv(normalized_path / "normalization_unmatched.csv")
    vendor_coverage = _vendor_coverage(filtered_top1, unmatched_rows, identification_rows)
    component_coverage = _component_coverage(filtered_top1, unmatched_rows, identification_rows)
    top_components = _top_components(filtered_top1)
    audit_rows = top1_audit
    finished_at = utc_now_iso()

    outputs = {
        "summary_json": str(out / "component_precision_filter_summary.json"),
        "filtered_normalized_jsonl": str(out / "normalized_components.jsonl"),
        "filtered_normalized_csv": str(out / "normalized_components.csv"),
        "filtered_top1_jsonl": str(out / "normalized_top1_components.jsonl"),
        "filtered_top1_csv": str(out / "normalized_top1_components.csv"),
        "filter_audit_csv": str(out / "component_precision_filter_audit.csv"),
        "filter_audit_jsonl": str(out / "component_precision_filter_audit.jsonl"),
        "vendor_coverage_csv": str(out / "normalization_coverage_by_vendor.csv"),
        "component_coverage_csv": str(out / "normalization_coverage_by_component.csv"),
        "top_components_csv": str(out / "normalized_top_components.csv"),
        "alias_database_json": str(out / "normalization_alias_database.json"),
        "markdown": str(out / "component_precision_filter.md"),
    }

    summary = {
        "name": name,
        "generated_at": finished_at,
        "started_at": started_at,
        "finished_at": finished_at,
        "normalized_run_dir": str(normalized_path),
        "component_run_dir": str(component_path),
        "output_dir": str(out),
        "filters": {
            "fanout_version_threshold": fanout_version_threshold,
            "fanout_components": sorted(fanout_components or DEFAULT_FANOUT_COMPONENTS),
            "demote_abi_tags": demote_abi_tags,
            "drop_reference_database_rows": drop_reference_database_rows,
            "demote_documentation_rows": demote_documentation_rows,
        },
        "input": {
            "normalized_candidate_rows": len(normalized_rows),
            "top1_rows": len(top1_rows),
            "identification_rows": len(identification_rows),
        },
        "output": {
            "normalized_candidate_rows": len(filtered_normalized),
            "top1_rows": len(filtered_top1),
            "versioned_top1_rows": sum(1 for row in filtered_top1 if not _unknown_version(row.get("raw_version"))),
            "unknown_version_top1_rows": sum(1 for row in filtered_top1 if _unknown_version(row.get("raw_version"))),
            "unique_canonical_components": len({row.get("canonical_component") for row in filtered_top1}),
            "unique_canonical_versions": len(
                {
                    (row.get("canonical_id"), row.get("raw_version"))
                    for row in filtered_top1
                    if not _unknown_version(row.get("raw_version"))
                }
            ),
        },
        "actions": dict(Counter(row["action"] for row in audit_rows)),
        "reason_counts": dict(Counter(row["reason"] for row in audit_rows)),
        "component_action_counts": _component_action_counts(audit_rows),
        "vendor_coverage": vendor_coverage,
        "component_coverage": component_coverage,
        "outputs": outputs,
    }

    write_json(Path(outputs["summary_json"]), summary)
    write_jsonl(Path(outputs["filtered_normalized_jsonl"]), filtered_normalized)
    write_jsonl(Path(outputs["filtered_top1_jsonl"]), filtered_top1)
    write_csv(Path(outputs["filtered_normalized_csv"]), filtered_normalized, FILTERED_ROW_FIELDS)
    write_csv(Path(outputs["filtered_top1_csv"]), filtered_top1, FILTERED_ROW_FIELDS)
    write_csv(Path(outputs["filter_audit_csv"]), audit_rows, FILTER_AUDIT_FIELDS)
    write_jsonl(Path(outputs["filter_audit_jsonl"]), audit_rows)
    write_csv(Path(outputs["vendor_coverage_csv"]), vendor_coverage)
    write_csv(Path(outputs["component_coverage_csv"]), component_coverage)
    write_csv(Path(outputs["top_components_csv"]), top_components)
    _copy_if_exists(normalized_path / "normalization_alias_database.json", Path(outputs["alias_database_json"]))
    Path(outputs["markdown"]).write_text(_markdown(summary), encoding="utf-8")
    return summary


def _build_decisions(
    *,
    identification_rows: Sequence[Dict[str, Any]],
    fanout_version_threshold: int,
    fanout_components: set[str],
    demote_abi_tags: bool,
    drop_reference_database_rows: bool,
    demote_documentation_rows: bool,
) -> Dict[str, Dict[str, str]]:
    decisions: Dict[str, Dict[str, str]] = {}
    for row in identification_rows:
        key = _identification_key(row)
        if not key:
            continue
        decision = _row_decision(
            row,
            demote_abi_tags=demote_abi_tags,
            drop_reference_database_rows=drop_reference_database_rows,
            demote_documentation_rows=demote_documentation_rows,
        )
        if decision:
            decisions[key] = decision

    grouped: Dict[Tuple[str, str], List[Dict[str, Any]]] = defaultdict(list)
    for row in identification_rows:
        if not _unknown_version(row.get("version")):
            grouped[(str(row.get("record_id") or ""), str(row.get("component_name") or ""))].append(row)

    fanout_component_keys = {component.casefold() for component in fanout_components}
    for (_record_id, component), rows in grouped.items():
        if component.casefold() not in fanout_component_keys:
            continue
        versions = {str(row.get("version") or "") for row in rows if not _unknown_version(row.get("version"))}
        if len(versions) <= fanout_version_threshold:
            continue
        if any(_has_strong_version_source(_load_evidence(row)) for row in rows):
            continue
        for row in rows:
            key = _identification_key(row)
            if not key or decisions.get(key, {}).get("action") == "drop":
                continue
            decisions[key] = {
                "action": "demote_version",
                "reason": "multi_version_weak_evidence",
                "rule": f"record_component_versions>{fanout_version_threshold}",
            }
    return decisions


def _row_decision(
    row: Dict[str, Any],
    *,
    demote_abi_tags: bool,
    drop_reference_database_rows: bool,
    demote_documentation_rows: bool,
) -> Optional[Dict[str, str]]:
    if _unknown_version(row.get("version")):
        return None
    try:
        identification_metadata = json.loads(row.get("metadata_json") or "{}")
    except (TypeError, ValueError):
        identification_metadata = {}
    if identification_metadata.get("version_status") == "package_binary_conflict":
        return {
            "action": "demote_version",
            "reason": "package_binary_version_conflict",
            "rule": "same_package_scope_disagrees_on_version",
        }
    if SECURITY_ADVISORY_VERSION_RE.search(str(row.get("version") or "")):
        return {
            "action": "demote_version",
            "reason": "security_advisory_suffix",
            "rule": "version_contains_cve_or_advisory_token",
        }
    if _malformed_version_token(row.get("version")):
        return {
            "action": "demote_version",
            "reason": "malformed_version_token",
            "rule": "version_token_not_package_version",
        }
    evidence = _load_evidence(row)
    if not evidence:
        return None
    version_evidence = [item for item in evidence if not _unknown_version(item.get("version"))]
    if not version_evidence:
        return None
    if drop_reference_database_rows and _all_paths_match(version_evidence, REFERENCE_PATH_MARKERS):
        return {
            "action": "drop",
            "reason": "reference_database_evidence",
            "rule": "all_version_evidence_paths_reference_db",
        }
    if demote_documentation_rows and _all_paths_match(version_evidence, DOCUMENTATION_PATH_MARKERS):
        return {
            "action": "demote_version",
            "reason": "documentation_evidence",
            "rule": "all_version_evidence_paths_documentation",
        }
    if demote_abi_tags and _all_version_evidence_is_abi_tag(str(row.get("component_name") or ""), version_evidence):
        return {
            "action": "demote_version",
            "reason": "abi_symbol_version_tag",
            "rule": "all_version_evidence_matched_abi_tag",
        }
    if _soname_version_conflict(str(row.get("component_name") or ""), str(row.get("version") or ""), evidence):
        return {
            "action": "demote_version",
            "reason": "soname_version_conflict",
            "rule": "shared_library_soname_disagrees_with_claimed_version",
        }
    return None


def _apply_decisions(
    rows: Sequence[Dict[str, Any]],
    decisions: Dict[str, Dict[str, str]],
    identifications_by_index: Dict[str, Dict[str, Any]],
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    filtered: List[Dict[str, Any]] = []
    audit: List[Dict[str, Any]] = []
    for row in rows:
        key = str(row.get("identification_index") or "")
        decision = decisions.get(key)
        if not decision:
            enriched = dict(row)
            enriched.setdefault("precision_filter_action", "keep")
            enriched.setdefault("precision_filter_reason", "")
            enriched.setdefault("precision_filter_rule", "")
            filtered.append(enriched)
            continue
        audit.append(_audit_row(row, decision, identifications_by_index.get(key, {})))
        if decision["action"] == "drop":
            continue
        if decision["action"] == "demote_version":
            filtered.append(_demote_version(row, decision))
            continue
        filtered.append(dict(row))
    return filtered, audit


def _demote_version(row: Dict[str, Any], decision: Dict[str, str]) -> Dict[str, Any]:
    output = dict(row)
    output["raw_version"] = "unknown"
    output["purl"] = _purl_without_version(output.get("purl"))
    output["cpe"] = _cpe_without_version(output.get("cpe"))
    output["confidence"] = round(min(float(output.get("confidence") or 0.0), 0.82), 4)
    output["precision_filter_action"] = decision["action"]
    output["precision_filter_reason"] = decision["reason"]
    output["precision_filter_rule"] = decision["rule"]
    output["metadata_json"] = _metadata_with_filter(output.get("metadata_json"), decision)
    return output


def _audit_row(row: Dict[str, Any], decision: Dict[str, str], identification: Dict[str, Any]) -> Dict[str, Any]:
    evidence = _load_evidence(identification)
    first = evidence[0] if evidence else {}
    return {
        "action": decision["action"],
        "reason": decision["reason"],
        "rule": decision["rule"],
        "identification_index": row.get("identification_index") or "",
        "record_id": row.get("record_id") or "",
        "vendor": row.get("vendor") or "UNKNOWN",
        "product": row.get("product") or "",
        "model": row.get("model") or "",
        "firmware_version": row.get("firmware_version") or "",
        "canonical_component": row.get("canonical_component") or "",
        "raw_name": row.get("raw_name") or "",
        "raw_version": row.get("raw_version") or "unknown",
        "first_evidence_type": first.get("source_type") or "",
        "first_evidence_path": first.get("file_path") or "",
        "first_evidence_matched_text": first.get("matched_text") or "",
    }


def _load_jsonl(path: Path) -> List[Dict[str, Any]]:
    rows = []
    with path.open("r", encoding="utf-8") as handle:
        for line in handle:
            if line.strip():
                rows.append(json.loads(line))
    return rows


def _optional_load_csv(path: Path) -> List[Dict[str, Any]]:
    if not path.exists():
        return []
    import csv

    with path.open("r", newline="", encoding="utf-8") as handle:
        return list(csv.DictReader(handle))


def _load_evidence(row_or_evidence: Any) -> List[Dict[str, Any]]:
    if isinstance(row_or_evidence, list):
        return [item for item in row_or_evidence if isinstance(item, dict)]
    if not isinstance(row_or_evidence, dict):
        return []
    value = row_or_evidence.get("evidence_json")
    if value is None:
        value = row_or_evidence.get("evidence")
    if isinstance(value, list):
        return [item for item in value if isinstance(item, dict)]
    if not value:
        return []
    try:
        parsed = json.loads(str(value))
    except json.JSONDecodeError:
        return []
    if not isinstance(parsed, list):
        return []
    return [item for item in parsed if isinstance(item, dict)]


def _identification_key(row: Dict[str, Any]) -> str:
    return str(row.get("identification_index") or "")


def _has_strong_version_source(evidence: Sequence[Dict[str, Any]]) -> bool:
    return any(
        item.get("source_type") in STRONG_VERSION_SOURCES and not _unknown_version(item.get("version"))
        for item in evidence
    )


def _all_paths_match(evidence: Sequence[Dict[str, Any]], markers: Sequence[str]) -> bool:
    paths = [str(item.get("file_path") or "").casefold() for item in evidence]
    return bool(paths) and all(any(marker in path for marker in markers) for path in paths)


def _all_version_evidence_is_abi_tag(component: str, evidence: Sequence[Dict[str, Any]]) -> bool:
    pattern = VERSION_ABI_TAG_PATTERNS.get(component)
    if pattern is None:
        return False
    version_bearing = [item for item in evidence if not _unknown_version(item.get("version"))]
    if not version_bearing:
        return False
    for item in version_bearing:
        matched_text = str(item.get("matched_text") or "")
        if not pattern.fullmatch(matched_text):
            return False
        if item.get("source_type") == "package_metadata":
            return False
    return True


def _malformed_version_token(version: Any) -> bool:
    text = str(version or "").strip()
    if _unknown_version(text):
        return False
    lowered = text.casefold()
    if any(marker in lowered for marker in MALFORMED_VERSION_MARKERS):
        return True
    if HOSTNAME_LIKE_VERSION_RE.fullmatch(text):
        return True
    if any(token in lowered for token in ("://", "www.", ".com", ".org", ".net", ".gov")):
        return True
    return False


def _soname_version_conflict(component: str, version: str, evidence: Sequence[Dict[str, Any]]) -> bool:
    if _unknown_version(version):
        return False
    if any(item.get("source_type") == "package_metadata" for item in evidence):
        return False
    pattern = SONAME_VERSION_PATTERNS.get(component)
    if pattern is None:
        return False
    soname_versions = _soname_versions(pattern, evidence)
    if not soname_versions:
        return False
    claimed = _numeric_prefix(version)
    if not claimed:
        return False
    return not any(_version_prefix_compatible(claimed, soname) for soname in soname_versions)


def _soname_versions(pattern: re.Pattern[str], evidence: Sequence[Dict[str, Any]]) -> List[str]:
    versions: List[str] = []
    seen = set()
    for item in evidence:
        for field in ("file_path", "matched_text"):
            text = str(item.get(field) or "")
            for match in pattern.finditer(text):
                version = match.group(1)
                if version not in seen:
                    seen.add(version)
                    versions.append(version)
    return versions


def _numeric_prefix(version: str) -> str:
    match = re.match(r"^(\d+(?:\.\d+)*)", str(version or ""))
    return match.group(1) if match else ""


def _version_prefix_compatible(claimed: str, soname: str) -> bool:
    claimed_parts = claimed.split(".")
    soname_parts = soname.split(".")
    limit = min(len(claimed_parts), len(soname_parts))
    return claimed_parts[:limit] == soname_parts[:limit]


def _purl_without_version(value: Any) -> str:
    text = str(value or "")
    if "@" not in text:
        return text
    base, version = text.rsplit("@", 1)
    return base if identifier_version(version) else text


def _cpe_without_version(value: Any) -> str:
    text = str(value or "")
    if not text.startswith("cpe:2.3:"):
        return text
    parts = text.split(":")
    if len(parts) > 5:
        parts[5] = "*"
    return ":".join(parts)


def _metadata_with_filter(value: Any, decision: Dict[str, str]) -> str:
    metadata: Dict[str, Any] = {}
    if value:
        try:
            parsed = json.loads(str(value))
            if isinstance(parsed, dict):
                metadata = parsed
        except json.JSONDecodeError:
            metadata = {}
    metadata["precision_filter"] = {
        "action": decision["action"],
        "reason": decision["reason"],
        "rule": decision["rule"],
    }
    return json.dumps(metadata, sort_keys=True)


def _vendor_coverage(
    top1_rows: Sequence[Dict[str, Any]],
    unmatched_rows: Sequence[Dict[str, Any]],
    identification_rows: Sequence[Dict[str, Any]],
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
    top1_rows: Sequence[Dict[str, Any]],
    unmatched_rows: Sequence[Dict[str, Any]],
    identification_rows: Sequence[Dict[str, Any]],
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
    grouped: Dict[Tuple[str, str], Dict[str, Any]] = {}
    confidences: Dict[Tuple[str, str], List[float]] = defaultdict(list)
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


def _component_action_counts(rows: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
    counts = Counter((row["canonical_component"], row["action"], row["reason"]) for row in rows)
    return [
        {
            "canonical_component": component,
            "action": action,
            "reason": reason,
            "rows": count,
        }
        for (component, action, reason), count in sorted(counts.items())
    ]


def _copy_if_exists(source: Path, destination: Path) -> None:
    if source.exists():
        destination.write_text(source.read_text(encoding="utf-8"), encoding="utf-8")
    else:
        write_json(destination, {"entries": []})


def _unknown_version(version: Any) -> bool:
    if version is None:
        return True
    return str(version).strip().casefold() in {"", "unknown", "*", "-", "n/a", "none", "null"}


def _ratio(numerator: int, denominator: int) -> float:
    if denominator <= 0:
        return 0.0
    return round(numerator / denominator, 6)


def _markdown(summary: Dict[str, Any]) -> str:
    lines = [
        f"# {summary['name']}",
        "",
        f"- generated_at: `{summary['generated_at']}`",
        f"- normalized_run_dir: `{summary['normalized_run_dir']}`",
        f"- component_run_dir: `{summary['component_run_dir']}`",
        f"- input_top1_rows: {summary['input']['top1_rows']}",
        f"- output_top1_rows: {summary['output']['top1_rows']}",
        f"- output_versioned_top1_rows: {summary['output']['versioned_top1_rows']}",
        f"- output_unknown_version_top1_rows: {summary['output']['unknown_version_top1_rows']}",
        f"- actions: `{json.dumps(summary['actions'], sort_keys=True)}`",
        f"- reason_counts: `{json.dumps(summary['reason_counts'], sort_keys=True)}`",
        "",
        "## Outputs",
        "",
    ]
    for key, value in summary["outputs"].items():
        lines.append(f"- {key}: `{value}`")
    lines.append("")
    return "\n".join(lines)
