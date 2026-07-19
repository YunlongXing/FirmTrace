"""Precision-oriented vulnerability mapping pipeline."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import replace
import re
from typing import Any, Dict, Iterable, List, Optional, Tuple

from firmtrace.vulnerabilities.clients import VulnerabilitySourceBundle
from firmtrace.vulnerabilities.records import (
    ADVISORY_ASSOCIATION_STATUSES,
    CONDITION_FALSE,
    CONDITION_TRUE,
    CONDITION_UNKNOWN,
    MAPPING_AMBIGUOUS,
    MAPPING_CONFIGURATION_RELATED,
    MAPPING_CONTEXT_COMPATIBLE,
    MAPPING_CONTEXT_INCOMPATIBLE,
    MAPPING_CONTEXT_UNKNOWN,
    MAPPING_VALIDATED_EXPOSURE,
    MAPPING_VALIDATED_NOT_AFFECTED,
    MAPPING_VERSION_RANGE_MATCH,
    VulnerabilityEvidence,
    VulnerabilityMapping,
)
from firmtrace.vulnerabilities.versioning import compare_versions, is_unknown_version, version_in_range


CONFIGURATION_RELATED_CVES = {"CVE-1999-0656"}

CONDITIONAL_ADVISORIES = {
    "CVE-2025-0725": {
        "component": "curl",
        "dependency_component": "zlib",
        "dependency_max_including": "1.2.0.3",
        "runtime_condition": "automatic_gzip_decompression_path",
        "runtime_detail": "CURLOPT_ACCEPT_ENCODING or equivalent automatic gzip decoding",
    }
}


class VulnerabilityMapper:
    """Map normalized components to vulnerabilities with conservative confidence."""

    def __init__(self, sources: Optional[VulnerabilitySourceBundle] = None) -> None:
        self.sources = sources or VulnerabilitySourceBundle.live()

    def map_component(self, component: Dict[str, Any]) -> List[VulnerabilityMapping]:
        version = component.get("raw_version") or component.get("version")
        if is_unknown_version(version):
            return []

        evidence_by_vuln: Dict[str, List[VulnerabilityEvidence]] = defaultdict(list)
        metadata_by_vuln: Dict[str, Dict[str, Any]] = defaultdict(dict)

        purl = component.get("purl")
        cpe = component.get("cpe")
        canonical_component = component.get("canonical_component") or component.get("component_name") or component.get("raw_name")
        canonical_id = component.get("canonical_id") or component.get("component_version_id") or canonical_component
        package_name = _package_name_from_purl(purl) or _package_name_from_cpe(cpe) or canonical_component

        if purl:
            for vuln in self.sources.osv.query(package_name=package_name, version=str(version), ecosystem=_osv_ecosystem(purl)):
                vulnerability_id = _primary_vulnerability_id(vuln.get("id"), vuln.get("aliases", []))
                evidence_by_vuln[vulnerability_id].append(
                    VulnerabilityEvidence(
                        source="OSV",
                        vulnerability_id=vulnerability_id,
                        match_method="osv_version_query",
                        confidence=0.95,
                        source_url=f"https://osv.dev/vulnerability/{vuln.get('id')}",
                        package_name=package_name,
                        version=str(version),
                        status=MAPPING_VERSION_RANGE_MATCH,
                        metadata={
                            "osv_id": vuln.get("id"),
                            "aliases": vuln.get("aliases", []),
                            "summary": vuln.get("summary"),
                        },
                    )
                )
                metadata_by_vuln[vulnerability_id].update(
                    {
                        "summary": vuln.get("summary"),
                        "details": vuln.get("details"),
                        "source_ids": [vuln.get("id")] + list(vuln.get("aliases", [])),
                    }
                )

        if cpe and _is_valid_cpe23(cpe):
            for item in self.sources.nvd.query_cpe(cpe):
                cve = item.get("cve", {})
                cve_id = cve.get("id")
                if not cve_id:
                    continue
                match_method, status, match_confidence, matched_range, unresolved = _nvd_match(cpe, str(version), item)
                if cve_id in CONFIGURATION_RELATED_CVES:
                    match_method = f"{match_method}+configuration_related"
                    status = MAPPING_CONFIGURATION_RELATED
                    match_confidence = min(match_confidence, 0.55)
                evidence_by_vuln[cve_id].append(
                    VulnerabilityEvidence(
                        source="NVD",
                        vulnerability_id=cve_id,
                        match_method=match_method,
                        confidence=match_confidence,
                        source_url=f"https://nvd.nist.gov/vuln/detail/{cve_id}",
                        package_name=package_name,
                        version=str(version),
                        affected_range=matched_range,
                        status=status,
                        metadata={
                            "published": cve.get("published"),
                            "lastModified": cve.get("lastModified"),
                            "severity": _nvd_severity(cve),
                            "unresolved_conditions": unresolved,
                        },
                    )
                )
                metadata_by_vuln[cve_id].update(
                    {
                        "published_at": cve.get("published"),
                        "severity": _nvd_severity(cve),
                        "nvd_descriptions": cve.get("descriptions", []),
                        "source_last_modified": cve.get("lastModified"),
                    }
                )

        cve_ids = [vuln_id for vuln_id in evidence_by_vuln if vuln_id.startswith("CVE-")]
        epss = self.sources.epss.lookup(cve_ids)
        kev = self.sources.kev.lookup(cve_ids)

        for cve_id, row in epss.items():
            evidence_by_vuln[cve_id].append(
                VulnerabilityEvidence(
                    source="EPSS",
                    vulnerability_id=cve_id,
                    match_method="epss_cve_enrichment",
                    confidence=1.0,
                    source_url="https://api.first.org/data/v1/epss",
                    status="ENRICHMENT",
                    metadata=row,
                )
            )
        for cve_id, row in kev.items():
            evidence_by_vuln[cve_id].append(
                VulnerabilityEvidence(
                    source="KEV",
                    vulnerability_id=cve_id,
                    match_method="kev_cve_enrichment",
                    confidence=1.0,
                    source_url="https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
                    status="ENRICHMENT",
                    metadata=row,
                )
            )

        mappings = []
        for vulnerability_id, evidence in evidence_by_vuln.items():
            affectedness_evidence = [
                item
                for item in evidence
                if item.status
                in {
                    MAPPING_VERSION_RANGE_MATCH,
                    MAPPING_CONTEXT_UNKNOWN,
                    MAPPING_CONTEXT_INCOMPATIBLE,
                    MAPPING_CONTEXT_COMPATIBLE,
                    MAPPING_VALIDATED_EXPOSURE,
                    MAPPING_VALIDATED_NOT_AFFECTED,
                    MAPPING_AMBIGUOUS,
                    MAPPING_CONFIGURATION_RELATED,
                }
            ]
            if not affectedness_evidence:
                continue
            mapping_status = _strongest_mapping_status(item.status for item in affectedness_evidence)
            epss_row = epss.get(vulnerability_id)
            kev_row = kev.get(vulnerability_id)
            unresolved_conditions = _unresolved_conditions(affectedness_evidence)
            mapping_source, snapshot, last_modified = _mapping_source_metadata(vulnerability_id, affectedness_evidence, metadata_by_vuln)
            confidence = _mapping_confidence(
                component_confidence=float(component.get("confidence", 1.0) or 1.0),
                evidence=affectedness_evidence,
                mapping_status=mapping_status,
                has_kev=bool(kev_row),
                epss_percentile=_float_or_none(epss_row.get("percentile")) if epss_row else None,
            )
            mappings.append(
                VulnerabilityMapping(
                    normalized_id=component.get("normalized_id"),
                    identification_id=component.get("identification_id"),
                    record_id=component.get("record_id"),
                    extraction_id=component.get("extraction_id"),
                    canonical_component=canonical_component,
                    canonical_id=canonical_id,
                    version=str(version),
                    purl=purl,
                    cpe=cpe,
                    component_confidence=float(component.get("confidence", 1.0) or 1.0),
                    vulnerability_id=vulnerability_id,
                    mapping_status=mapping_status,
                    match_method="+".join(sorted({item.match_method for item in affectedness_evidence})),
                    confidence=confidence,
                    evidence=evidence,
                    epss_score=_float_or_none(epss_row.get("epss")) if epss_row else None,
                    epss_percentile=_float_or_none(epss_row.get("percentile")) if epss_row else None,
                    kev=bool(kev_row),
                    severity=metadata_by_vuln[vulnerability_id].get("severity"),
                    published_at=metadata_by_vuln[vulnerability_id].get("published_at"),
                    metadata=metadata_by_vuln[vulnerability_id],
                    version_match=mapping_status in ADVISORY_ASSOCIATION_STATUSES
                    or mapping_status == MAPPING_CONFIGURATION_RELATED,
                    dependency_conditions={},
                    build_conditions={},
                    runtime_conditions={},
                    platform_conditions={},
                    backport_status="unknown",
                    mapping_source=mapping_source,
                    mapping_source_snapshot=snapshot,
                    mapping_source_last_modified=last_modified,
                    mapping_reason=_mapping_reason(mapping_status, affectedness_evidence),
                    unresolved_conditions=unresolved_conditions,
                )
            )
        return sorted(
            (_apply_single_component_advisory_defaults(mapping) for mapping in mappings),
            key=lambda item: (-item.confidence, item.vulnerability_id),
        )

    def map_components(self, components: Iterable[Dict[str, Any]]) -> List[VulnerabilityMapping]:
        component_rows = list(components)
        components_by_record: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
        for component in component_rows:
            record_id = str(component.get("record_id") or "")
            if record_id:
                components_by_record[record_id].append(component)
        mappings: List[VulnerabilityMapping] = []
        for component in component_rows:
            mappings.extend(self.map_component(component))
        return [
            _apply_record_context(mapping, components_by_record.get(str(mapping.record_id or ""), []))
            for mapping in mappings
        ]


def _package_name_from_purl(purl: Optional[str]) -> Optional[str]:
    if not purl or "/" not in purl:
        return None
    value = purl.split("/", 1)[1]
    value = value.split("@", 1)[0]
    return value or None


def _osv_ecosystem(purl: str) -> str:
    if purl.startswith("pkg:deb/"):
        return "Debian"
    if purl.startswith("pkg:apk/"):
        return "Alpine"
    if purl.startswith("pkg:pypi/"):
        return "PyPI"
    if purl.startswith("pkg:npm/"):
        return "npm"
    return "OSS-Fuzz"


def _package_name_from_cpe(cpe: Optional[str]) -> Optional[str]:
    if not cpe:
        return None
    parts = cpe.split(":")
    if len(parts) >= 6:
        return parts[5].replace("\\", "")
    return None


def _is_valid_cpe23(cpe: str) -> bool:
    parts = cpe.split(":")
    return len(parts) == 13 and parts[0] == "cpe" and parts[1] == "2.3"


def _primary_vulnerability_id(osv_id: Optional[str], aliases: Iterable[str]) -> str:
    for alias in aliases:
        if str(alias).startswith("CVE-"):
            return str(alias)
    return str(osv_id)


def _nvd_match(cpe: str, version: str, item: Dict[str, Any]) -> Tuple[str, str, float, Optional[str], List[str]]:
    for cpe_match, context in _iter_nvd_cpe_matches(item):
        if not cpe_match.get("vulnerable", True):
            continue
        criteria = cpe_match.get("criteria") or cpe_match.get("cpe23Uri")
        if not criteria:
            continue
        unresolved = _nvd_unresolved_conditions(context)
        if criteria == cpe:
            status = MAPPING_CONTEXT_UNKNOWN if unresolved else MAPPING_VERSION_RANGE_MATCH
            confidence = 0.93
            if _has_vendor_suffix(version):
                status = MAPPING_AMBIGUOUS
                confidence = 0.68
                unresolved.append("vendor_suffix_or_backport")
            return "nvd_cpe_exact", status, confidence, criteria, unresolved
        if _same_cpe_product(criteria, cpe):
            criteria_version = _cpe_version(criteria)
            if criteria_version == version:
                status = MAPPING_CONTEXT_UNKNOWN if unresolved else MAPPING_VERSION_RANGE_MATCH
                return "nvd_cpe_exact", status, 0.93, criteria, unresolved
            if criteria_version in {"*", "-"} and version_in_range(
                version,
                start_including=cpe_match.get("versionStartIncluding"),
                start_excluding=cpe_match.get("versionStartExcluding"),
                end_including=cpe_match.get("versionEndIncluding"),
                end_excluding=cpe_match.get("versionEndExcluding"),
            ):
                status = MAPPING_VERSION_RANGE_MATCH
                confidence = 0.90
                method = "nvd_cpe_range"
                if unresolved:
                    status = MAPPING_CONTEXT_UNKNOWN
                if _is_open_start_range(cpe_match):
                    status = MAPPING_AMBIGUOUS
                    confidence = 0.66
                    method = "nvd_cpe_open_range"
                    unresolved.append("open_ended_start_range")
                if _has_vendor_suffix(version):
                    status = MAPPING_AMBIGUOUS
                    confidence = min(confidence, 0.66)
                    unresolved.append("vendor_suffix_or_backport")
                return method, status, confidence, _range_text(cpe_match), unresolved
    return "nvd_cpe_query_ambiguous", MAPPING_AMBIGUOUS, 0.62, None, []


def _iter_nvd_cpe_matches(item: Dict[str, Any]) -> Iterable[Tuple[Dict[str, Any], Dict[str, Any]]]:
    for configuration in item.get("cve", {}).get("configurations", []) + item.get("configurations", []):
        for node in configuration.get("nodes", []):
            node_context = {
                "operator": str(node.get("operator") or "OR").upper(),
                "has_children": bool(node.get("children")),
                "vulnerable_match_count": _vulnerable_match_count(node.get("cpeMatch", [])),
                "negate": bool(node.get("negate")),
            }
            for cpe_match in node.get("cpeMatch", []):
                yield cpe_match, node_context
            for child in node.get("children", []):
                child_context = {
                    "operator": str(child.get("operator") or node_context["operator"] or "OR").upper(),
                    "parent_operator": node_context["operator"],
                    "has_children": False,
                    "vulnerable_match_count": _vulnerable_match_count(child.get("cpeMatch", [])),
                    "negate": bool(child.get("negate")) or node_context["negate"],
                }
                for cpe_match in child.get("cpeMatch", []):
                    yield cpe_match, child_context


def _same_cpe_product(left: str, right: str) -> bool:
    left_parts = left.split(":")
    right_parts = right.split(":")
    return len(left_parts) >= 6 and len(right_parts) >= 6 and left_parts[:5] == right_parts[:5]


def _cpe_version(cpe: str) -> Optional[str]:
    parts = cpe.split(":")
    return parts[5] if len(parts) > 5 else None


def _range_text(cpe_match: Dict[str, Any]) -> str:
    parts = []
    for key in ("versionStartIncluding", "versionStartExcluding", "versionEndIncluding", "versionEndExcluding"):
        if cpe_match.get(key):
            parts.append(f"{key}={cpe_match[key]}")
    return ";".join(parts)


def _is_open_start_range(cpe_match: Dict[str, Any]) -> bool:
    has_start = bool(cpe_match.get("versionStartIncluding") or cpe_match.get("versionStartExcluding"))
    has_end = bool(cpe_match.get("versionEndIncluding") or cpe_match.get("versionEndExcluding"))
    return has_start and not has_end


def _has_vendor_suffix(version: str) -> bool:
    value = str(version or "")
    return bool(re.search(r"(?:[-_+~][A-Za-z][A-Za-z0-9._-]*)$", value))


def _vulnerable_match_count(matches: Iterable[Dict[str, Any]]) -> int:
    return sum(1 for match in matches if match.get("vulnerable", True))


def _nvd_unresolved_conditions(context: Dict[str, Any]) -> List[str]:
    unresolved: List[str] = []
    if context.get("operator") == "AND" or context.get("parent_operator") == "AND":
        unresolved.append("nvd_conjunctive_configuration")
    if int(context.get("vulnerable_match_count") or 0) > 1:
        unresolved.append("multiple_vulnerable_cpe_conditions")
    if context.get("has_children"):
        unresolved.append("nvd_child_configuration")
    if context.get("negate"):
        unresolved.append("nvd_negated_configuration")
    return unresolved


def _nvd_severity(cve: Dict[str, Any]) -> Optional[str]:
    metrics = cve.get("metrics", {})
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        if key in metrics and metrics[key]:
            return metrics[key][0].get("cvssData", {}).get("baseSeverity") or metrics[key][0].get("baseSeverity")
    return None


def _mapping_confidence(
    component_confidence: float,
    evidence: List[VulnerabilityEvidence],
    mapping_status: str,
    has_kev: bool,
    epss_percentile: Optional[float],
) -> float:
    miss_probability = 1.0
    for item in evidence:
        miss_probability *= 1.0 - max(0.0, min(1.0, item.confidence))
    affectedness = 1.0 - miss_probability
    confidence = component_confidence * affectedness
    if mapping_status in {MAPPING_AMBIGUOUS, MAPPING_CONTEXT_UNKNOWN}:
        confidence = min(confidence, 0.72)
    if mapping_status in {MAPPING_CONTEXT_INCOMPATIBLE, MAPPING_VALIDATED_NOT_AFFECTED}:
        confidence = min(confidence, 0.60)
    if mapping_status == MAPPING_CONFIGURATION_RELATED:
        confidence = min(confidence, 0.55)
    if has_kev:
        confidence += 0.02
    if epss_percentile is not None and epss_percentile >= 0.90:
        confidence += 0.01
    return round(max(0.0, min(0.995, confidence)), 4)


def _strongest_mapping_status(statuses: Iterable[Optional[str]]) -> str:
    order = {
        MAPPING_VALIDATED_EXPOSURE: 7,
        MAPPING_CONTEXT_COMPATIBLE: 6,
        MAPPING_VERSION_RANGE_MATCH: 5,
        MAPPING_CONTEXT_UNKNOWN: 4,
        MAPPING_CONTEXT_INCOMPATIBLE: 3,
        MAPPING_VALIDATED_NOT_AFFECTED: 2,
        MAPPING_CONFIGURATION_RELATED: 1,
        MAPPING_AMBIGUOUS: 0,
    }
    best = MAPPING_AMBIGUOUS
    best_rank = 0
    for status in statuses:
        value = str(status or "").upper()
        rank = order.get(value, 0)
        if rank > best_rank:
            best = value
            best_rank = rank
    return best


def _unresolved_conditions(evidence: Iterable[VulnerabilityEvidence]) -> List[str]:
    output: List[str] = []
    seen = set()
    for item in evidence:
        for condition in item.metadata.get("unresolved_conditions", []) if item.metadata else []:
            text = str(condition or "")
            if text and text not in seen:
                seen.add(text)
                output.append(text)
    return output


def _mapping_source_metadata(
    vulnerability_id: str,
    evidence: Iterable[VulnerabilityEvidence],
    metadata_by_vuln: Dict[str, Dict[str, Any]],
) -> Tuple[str, Optional[str], Optional[str]]:
    sources = sorted({item.source for item in evidence if item.source not in {"EPSS", "KEV"}})
    source = "+".join(sources) or "unknown"
    snapshot = None
    last_modified = metadata_by_vuln[vulnerability_id].get("source_last_modified")
    return source, snapshot, last_modified


def _mapping_reason(status: str, evidence: Iterable[VulnerabilityEvidence]) -> str:
    methods = "+".join(sorted({item.match_method for item in evidence}))
    if status == MAPPING_CONFIGURATION_RELATED:
        return f"configuration-related CVE excluded from component-version vulnerability claims via {methods}"
    if status == MAPPING_CONTEXT_UNKNOWN:
        return f"component identity and version match advisory range, but required context remains unknown via {methods}"
    if status == MAPPING_CONTEXT_INCOMPATIBLE:
        return f"component identity and version match advisory range, but at least one required advisory condition is false via {methods}"
    if status == MAPPING_VALIDATED_NOT_AFFECTED:
        return f"manual or source evidence indicates the observed component is not affected via {methods}"
    if status == MAPPING_AMBIGUOUS:
        return f"advisory association remains ambiguous via {methods}"
    if status == MAPPING_CONTEXT_COMPATIBLE:
        return f"version range and statically checkable advisory context matched via {methods}"
    if status == MAPPING_VALIDATED_EXPOSURE:
        return f"validated exposure evidence matched via {methods}"
    return f"component identity and version match advisory range via {methods}"


def _apply_single_component_advisory_defaults(mapping: VulnerabilityMapping) -> VulnerabilityMapping:
    advisory = CONDITIONAL_ADVISORIES.get(mapping.vulnerability_id)
    if not advisory:
        return mapping
    if mapping.canonical_component.casefold() != advisory["component"]:
        return mapping
    dependency_conditions = dict(mapping.dependency_conditions)
    runtime_conditions = dict(mapping.runtime_conditions)
    unresolved = list(mapping.unresolved_conditions)
    dependency_conditions.setdefault(
        advisory["dependency_component"],
        {
            "required": f"<= {advisory['dependency_max_including']}",
            "observed": "unknown",
            "status": CONDITION_UNKNOWN,
        },
    )
    runtime_conditions.setdefault(
        advisory["runtime_condition"],
        {
            "required": advisory["runtime_detail"],
            "observed": "unknown",
            "status": CONDITION_UNKNOWN,
        },
    )
    for condition in ("dependency_component_unresolved", "runtime_condition_unresolved"):
        if condition not in unresolved:
            unresolved.append(condition)
    return replace(
        mapping,
        dependency_conditions=dependency_conditions,
        runtime_conditions=runtime_conditions,
        mapping_status=MAPPING_CONTEXT_UNKNOWN
        if mapping.mapping_status in ADVISORY_ASSOCIATION_STATUSES
        else mapping.mapping_status,
        mapping_reason="curl version matches advisory range, but dependency/runtime context is not fully validated",
        unresolved_conditions=unresolved,
    )


def _apply_record_context(
    mapping: VulnerabilityMapping,
    record_components: Iterable[Dict[str, Any]],
) -> VulnerabilityMapping:
    advisory = CONDITIONAL_ADVISORIES.get(mapping.vulnerability_id)
    if not advisory or mapping.canonical_component.casefold() != advisory["component"]:
        return mapping
    zlib_versions = [
        str(row.get("raw_version") or row.get("version") or "")
        for row in record_components
        if str(row.get("canonical_component") or row.get("component_name") or row.get("raw_name") or "").casefold()
        == advisory["dependency_component"]
    ]
    dependency_conditions = dict(mapping.dependency_conditions)
    unresolved = [item for item in mapping.unresolved_conditions if item != "dependency_component_unresolved"]
    dependency_status = CONDITION_UNKNOWN
    observed = ""
    if zlib_versions:
        observed = ",".join(sorted(set(zlib_versions)))
        known_versions = [version for version in zlib_versions if not is_unknown_version(version)]
        if not known_versions:
            dependency_status = CONDITION_UNKNOWN
        elif any(compare_versions(version, advisory["dependency_max_including"]) <= 0 for version in known_versions):
            dependency_status = CONDITION_TRUE
        else:
            dependency_status = CONDITION_FALSE
    if dependency_status == CONDITION_UNKNOWN:
        unresolved.append("dependency_component_unresolved")
    dependency_conditions[advisory["dependency_component"]] = {
        "required": f"<= {advisory['dependency_max_including']}",
        "observed": observed or "missing",
        "status": dependency_status,
    }
    status = mapping.mapping_status
    confidence = mapping.confidence
    reason = mapping.mapping_reason
    if dependency_status == CONDITION_FALSE:
        status = MAPPING_CONTEXT_INCOMPATIBLE
        confidence = min(confidence, 0.72)
        reason = "curl version matches advisory range, but the observed zlib version does not satisfy the advisory condition"
    elif dependency_status == CONDITION_TRUE:
        reason = "curl and zlib versions satisfy statically checkable advisory conditions; runtime condition remains unresolved"
        if status in ADVISORY_ASSOCIATION_STATUSES:
            status = MAPPING_CONTEXT_UNKNOWN
    elif dependency_status == CONDITION_UNKNOWN and status in ADVISORY_ASSOCIATION_STATUSES:
        status = MAPPING_CONTEXT_UNKNOWN
    return replace(
        mapping,
        mapping_status=status,
        confidence=confidence,
        dependency_conditions=dependency_conditions,
        mapping_reason=reason,
        unresolved_conditions=sorted(set(unresolved)),
    )


def _float_or_none(value: Any) -> Optional[float]:
    if value is None:
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None
