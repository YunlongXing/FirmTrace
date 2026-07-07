"""Precision-oriented vulnerability mapping pipeline."""

from __future__ import annotations

from collections import defaultdict
from typing import Any, Dict, Iterable, List, Optional, Tuple

from firmtrace.vulnerabilities.clients import VulnerabilitySourceBundle
from firmtrace.vulnerabilities.records import (
    VULNERABILITY_CONFIRMED,
    VULNERABILITY_POTENTIAL,
    VulnerabilityEvidence,
    VulnerabilityMapping,
)
from firmtrace.vulnerabilities.versioning import is_unknown_version, version_in_range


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
                        status=VULNERABILITY_CONFIRMED,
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
                match_method, status, match_confidence, matched_range = _nvd_match(cpe, str(version), item)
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
                        },
                    )
                )
                metadata_by_vuln[cve_id].update(
                    {
                        "published_at": cve.get("published"),
                        "severity": _nvd_severity(cve),
                        "nvd_descriptions": cve.get("descriptions", []),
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
            affectedness_evidence = [item for item in evidence if item.status in {VULNERABILITY_CONFIRMED, VULNERABILITY_POTENTIAL}]
            if not affectedness_evidence:
                continue
            mapping_status = (
                VULNERABILITY_CONFIRMED
                if any(item.status == VULNERABILITY_CONFIRMED for item in affectedness_evidence)
                else VULNERABILITY_POTENTIAL
            )
            epss_row = epss.get(vulnerability_id)
            kev_row = kev.get(vulnerability_id)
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
                )
            )
        return sorted(mappings, key=lambda item: (-item.confidence, item.vulnerability_id))

    def map_components(self, components: Iterable[Dict[str, Any]]) -> List[VulnerabilityMapping]:
        mappings: List[VulnerabilityMapping] = []
        for component in components:
            mappings.extend(self.map_component(component))
        return mappings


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


def _nvd_match(cpe: str, version: str, item: Dict[str, Any]) -> Tuple[str, str, float, Optional[str]]:
    for cpe_match in _iter_nvd_cpe_matches(item):
        if not cpe_match.get("vulnerable", True):
            continue
        criteria = cpe_match.get("criteria") or cpe_match.get("cpe23Uri")
        if not criteria:
            continue
        if criteria == cpe:
            return "nvd_cpe_exact", VULNERABILITY_CONFIRMED, 0.93, criteria
        if _same_cpe_product(criteria, cpe):
            criteria_version = _cpe_version(criteria)
            if criteria_version == version:
                return "nvd_cpe_exact", VULNERABILITY_CONFIRMED, 0.93, criteria
            if criteria_version in {"*", "-"} and version_in_range(
                version,
                start_including=cpe_match.get("versionStartIncluding"),
                start_excluding=cpe_match.get("versionStartExcluding"),
                end_including=cpe_match.get("versionEndIncluding"),
                end_excluding=cpe_match.get("versionEndExcluding"),
            ):
                return "nvd_cpe_range", VULNERABILITY_CONFIRMED, 0.90, _range_text(cpe_match)
    return "nvd_cpe_query_potential", VULNERABILITY_POTENTIAL, 0.62, None


def _iter_nvd_cpe_matches(item: Dict[str, Any]) -> Iterable[Dict[str, Any]]:
    for configuration in item.get("cve", {}).get("configurations", []) + item.get("configurations", []):
        for node in configuration.get("nodes", []):
            for cpe_match in node.get("cpeMatch", []):
                yield cpe_match
            for child in node.get("children", []):
                for cpe_match in child.get("cpeMatch", []):
                    yield cpe_match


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
    if mapping_status == VULNERABILITY_POTENTIAL:
        confidence = min(confidence, 0.72)
    if has_kev:
        confidence += 0.02
    if epss_percentile is not None and epss_percentile >= 0.90:
        confidence += 0.01
    return round(max(0.0, min(0.995, confidence)), 4)


def _float_or_none(value: Any) -> Optional[float]:
    if value is None:
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None
