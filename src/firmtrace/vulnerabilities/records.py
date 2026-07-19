"""Records for vulnerability mapping."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Set

from firmtrace.collection.records import utc_now_iso

MAPPING_VERSION_RANGE_MATCH = "VERSION_RANGE_MATCH"
MAPPING_CONTEXT_UNKNOWN = "CONTEXT_UNKNOWN"
MAPPING_CONTEXT_INCOMPATIBLE = "CONTEXT_INCOMPATIBLE"
MAPPING_CONTEXT_COMPATIBLE = "CONTEXT_COMPATIBLE"
MAPPING_VALIDATED_EXPOSURE = "VALIDATED_EXPOSURE"
MAPPING_VALIDATED_NOT_AFFECTED = "VALIDATED_NOT_AFFECTED"
MAPPING_AMBIGUOUS = "AMBIGUOUS_IDENTITY"
MAPPING_SKIPPED = "SKIPPED"
MAPPING_CONFIGURATION_RELATED = "CONFIGURATION_RELATED"

CONDITION_TRUE = "TRUE"
CONDITION_FALSE = "FALSE"
CONDITION_UNKNOWN = "UNKNOWN"
CONDITION_NOT_APPLICABLE = "NOT_APPLICABLE"

ADVISORY_ASSOCIATION_STATUSES = {
    MAPPING_VERSION_RANGE_MATCH,
    MAPPING_CONTEXT_UNKNOWN,
    MAPPING_CONTEXT_COMPATIBLE,
    MAPPING_VALIDATED_EXPOSURE,
}
ALL_MAPPING_STATUSES = ADVISORY_ASSOCIATION_STATUSES | {
    MAPPING_CONTEXT_INCOMPATIBLE,
    MAPPING_VALIDATED_NOT_AFFECTED,
    MAPPING_AMBIGUOUS,
    MAPPING_SKIPPED,
    MAPPING_CONFIGURATION_RELATED,
}

LEGACY_VULNERABILITY_CONFIRMED = "CONFIRMED"
LEGACY_VULNERABILITY_POTENTIAL = "POTENTIAL"

# Backward-compatible aliases for callers that still import the old names. New
# mappings should use MAPPING_VERSION_RANGE_MATCH and MAPPING_AMBIGUOUS.
VULNERABILITY_CONFIRMED = MAPPING_VERSION_RANGE_MATCH
VULNERABILITY_POTENTIAL = MAPPING_AMBIGUOUS

LEGACY_STATUS_MAP = {
    LEGACY_VULNERABILITY_CONFIRMED: MAPPING_VERSION_RANGE_MATCH,
    LEGACY_VULNERABILITY_POTENTIAL: MAPPING_AMBIGUOUS,
    "AMBIGUOUS": MAPPING_AMBIGUOUS,
}


def normalize_mapping_status(status: Optional[str]) -> str:
    """Return the current advisory-association taxonomy for a mapping status."""

    value = str(status or "").strip().upper()
    return LEGACY_STATUS_MAP.get(value, value)


def mapping_status_set(statuses: Optional[Iterable[str]], *, default: str = MAPPING_VERSION_RANGE_MATCH) -> Set[str]:
    """Normalize a user-provided mapping-status filter.

    ``ALL`` includes version-range, context-compatible, validated, and ambiguous
    advisory associations. Configuration-related CVEs remain excluded unless
    requested explicitly because they are not component-version vulnerabilities.
    """

    if not statuses:
        return {normalize_mapping_status(default)}
    normalized = {str(status).strip().upper() for status in statuses}
    if "ALL" in normalized:
        return {
            MAPPING_VERSION_RANGE_MATCH,
            MAPPING_CONTEXT_UNKNOWN,
            MAPPING_CONTEXT_INCOMPATIBLE,
            MAPPING_CONTEXT_COMPATIBLE,
            MAPPING_VALIDATED_EXPOSURE,
            MAPPING_VALIDATED_NOT_AFFECTED,
            MAPPING_AMBIGUOUS,
        }
    output = {normalize_mapping_status(status) for status in normalized}
    unknown = output - ALL_MAPPING_STATUSES
    if unknown:
        raise ValueError(f"unknown mapping status: {sorted(unknown)}")
    return output


@dataclass(frozen=True)
class VulnerabilityEvidence:
    source: str
    vulnerability_id: str
    match_method: str
    confidence: float
    source_url: Optional[str] = None
    package_name: Optional[str] = None
    version: Optional[str] = None
    affected_range: Optional[str] = None
    status: Optional[str] = None
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class VulnerabilityMapping:
    canonical_component: str
    canonical_id: str
    version: str
    vulnerability_id: str
    mapping_status: str
    match_method: str
    confidence: float
    evidence: List[VulnerabilityEvidence]
    normalized_id: Optional[str] = None
    identification_id: Optional[str] = None
    record_id: Optional[str] = None
    extraction_id: Optional[str] = None
    purl: Optional[str] = None
    cpe: Optional[str] = None
    component_confidence: float = 1.0
    epss_score: Optional[float] = None
    epss_percentile: Optional[float] = None
    kev: bool = False
    severity: Optional[str] = None
    published_at: Optional[str] = None
    mapped_at: str = field(default_factory=utc_now_iso)
    metadata: Dict[str, Any] = field(default_factory=dict)
    version_match: Optional[bool] = None
    dependency_conditions: Dict[str, Any] = field(default_factory=dict)
    build_conditions: Dict[str, Any] = field(default_factory=dict)
    runtime_conditions: Dict[str, Any] = field(default_factory=dict)
    platform_conditions: Dict[str, Any] = field(default_factory=dict)
    backport_status: str = "unknown"
    mapping_source: Optional[str] = None
    mapping_source_snapshot: Optional[str] = None
    mapping_source_last_modified: Optional[str] = None
    mapping_reason: Optional[str] = None
    unresolved_conditions: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        data = asdict(self)
        data["evidence"] = [item.to_dict() for item in self.evidence]
        return data
