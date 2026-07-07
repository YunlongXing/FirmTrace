"""Records for vulnerability mapping."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional

from firmtrace.collection.records import utc_now_iso

VULNERABILITY_CONFIRMED = "CONFIRMED"
VULNERABILITY_POTENTIAL = "POTENTIAL"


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

    def to_dict(self) -> Dict[str, Any]:
        data = asdict(self)
        data["evidence"] = [item.to_dict() for item in self.evidence]
        return data
