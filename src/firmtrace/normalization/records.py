"""Normalized component records."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional

from firmtrace.collection.records import utc_now_iso


@dataclass(frozen=True)
class NormalizedComponent:
    """A ranked normalization candidate for a raw component name/version."""

    raw_name: str
    raw_version: Optional[str]
    canonical_component: str
    canonical_id: str
    purl: Optional[str]
    cpe: Optional[str]
    aliases: List[str]
    confidence: float
    rank: int = 1
    match_type: str = "unknown"
    match_score: float = 0.0
    identification_id: Optional[str] = None
    record_id: Optional[str] = None
    extraction_id: Optional[str] = None
    normalized_at: str = field(default_factory=utc_now_iso)
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)
