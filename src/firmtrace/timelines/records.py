"""Timeline records for firmware evolution tracking."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional

from firmtrace.collection.records import utc_now_iso

EVENT_INTRODUCED = "introduced"
EVENT_UPDATED = "updated"
EVENT_REMOVED = "removed"


@dataclass(frozen=True)
class FirmwareReleaseNode:
    record_id: str
    vendor: str
    product: str
    model: str
    firmware_version: str
    release_date: Optional[str]
    collected_at: Optional[str]
    sort_index: int
    component_count: int = 0
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class ComponentPresence:
    record_id: str
    firmware_version: str
    release_date: Optional[str]
    canonical_id: str
    canonical_component: str
    component_version: str
    confidence: float
    normalized_id: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class ComponentTimelineEvent:
    event_type: str
    record_id: str
    firmware_version: str
    release_date: Optional[str]
    canonical_id: str
    canonical_component: str
    from_version: Optional[str] = None
    to_version: Optional[str] = None
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class ComponentLifecycle:
    canonical_id: str
    canonical_component: str
    first_seen: Optional[str]
    last_seen: Optional[str]
    introduced_record_id: str
    removed_record_id: Optional[str]
    removed_at: Optional[str]
    lifetime_days: Optional[int]
    versions: List[str]
    version_evolution: List[Dict[str, Any]]
    events: List[ComponentTimelineEvent]
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        data = asdict(self)
        data["events"] = [event.to_dict() for event in self.events]
        return data


@dataclass(frozen=True)
class FirmwareTimeline:
    vendor: str
    product: str
    model: Optional[str]
    releases: List[FirmwareReleaseNode]
    component_lifecycles: List[ComponentLifecycle]
    built_at: str = field(default_factory=utc_now_iso)
    metadata: Dict[str, Any] = field(default_factory=dict)

    @property
    def first_release_date(self) -> Optional[str]:
        return self.releases[0].release_date if self.releases else None

    @property
    def last_release_date(self) -> Optional[str]:
        return self.releases[-1].release_date if self.releases else None

    @property
    def release_count(self) -> int:
        return len(self.releases)

    @property
    def component_count(self) -> int:
        return len(self.component_lifecycles)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "vendor": self.vendor,
            "product": self.product,
            "model": self.model,
            "built_at": self.built_at,
            "first_release_date": self.first_release_date,
            "last_release_date": self.last_release_date,
            "release_count": self.release_count,
            "component_count": self.component_count,
            "releases": [release.to_dict() for release in self.releases],
            "component_lifecycles": [lifecycle.to_dict() for lifecycle in self.component_lifecycles],
            "metadata": self.metadata,
        }
