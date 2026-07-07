"""Build firmware timelines and component lifecycles."""

from __future__ import annotations

from collections import defaultdict
from datetime import date
from typing import Any, Dict, Iterable, List, Optional, Tuple

from firmtrace.timelines.records import (
    EVENT_INTRODUCED,
    EVENT_REMOVED,
    EVENT_UPDATED,
    ComponentLifecycle,
    ComponentPresence,
    ComponentTimelineEvent,
    FirmwareReleaseNode,
    FirmwareTimeline,
)


class FirmwareTimelineBuilder:
    """Construct per-product firmware timelines from release/component rows."""

    def build(
        self,
        vendor: str,
        product: str,
        model: Optional[str],
        release_rows: Iterable[Dict[str, Any]],
        component_rows: Iterable[Dict[str, Any]],
        min_confidence: float = 0.0,
    ) -> FirmwareTimeline:
        releases = self._release_nodes(release_rows)
        components_by_record = self._components_by_record(component_rows, min_confidence)
        releases = [
            FirmwareReleaseNode(
                record_id=release.record_id,
                vendor=release.vendor,
                product=release.product,
                model=release.model,
                firmware_version=release.firmware_version,
                release_date=release.release_date,
                collected_at=release.collected_at,
                sort_index=release.sort_index,
                component_count=len(components_by_record.get(release.record_id, [])),
                metadata=release.metadata,
            )
            for release in releases
        ]
        lifecycles = self._component_lifecycles(releases, components_by_record)
        return FirmwareTimeline(
            vendor=vendor,
            product=product,
            model=model,
            releases=releases,
            component_lifecycles=lifecycles,
            metadata={
                "min_confidence": min_confidence,
                "component_source": "normalized_components",
            },
        )

    def _release_nodes(self, release_rows: Iterable[Dict[str, Any]]) -> List[FirmwareReleaseNode]:
        rows = sorted(release_rows, key=_release_sort_key)
        return [
            FirmwareReleaseNode(
                record_id=row["record_id"],
                vendor=row["vendor"],
                product=row["product"],
                model=row.get("model") or "",
                firmware_version=row.get("firmware_version") or "unknown",
                release_date=row.get("release_date"),
                collected_at=row.get("collected_at"),
                sort_index=index,
                metadata={
                    "download_url": row.get("download_url"),
                    "sha256": row.get("sha256"),
                    "date_source": row.get("date_source"),
                    "date_confidence": row.get("date_confidence"),
                    "date_evidence": row.get("date_evidence"),
                },
            )
            for index, row in enumerate(rows)
        ]

    def _components_by_record(
        self,
        component_rows: Iterable[Dict[str, Any]],
        min_confidence: float,
    ) -> Dict[str, List[ComponentPresence]]:
        best_by_record_component: Dict[Tuple[str, str], Dict[str, Any]] = {}
        for row in component_rows:
            if float(row.get("confidence", 0.0)) < min_confidence:
                continue
            if int(row.get("rank", 1)) != 1:
                continue
            record_id = row.get("record_id")
            canonical_id = row.get("canonical_id")
            if not record_id or not canonical_id:
                continue
            key = (record_id, canonical_id)
            previous = best_by_record_component.get(key)
            if previous is None or float(row.get("confidence", 0.0)) > float(previous.get("confidence", 0.0)):
                best_by_record_component[key] = row

        result: Dict[str, List[ComponentPresence]] = defaultdict(list)
        for (record_id, _canonical_id), row in best_by_record_component.items():
            result[record_id].append(
                ComponentPresence(
                    record_id=record_id,
                    firmware_version=row.get("firmware_version") or "",
                    release_date=row.get("release_date"),
                    canonical_id=row["canonical_id"],
                    canonical_component=row["canonical_component"],
                    component_version=row.get("raw_version") or row.get("version") or "unknown",
                    confidence=float(row.get("confidence", 0.0)),
                    normalized_id=row.get("normalized_id"),
                )
            )
        return result

    def _component_lifecycles(
        self,
        releases: List[FirmwareReleaseNode],
        components_by_record: Dict[str, List[ComponentPresence]],
    ) -> List[ComponentLifecycle]:
        release_by_id = {release.record_id: release for release in releases}
        order_by_record = {release.record_id: index for index, release in enumerate(releases)}
        presence_by_component: Dict[str, List[ComponentPresence]] = defaultdict(list)
        name_by_component: Dict[str, str] = {}

        for record_id, components in components_by_record.items():
            release = release_by_id.get(record_id)
            if release is None:
                continue
            for component in components:
                presence = ComponentPresence(
                    record_id=component.record_id,
                    firmware_version=release.firmware_version,
                    release_date=release.release_date,
                    canonical_id=component.canonical_id,
                    canonical_component=component.canonical_component,
                    component_version=component.component_version,
                    confidence=component.confidence,
                    normalized_id=component.normalized_id,
                )
                presence_by_component[component.canonical_id].append(presence)
                name_by_component[component.canonical_id] = component.canonical_component

        lifecycles: List[ComponentLifecycle] = []
        for canonical_id, presences in sorted(presence_by_component.items()):
            presences = sorted(presences, key=lambda item: order_by_record[item.record_id])
            first = presences[0]
            last = presences[-1]
            last_index = order_by_record[last.record_id]
            removed_release = releases[last_index + 1] if last_index + 1 < len(releases) else None
            events = self._events_for_component(presences, releases)
            version_evolution = [
                {
                    "record_id": presence.record_id,
                    "firmware_version": presence.firmware_version,
                    "release_date": presence.release_date,
                    "component_version": presence.component_version,
                    "confidence": presence.confidence,
                    "normalized_id": presence.normalized_id,
                }
                for presence in presences
            ]
            versions = _unique([presence.component_version for presence in presences])
            lifecycles.append(
                ComponentLifecycle(
                    canonical_id=canonical_id,
                    canonical_component=name_by_component[canonical_id],
                    first_seen=first.release_date,
                    last_seen=last.release_date,
                    introduced_record_id=first.record_id,
                    removed_record_id=removed_release.record_id if removed_release else None,
                    removed_at=removed_release.release_date if removed_release else None,
                    lifetime_days=_days_between(first.release_date, last.release_date),
                    versions=versions,
                    version_evolution=version_evolution,
                    events=events,
                    metadata={
                        "release_observations": len(presences),
                        "version_count": len(versions),
                    },
                )
            )
        return sorted(lifecycles, key=lambda item: item.canonical_component.casefold())

    def _events_for_component(
        self,
        presences: List[ComponentPresence],
        releases: List[FirmwareReleaseNode],
    ) -> List[ComponentTimelineEvent]:
        presence_by_record = {presence.record_id: presence for presence in presences}
        events: List[ComponentTimelineEvent] = []
        active_presence: Optional[ComponentPresence] = None
        current_name = presences[0].canonical_component
        current_id = presences[0].canonical_id

        for release in releases:
            current = presence_by_record.get(release.record_id)
            if current is None:
                if active_presence is not None:
                    events.append(
                        ComponentTimelineEvent(
                            event_type=EVENT_REMOVED,
                            record_id=release.record_id,
                            firmware_version=release.firmware_version,
                            release_date=release.release_date,
                            canonical_id=current_id,
                            canonical_component=current_name,
                            from_version=active_presence.component_version,
                        )
                    )
                    active_presence = None
                continue
            if active_presence is None:
                events.append(
                    ComponentTimelineEvent(
                        event_type=EVENT_INTRODUCED,
                        record_id=current.record_id,
                        firmware_version=current.firmware_version,
                        release_date=current.release_date,
                        canonical_id=current.canonical_id,
                        canonical_component=current.canonical_component,
                        to_version=current.component_version,
                    )
                )
            elif current.component_version != active_presence.component_version:
                events.append(
                    ComponentTimelineEvent(
                        event_type=EVENT_UPDATED,
                        record_id=current.record_id,
                        firmware_version=current.firmware_version,
                        release_date=current.release_date,
                        canonical_id=current.canonical_id,
                        canonical_component=current.canonical_component,
                        from_version=active_presence.component_version,
                        to_version=current.component_version,
                    )
                )
            active_presence = current
        return events


def _release_sort_key(row: Dict[str, Any]) -> tuple:
    release_date = row.get("release_date") or "9999-12-31"
    collected_at = row.get("collected_at") or "9999-12-31T00:00:00"
    return release_date, collected_at, row.get("firmware_version") or "", row.get("record_id") or ""


def _days_between(first: Optional[str], last: Optional[str]) -> Optional[int]:
    if not first or not last:
        return None
    try:
        return (date.fromisoformat(last) - date.fromisoformat(first)).days
    except ValueError:
        return None


def _unique(values: Iterable[str]) -> List[str]:
    seen = set()
    result = []
    for value in values:
        if value in seen:
            continue
        seen.add(value)
        result.append(value)
    return result
