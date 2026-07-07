"""Timeline API backed by the FIRMTRACE repository."""

from __future__ import annotations

from typing import List, Optional, Tuple

from firmtrace.storage import FirmwareRepository
from firmtrace.timelines.builder import FirmwareTimelineBuilder
from firmtrace.timelines.records import FirmwareTimeline


class TimelineAPI:
    """High-level API for building and reading firmware timelines."""

    def __init__(self, repository: FirmwareRepository) -> None:
        self.repository = repository
        self.builder = FirmwareTimelineBuilder()

    def build_product_timeline(
        self,
        vendor: str,
        product: str,
        model: Optional[str] = None,
        min_confidence: float = 0.0,
        store: bool = True,
    ) -> Tuple[Optional[str], FirmwareTimeline]:
        release_rows = self.repository.timeline_release_rows(vendor=vendor, product=product, model=model)
        component_rows = self.repository.timeline_component_rows(vendor=vendor, product=product, model=model)
        timeline = self.builder.build(
            vendor=vendor,
            product=product,
            model=model,
            release_rows=release_rows,
            component_rows=component_rows,
            min_confidence=min_confidence,
        )
        timeline_id = self.repository.store_firmware_timeline(timeline) if store else None
        return timeline_id, timeline

    def list_timelines(
        self,
        vendor: Optional[str] = None,
        product: Optional[str] = None,
        limit: int = 50,
    ) -> List[dict]:
        return self.repository.list_firmware_timelines(vendor=vendor, product=product, limit=limit)

    def get_timeline(self, timeline_id: str) -> dict:
        return self.repository.get_firmware_timeline(timeline_id)
