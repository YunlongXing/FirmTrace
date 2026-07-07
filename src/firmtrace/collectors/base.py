"""Base interfaces for firmware collector plugins."""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import List, Optional

from firmtrace.collection.http import HttpClient
from firmtrace.collection.records import CollectionBatch
from firmtrace.collectors.discovery import ProductSeed


class FirmwareCollectorPlugin(ABC):
    """Base class for vendor-specific firmware metadata collectors."""

    name: str
    vendor: str
    homepage: str
    default_seed_urls: List[str] = []

    @abstractmethod
    def collect(
        self,
        http_client: HttpClient,
        seed_urls: Optional[List[str]] = None,
        limit: Optional[int] = None,
    ) -> CollectionBatch:
        """Collect firmware metadata and provenance from seed URLs."""

    def discover_seed_urls(
        self,
        http_client: HttpClient,
        discovery_urls: Optional[List[str]] = None,
        query: Optional[str] = None,
        limit: Optional[int] = None,
    ) -> List[ProductSeed]:
        """Discover product/support pages suitable as collection seed URLs."""

        return []
