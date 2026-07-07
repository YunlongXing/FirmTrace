"""High-level propagation graph API."""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING, Dict, List, Optional

from firmtrace.propagation.builder import PropagationGraphBuilder
from firmtrace.propagation.export import export_neo4j_csv
from firmtrace.propagation.graph import PropagationGraph

if TYPE_CHECKING:
    from firmtrace.storage import FirmwareRepository


class PropagationGraphAPI:
    """Build, query, and export the FIRMTRACE propagation graph."""

    def __init__(self, repository: FirmwareRepository) -> None:
        self.repository = repository

    def build_graph(
        self,
        vendor: Optional[str] = None,
        product: Optional[str] = None,
        min_component_confidence: float = 0.0,
        min_mapping_confidence: float = 0.0,
        mapping_status: Optional[str] = None,
    ) -> PropagationGraph:
        return PropagationGraphBuilder(self.repository).build(
            vendor=vendor,
            product=product,
            min_component_confidence=min_component_confidence,
            min_mapping_confidence=min_mapping_confidence,
            mapping_status=mapping_status,
        )

    def vendors_using_component(self, component: str, **filters: object) -> List[dict]:
        return self.build_graph(**filters).vendors_using_component(component)

    def firmware_with_cve(self, vulnerability_id: str, **filters: object) -> List[dict]:
        return self.build_graph(**filters).firmware_with_cve(vulnerability_id)

    def vendor_reuse_count(self, component: str, **filters: object) -> int:
        return self.build_graph(**filters).vendor_reuse_count(component)

    def most_reused_vulnerable_components(self, limit: int = 10, **filters: object) -> List[dict]:
        return self.build_graph(**filters).most_reused_vulnerable_components(limit=limit)

    def export_neo4j(self, output_dir: Path, **filters: object) -> Dict[str, Path]:
        return export_neo4j_csv(self.build_graph(**filters), output_dir)
