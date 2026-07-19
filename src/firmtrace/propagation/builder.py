"""Build the FIRMTRACE propagation graph from repository rows."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any, Dict, Iterable, Optional

import networkx as nx

from firmtrace.propagation.graph import (
    EDGE_MATCHES_ADVISORY,
    EDGE_CONTAINS,
    EDGE_PRODUCES,
    EDGE_REUSES,
    NODE_COMPONENT,
    NODE_COMPONENT_VERSION,
    NODE_CVE,
    NODE_FIRMWARE,
    NODE_PRODUCT,
    NODE_VENDOR,
    PropagationGraph,
    finalize_counts,
    increment_edge_count,
    merge_set,
)
from firmtrace.propagation.ids import (
    component_node_id,
    component_version_node_id,
    cve_node_id,
    firmware_node_id,
    product_node_id,
    vendor_node_id,
)

if TYPE_CHECKING:
    from firmtrace.storage import FirmwareRepository


class PropagationGraphBuilder:
    """Construct a NetworkX propagation graph from FIRMTRACE SQLite data."""

    def __init__(self, repository: Optional[FirmwareRepository] = None) -> None:
        self.repository = repository

    def build(
        self,
        vendor: Optional[str] = None,
        product: Optional[str] = None,
        min_component_confidence: float = 0.0,
        min_mapping_confidence: float = 0.0,
        mapping_status: Optional[str] = None,
    ) -> PropagationGraph:
        if self.repository is None:
            raise ValueError("repository is required for build(); use build_from_rows() for explicit rows")
        return self.build_from_rows(
            firmware_rows=self.repository.graph_firmware_rows(vendor=vendor, product=product),
            component_rows=self.repository.graph_component_rows(
                vendor=vendor,
                product=product,
                min_confidence=min_component_confidence,
            ),
            vulnerability_rows=self.repository.graph_vulnerability_rows(
                vendor=vendor,
                product=product,
                min_confidence=min_mapping_confidence,
                mapping_status=mapping_status,
            ),
        )

    def build_from_rows(
        self,
        firmware_rows: Iterable[Dict[str, Any]],
        component_rows: Iterable[Dict[str, Any]],
        vulnerability_rows: Iterable[Dict[str, Any]],
    ) -> PropagationGraph:
        graph = nx.DiGraph()
        firmware_index: Dict[str, Dict[str, Any]] = {}

        for row in firmware_rows:
            self._add_firmware_path(graph, row)
            firmware_index[row["record_id"]] = row

        for row in component_rows:
            if int(row.get("rank", 1)) != 1:
                continue
            if row.get("record_id") not in firmware_index:
                continue
            self._add_component_observation(graph, row, firmware_index[row["record_id"]])

        for row in vulnerability_rows:
            self._add_vulnerability_mapping(graph, row, firmware_index.get(row.get("record_id")))

        return PropagationGraph(finalize_counts(graph))

    def _add_firmware_path(self, graph: nx.DiGraph, row: Dict[str, Any]) -> None:
        vendor_id = vendor_node_id(row["vendor"])
        product_id = product_node_id(row["vendor"], row["product"], row.get("model"))
        firmware_id = firmware_node_id(row["record_id"])
        graph.add_node(
            vendor_id,
            node_type=NODE_VENDOR,
            vendor=row["vendor"],
        )
        graph.add_node(
            product_id,
            node_type=NODE_PRODUCT,
            vendor=row["vendor"],
            product=row["product"],
            model=row.get("model") or "",
            product_node_id=product_id,
        )
        graph.add_node(
            firmware_id,
            node_type=NODE_FIRMWARE,
            record_id=row["record_id"],
            vendor=row["vendor"],
            product=row["product"],
            model=row.get("model") or "",
            product_node_id=product_id,
            firmware_version=row.get("firmware_version") or "unknown",
            release_date=row.get("release_date"),
            collected_at=row.get("collected_at"),
            sha256=row.get("sha256"),
            download_url=row.get("download_url"),
        )
        increment_edge_count(graph, vendor_id, product_id, EDGE_PRODUCES)
        increment_edge_count(graph, product_id, firmware_id, EDGE_PRODUCES)

    def _add_component_observation(
        self,
        graph: nx.DiGraph,
        row: Dict[str, Any],
        firmware_row: Dict[str, Any],
    ) -> None:
        component_id = component_node_id(row["canonical_id"])
        version = row.get("raw_version") or row.get("version") or "unknown"
        component_version_id = component_version_node_id(row["canonical_id"], version)
        firmware_id = firmware_node_id(row["record_id"])
        vendor_id = vendor_node_id(firmware_row["vendor"])
        product_id = product_node_id(firmware_row["vendor"], firmware_row["product"], firmware_row.get("model"))

        if component_id not in graph:
            graph.add_node(
                component_id,
                node_type=NODE_COMPONENT,
                canonical_id=row["canonical_id"],
                canonical_component=row["canonical_component"],
                aliases=set(),
            )
        merge_set(graph.nodes[component_id], "aliases", [row.get("raw_name"), row["canonical_component"], *(row.get("aliases") or [])])
        graph.add_node(
            component_version_id,
            node_type=NODE_COMPONENT_VERSION,
            canonical_id=row["canonical_id"],
            canonical_component=row["canonical_component"],
            version=version,
            purl=row.get("purl"),
            cpe=row.get("cpe"),
        )

        increment_edge_count(
            graph,
            firmware_id,
            component_version_id,
            EDGE_CONTAINS,
            confidence=row.get("confidence", 0.0),
            normalized_ids_set=[row.get("normalized_id")],
            raw_names_set=[row.get("raw_name")],
        )
        increment_edge_count(
            graph,
            component_version_id,
            component_id,
            EDGE_REUSES,
            component_versions_set=[version],
        )
        increment_edge_count(
            graph,
            vendor_id,
            component_id,
            EDGE_REUSES,
            product_ids_set=[product_id],
            firmware_ids_set=[firmware_row["record_id"]],
            component_versions_set=[version],
        )
        increment_edge_count(
            graph,
            product_id,
            component_id,
            EDGE_REUSES,
            firmware_ids_set=[firmware_row["record_id"]],
            component_versions_set=[version],
        )

    def _add_vulnerability_mapping(
        self,
        graph: nx.DiGraph,
        row: Dict[str, Any],
        firmware_row: Optional[Dict[str, Any]],
    ) -> None:
        version = row.get("version") or row.get("raw_version") or "unknown"
        component_id = component_node_id(row["canonical_id"])
        component_version_id = component_version_node_id(row["canonical_id"], version)
        vulnerability_id = row["vulnerability_id"].upper()
        cve_id = cve_node_id(vulnerability_id)

        if component_id not in graph:
            graph.add_node(
                component_id,
                node_type=NODE_COMPONENT,
                canonical_id=row["canonical_id"],
                canonical_component=row["canonical_component"],
                aliases=set(),
            )
        if component_version_id not in graph:
            graph.add_node(
                component_version_id,
                node_type=NODE_COMPONENT_VERSION,
                canonical_id=row["canonical_id"],
                canonical_component=row["canonical_component"],
                version=version,
                purl=row.get("purl"),
                cpe=row.get("cpe"),
            )
            increment_edge_count(graph, component_version_id, component_id, EDGE_REUSES, component_versions_set=[version])
        graph.add_node(
            cve_id,
            node_type=NODE_CVE,
            vulnerability_id=vulnerability_id,
            severity=row.get("severity"),
            published_at=row.get("published_at"),
            epss_score=row.get("epss_score"),
            epss_percentile=row.get("epss_percentile"),
            kev=bool(row.get("kev")),
        )
        increment_edge_count(
            graph,
            component_version_id,
            cve_id,
            EDGE_MATCHES_ADVISORY,
            confidence=row.get("confidence", 0.0),
            mapping_ids_set=[row.get("mapping_id")],
            mapping_statuses_set=[row.get("mapping_status")],
            match_methods_set=[row.get("match_method")],
            vulnerability_ids_set=[vulnerability_id],
        )

        record_id = row.get("record_id")
        if firmware_row is None or not record_id:
            return
        firmware_id = firmware_node_id(record_id)
        increment_edge_count(
            graph,
            firmware_id,
            cve_id,
            EDGE_MATCHES_ADVISORY,
            confidence=row.get("confidence", 0.0),
            components_set=[row["canonical_component"]],
            component_versions_set=[version],
            mapping_ids_set=[row.get("mapping_id")],
            mapping_statuses_set=[row.get("mapping_status")],
            vulnerability_ids_set=[vulnerability_id],
        )
