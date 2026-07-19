"""NetworkX graph wrapper and query helpers."""

from __future__ import annotations

from collections import Counter
from typing import Any, Dict, Iterable, List

import networkx as nx

from firmtrace.propagation.ids import cve_node_id

NODE_VENDOR = "Vendor"
NODE_PRODUCT = "Product"
NODE_FIRMWARE = "Firmware"
NODE_COMPONENT = "Component"
NODE_COMPONENT_VERSION = "ComponentVersion"
NODE_CVE = "CVE"

EDGE_PRODUCES = "produces"
EDGE_CONTAINS = "contains"
EDGE_REUSES = "reuses"
EDGE_MATCHES_ADVISORY = "matches_advisory"
EDGE_ASSOCIATED_WITH = "associated_with"
EDGE_AFFECTED_BY = EDGE_MATCHES_ADVISORY


class PropagationGraph:
    """Thin query layer over the NetworkX propagation graph."""

    def __init__(self, graph: nx.DiGraph) -> None:
        self.graph = graph

    def stats(self) -> Dict[str, Any]:
        node_types = Counter(data.get("node_type", "Unknown") for _, data in self.graph.nodes(data=True))
        edge_types = Counter(data.get("edge_type", "unknown") for _, _, data in self.graph.edges(data=True))
        return {
            "nodes": self.graph.number_of_nodes(),
            "edges": self.graph.number_of_edges(),
            "node_types": dict(sorted(node_types.items())),
            "edge_types": dict(sorted(edge_types.items())),
        }

    def vendors_using_component(self, component: str) -> List[Dict[str, Any]]:
        vendors: Dict[str, Dict[str, Any]] = {}
        for component_id in self._component_node_ids(component):
            for predecessor in self.graph.predecessors(component_id):
                edge = self.graph.get_edge_data(predecessor, component_id, default={})
                node = self.graph.nodes[predecessor]
                if node.get("node_type") != NODE_VENDOR or edge.get("edge_type") != EDGE_REUSES:
                    continue
                vendor = node["vendor"]
                row = vendors.setdefault(
                    vendor,
                    {
                        "vendor": vendor,
                        "component": self.graph.nodes[component_id]["canonical_component"],
                        "canonical_id": self.graph.nodes[component_id]["canonical_id"],
                        "product_count": 0,
                        "firmware_count": 0,
                        "versions": set(),
                    },
                )
                row["product_count"] += int(edge.get("product_count", 0))
                row["firmware_count"] += int(edge.get("firmware_count", 0))
                row["versions"].update(edge.get("component_versions", []))
        result = []
        for row in vendors.values():
            row = dict(row)
            row["versions"] = sorted(row["versions"])
            result.append(row)
        return sorted(result, key=lambda item: (-item["firmware_count"], item["vendor"]))

    def vendor_reuse_count(self, component: str) -> int:
        return len(self.vendors_using_component(component))

    def firmware_with_cve(self, vulnerability_id: str) -> List[Dict[str, Any]]:
        target = cve_node_id(vulnerability_id)
        if target not in self.graph:
            return []
        result = []
        for predecessor in self.graph.predecessors(target):
            edge = self.graph.get_edge_data(predecessor, target, default={})
            node = self.graph.nodes[predecessor]
            if node.get("node_type") != NODE_FIRMWARE or edge.get("edge_type") != EDGE_MATCHES_ADVISORY:
                continue
            result.append(
                {
                    "record_id": node["record_id"],
                    "vendor": node["vendor"],
                    "product": node["product"],
                    "model": node["model"],
                    "firmware_version": node["firmware_version"],
                    "release_date": node.get("release_date"),
                    "vulnerability_id": self.graph.nodes[target]["vulnerability_id"],
                    "components": sorted(edge.get("components", [])),
                    "component_versions": sorted(edge.get("component_versions", [])),
                    "mapping_statuses": sorted(edge.get("mapping_statuses", [])),
                    "max_confidence": edge.get("max_confidence", 0.0),
                }
            )
        return sorted(result, key=lambda item: (item.get("vendor") or "", item.get("product") or "", item.get("release_date") or ""))

    def most_reused_vulnerable_components(self, limit: int = 10) -> List[Dict[str, Any]]:
        rows = []
        for component_id, component in self.graph.nodes(data=True):
            if component.get("node_type") != NODE_COMPONENT:
                continue
            vulnerable_versions = self._vulnerable_component_versions(component_id)
            if not vulnerable_versions:
                continue
            vendors = set()
            products = set()
            firmware = set()
            vulnerabilities = set()
            versions = set()
            for version_id in vulnerable_versions:
                version_node = self.graph.nodes[version_id]
                versions.add(version_node["version"])
                for successor in self.graph.successors(version_id):
                    edge = self.graph.get_edge_data(version_id, successor, default={})
                    if edge.get("edge_type") == EDGE_MATCHES_ADVISORY and self.graph.nodes[successor].get("node_type") == NODE_CVE:
                        vulnerabilities.add(self.graph.nodes[successor]["vulnerability_id"])
                for predecessor in self.graph.predecessors(version_id):
                    edge = self.graph.get_edge_data(predecessor, version_id, default={})
                    node = self.graph.nodes[predecessor]
                    if edge.get("edge_type") != EDGE_CONTAINS or node.get("node_type") != NODE_FIRMWARE:
                        continue
                    firmware.add(node["record_id"])
                    vendors.add(node["vendor"])
                    products.add(node["product_node_id"])
            rows.append(
                {
                    "canonical_component": component["canonical_component"],
                    "canonical_id": component["canonical_id"],
                    "vendor_count": len(vendors),
                    "product_count": len(products),
                    "firmware_count": len(firmware),
                    "vulnerability_count": len(vulnerabilities),
                    "versions": sorted(versions),
                    "vulnerabilities": sorted(vulnerabilities),
                }
            )
        return sorted(
            rows,
            key=lambda item: (
                -item["vendor_count"],
                -item["firmware_count"],
                -item["vulnerability_count"],
                item["canonical_component"].casefold(),
            ),
        )[:limit]

    def _component_node_ids(self, query: str) -> List[str]:
        exact = []
        partial = []
        needle = query.casefold()
        for node_id, data in self.graph.nodes(data=True):
            if data.get("node_type") != NODE_COMPONENT:
                continue
            names = [
                data.get("canonical_component", ""),
                data.get("canonical_id", ""),
                *data.get("aliases", []),
            ]
            folded = [item.casefold() for item in names if item]
            if needle in folded:
                exact.append(node_id)
            elif any(needle in item for item in folded):
                partial.append(node_id)
        return sorted(exact or partial)

    def _vulnerable_component_versions(self, component_id: str) -> List[str]:
        versions = []
        for predecessor in self.graph.predecessors(component_id):
            edge = self.graph.get_edge_data(predecessor, component_id, default={})
            node = self.graph.nodes[predecessor]
            if edge.get("edge_type") != EDGE_REUSES or node.get("node_type") != NODE_COMPONENT_VERSION:
                continue
            if any(
                self.graph.get_edge_data(predecessor, successor, default={}).get("edge_type") == EDGE_MATCHES_ADVISORY
                and self.graph.nodes[successor].get("node_type") == NODE_CVE
                for successor in self.graph.successors(predecessor)
            ):
                versions.append(predecessor)
        return versions


def json_safe_properties(data: Dict[str, Any]) -> Dict[str, Any]:
    result = {}
    for key, value in data.items():
        if isinstance(value, set):
            result[key] = sorted(value)
        elif isinstance(value, dict):
            result[key] = json_safe_properties(value)
        elif isinstance(value, list):
            result[key] = [
                json_safe_properties(item) if isinstance(item, dict) else sorted(item) if isinstance(item, set) else item
                for item in value
            ]
        else:
            result[key] = value
    return result


def merge_set(target: Dict[str, Any], key: str, values: Iterable[Any]) -> None:
    existing = target.setdefault(key, set())
    if not isinstance(existing, set):
        if isinstance(existing, list):
            existing = set(existing)
        elif existing in (None, ""):
            existing = set()
        else:
            existing = {existing}
        target[key] = existing
    existing.update(value for value in values if value is not None and value != "")


def increment_edge_count(graph: nx.DiGraph, source: str, target: str, edge_type: str, **attrs: Any) -> None:
    if graph.has_edge(source, target):
        edge = graph[source][target]
        edge["count"] = int(edge.get("count", 0)) + 1
    else:
        graph.add_edge(source, target, edge_type=edge_type, count=1)
        edge = graph[source][target]
    for key, value in attrs.items():
        if key.endswith("_set"):
            merge_set(edge, key[:-4], value if isinstance(value, (list, set, tuple)) else [value])
        elif key == "confidence":
            edge["max_confidence"] = max(float(edge.get("max_confidence", 0.0)), float(value or 0.0))
        elif key not in edge or edge[key] in (None, ""):
            edge[key] = value


def finalize_counts(graph: nx.DiGraph) -> nx.DiGraph:
    for _, data in graph.nodes(data=True):
        for key, value in list(data.items()):
            if isinstance(value, set):
                data[key] = sorted(value)
        if "firmware_ids" in data:
            data["firmware_count"] = len(data["firmware_ids"])
    for _, _, data in graph.edges(data=True):
        for key, value in list(data.items()):
            if isinstance(value, set):
                data[key] = sorted(value)
        if "firmware_ids" in data:
            data["firmware_count"] = len(data["firmware_ids"])
        if "product_ids" in data:
            data["product_count"] = len(data["product_ids"])
        if "vendor_ids" in data:
            data["vendor_count"] = len(data["vendor_ids"])
        if "mapping_ids" in data:
            data["mapping_count"] = len(data["mapping_ids"])
        if "vulnerability_ids" in data:
            data["vulnerability_count"] = len(data["vulnerability_ids"])
    return graph
