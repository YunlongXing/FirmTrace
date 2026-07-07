"""Build propagation graph artifacts from Phase 4/5/6 run outputs."""

from __future__ import annotations

import csv
import json
from collections import Counter, defaultdict
from pathlib import Path
from statistics import median
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from networkx.readwrite import json_graph

from firmtrace.collection.download_runs import write_csv, write_json, write_jsonl
from firmtrace.collection.records import utc_now_iso
from firmtrace.propagation.builder import PropagationGraphBuilder
from firmtrace.propagation.export import export_neo4j_csv
from firmtrace.propagation.graph import (
    EDGE_AFFECTED_BY,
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
    json_safe_properties,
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
from firmtrace.vulnerabilities.records import VULNERABILITY_CONFIRMED, VULNERABILITY_POTENTIAL

NODE_FIELDS = ["node_id", "node_type", "vendor", "product", "model", "record_id", "canonical_component", "canonical_id", "version", "vulnerability_id", "properties_json"]
EDGE_FIELDS = ["source", "target", "edge_type", "count", "max_confidence", "product_count", "firmware_count", "mapping_count", "vulnerability_count", "properties_json"]

COMPONENT_REUSE_FIELDS = [
    "canonical_component",
    "canonical_id",
    "vendor_count",
    "product_count",
    "firmware_count",
    "version_count",
    "vulnerability_count",
    "versions",
    "vulnerabilities",
]

VULNERABILITY_PROPAGATION_FIELDS = [
    "vulnerability_id",
    "vendor_count",
    "product_count",
    "firmware_count",
    "component_count",
    "severity",
    "published_at",
    "kev",
    "components",
]

FIRMWARE_CVE_FIELDS = [
    "vulnerability_id",
    "record_id",
    "vendor",
    "product",
    "model",
    "firmware_version",
    "release_date",
    "components",
    "component_versions",
    "mapping_statuses",
    "max_confidence",
]

REUSED_VULN_FIELDS = [
    "canonical_component",
    "canonical_id",
    "vendor_count",
    "product_count",
    "firmware_count",
    "vulnerability_count",
    "versions",
    "vulnerabilities",
]


def build_propagation_graph_artifacts(
    *,
    timeline_run_dir: str,
    vulnerability_mapping_dir: str,
    output_dir: str,
    name: str = "propagation_graph_artifact_run",
    normalized_run_dir: Optional[str] = None,
    vulnerability_mappings_file: Optional[str] = None,
    min_component_confidence: float = 0.0,
    min_mapping_confidence: float = 0.0,
    mapping_statuses: Optional[Sequence[str]] = None,
    top_n: int = 50,
) -> Dict[str, Any]:
    """Build a temporal propagation graph from frozen experiment artifacts."""

    if min_component_confidence < 0.0 or min_component_confidence > 1.0:
        raise ValueError("min_component_confidence must be in [0, 1]")
    if min_mapping_confidence < 0.0 or min_mapping_confidence > 1.0:
        raise ValueError("min_mapping_confidence must be in [0, 1]")
    if top_n < 0:
        raise ValueError("top_n must be non-negative")

    timeline_path = Path(timeline_run_dir)
    releases_path = timeline_path / "timeline_releases.csv"
    evolution_path = timeline_path / "component_version_evolution.csv"
    patch_delay_path = timeline_path / "patch_delays.csv"
    survival_path = timeline_path / "vulnerability_survival.csv"
    for path in (releases_path, evolution_path, patch_delay_path, survival_path):
        if not path.exists():
            raise FileNotFoundError(f"missing timeline artifact: {path}")

    mapping_path = _resolve_mapping_path(vulnerability_mapping_dir, vulnerability_mappings_file)
    statuses = _normalize_mapping_statuses(mapping_statuses)
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    neo4j_dir = out / "neo4j"
    outputs = {
        "summary_json": str(out / "propagation_graph_summary.json"),
        "graph_node_link_json": str(out / "propagation_graph_node_link.json"),
        "nodes_jsonl": str(out / "nodes.jsonl"),
        "edges_jsonl": str(out / "edges.jsonl"),
        "nodes_csv": str(out / "nodes.csv"),
        "edges_csv": str(out / "edges.csv"),
        "component_reuse_summary_csv": str(out / "component_reuse_summary.csv"),
        "vulnerability_propagation_summary_csv": str(out / "vulnerability_propagation_summary.csv"),
        "firmware_cve_index_csv": str(out / "firmware_cve_index.csv"),
        "most_reused_vulnerable_components_csv": str(out / "most_reused_vulnerable_components.csv"),
        "neo4j_nodes_csv": str(neo4j_dir / "nodes.csv"),
        "neo4j_edges_csv": str(neo4j_dir / "edges.csv"),
        "neo4j_cypher": str(neo4j_dir / "import.cypher"),
        "markdown": str(out / "propagation_graph_run.md"),
    }

    started_at = utc_now_iso()
    firmware_rows = _load_releases(releases_path)
    firmware_ids = {row["record_id"] for row in firmware_rows}
    evolution_rows = _load_csv(evolution_path)
    component_rows = _component_rows(
        evolution_rows=evolution_rows,
        normalized_run_dir=normalized_run_dir,
        firmware_ids=firmware_ids,
        min_component_confidence=min_component_confidence,
    )
    vulnerability_rows = _load_vulnerability_rows(
        mapping_path=mapping_path,
        firmware_ids=firmware_ids,
        statuses=statuses,
        min_mapping_confidence=min_mapping_confidence,
    )

    graph = PropagationGraphBuilder().build_from_rows(
        firmware_rows=firmware_rows,
        component_rows=component_rows,
        vulnerability_rows=vulnerability_rows,
    )
    _add_temporal_edges(
        graph,
        patch_delay_rows=_load_csv(patch_delay_path),
        survival_rows=_load_csv(survival_path),
    )
    graph = PropagationGraph(finalize_counts(graph.graph))

    export_neo4j_csv(graph, neo4j_dir)
    node_rows = _node_rows(graph)
    edge_rows = _edge_rows(graph)
    node_json_rows = _node_json_rows(graph)
    edge_json_rows = _edge_json_rows(graph)
    component_reuse_rows = _component_reuse_summary(graph)
    vuln_propagation_rows = _vulnerability_propagation_summary(graph)
    firmware_cve_rows = _firmware_cve_index(graph)
    reused_vulnerable_rows = graph.most_reused_vulnerable_components(limit=top_n)
    stats = graph.stats()
    finished_at = utc_now_iso()
    summary = {
        "name": name,
        "generated_at": finished_at,
        "started_at": started_at,
        "finished_at": finished_at,
        "timeline_run_dir": str(timeline_path),
        "normalized_run_dir": str(Path(normalized_run_dir)) if normalized_run_dir else None,
        "vulnerability_mapping_path": str(mapping_path),
        "output_dir": str(out),
        "filters": {
            "min_component_confidence": min_component_confidence,
            "min_mapping_confidence": min_mapping_confidence,
            "mapping_statuses": sorted(statuses),
            "top_n": top_n,
        },
        "input_firmware_rows": len(firmware_rows),
        "input_component_evolution_rows": len(evolution_rows),
        "selected_component_rows": len(component_rows),
        "selected_vulnerability_rows": len(vulnerability_rows),
        "graph_stats": stats,
        "component_reuse_rows": len(component_reuse_rows),
        "vulnerability_propagation_rows": len(vuln_propagation_rows),
        "firmware_cve_index_rows": len(firmware_cve_rows),
        "most_reused_vulnerable_component_rows": len(reused_vulnerable_rows),
        "outputs": outputs,
    }

    write_json(Path(outputs["summary_json"]), summary)
    write_json(Path(outputs["graph_node_link_json"]), json_safe_properties(_node_link_data(graph)))
    write_jsonl(Path(outputs["nodes_jsonl"]), node_json_rows)
    write_jsonl(Path(outputs["edges_jsonl"]), edge_json_rows)
    write_csv(Path(outputs["nodes_csv"]), node_rows, NODE_FIELDS)
    write_csv(Path(outputs["edges_csv"]), edge_rows, EDGE_FIELDS)
    write_csv(Path(outputs["component_reuse_summary_csv"]), component_reuse_rows, COMPONENT_REUSE_FIELDS)
    write_csv(Path(outputs["vulnerability_propagation_summary_csv"]), vuln_propagation_rows, VULNERABILITY_PROPAGATION_FIELDS)
    write_csv(Path(outputs["firmware_cve_index_csv"]), firmware_cve_rows, FIRMWARE_CVE_FIELDS)
    write_csv(Path(outputs["most_reused_vulnerable_components_csv"]), _stringify_graph_rows(reused_vulnerable_rows), REUSED_VULN_FIELDS)
    Path(outputs["markdown"]).write_text(_markdown(summary), encoding="utf-8")

    return summary


def _resolve_mapping_path(vulnerability_mapping_dir: str, vulnerability_mappings_file: Optional[str]) -> Path:
    if vulnerability_mappings_file:
        path = Path(vulnerability_mappings_file)
        if not path.exists():
            raise FileNotFoundError(f"missing vulnerability mappings file: {path}")
        return path
    run_path = Path(vulnerability_mapping_dir)
    for path in (run_path / "merged_vulnerability_mappings.jsonl", run_path / "vulnerability_mappings.jsonl"):
        if path.exists():
            return path
    raise FileNotFoundError(f"missing vulnerability mappings in {run_path}")


def _normalize_mapping_statuses(statuses: Optional[Sequence[str]]) -> set[str]:
    if not statuses:
        return {VULNERABILITY_CONFIRMED}
    normalized = {str(status).upper() for status in statuses}
    if "ALL" in normalized:
        return {VULNERABILITY_CONFIRMED, VULNERABILITY_POTENTIAL}
    allowed = {VULNERABILITY_CONFIRMED, VULNERABILITY_POTENTIAL}
    unknown = normalized - allowed
    if unknown:
        raise ValueError(f"unknown mapping status: {sorted(unknown)}")
    return normalized


def _load_csv(path: Path) -> List[Dict[str, Any]]:
    with path.open(newline="", encoding="utf-8") as handle:
        return [dict(row) for row in csv.DictReader(handle)]


def _load_jsonl(path: Path) -> List[Dict[str, Any]]:
    rows = []
    with path.open("r", encoding="utf-8") as handle:
        for line in handle:
            if line.strip():
                rows.append(json.loads(line))
    return rows


def _load_releases(path: Path) -> List[Dict[str, Any]]:
    rows = []
    for row in _load_csv(path):
        rows.append(
            {
                "record_id": row["record_id"],
                "vendor": row.get("vendor") or "UNKNOWN",
                "product": row.get("product") or "",
                "model": row.get("model") or "",
                "firmware_version": row.get("firmware_version") or "unknown",
                "release_date": row.get("release_date") or None,
                "collected_at": row.get("collected_at") or None,
                "download_url": row.get("download_url") or None,
                "sha256": row.get("sha256") or None,
            }
        )
    return rows


def _component_rows(
    *,
    evolution_rows: Sequence[Dict[str, Any]],
    normalized_run_dir: Optional[str],
    firmware_ids: set[str],
    min_component_confidence: float,
) -> List[Dict[str, Any]]:
    timeline_keys = {
        (row.get("record_id") or "", row.get("canonical_id") or "", row.get("component_version") or "unknown")
        for row in evolution_rows
        if row.get("record_id") in firmware_ids
    }
    if normalized_run_dir:
        path = Path(normalized_run_dir) / "normalized_top1_components.jsonl"
        if not path.exists():
            raise FileNotFoundError(f"missing normalized top1 rows: {path}")
        best: Dict[Tuple[str, str, str], Dict[str, Any]] = {}
        for row in _load_jsonl(path):
            record_id = str(row.get("record_id") or "")
            canonical_id = str(row.get("canonical_id") or "")
            version = str(row.get("raw_version") or row.get("version") or "unknown")
            key = (record_id, canonical_id, version)
            if key not in timeline_keys:
                continue
            confidence = _component_confidence(row)
            if confidence < min_component_confidence:
                continue
            existing = best.get(key)
            if existing is None or confidence > _component_confidence(existing):
                enriched = dict(row)
                enriched["confidence"] = confidence
                enriched["rank"] = int(enriched.get("rank") or 1)
                enriched["version"] = version
                best[key] = enriched
        if best:
            return sorted(best.values(), key=lambda row: (row.get("record_id") or "", row.get("canonical_id") or "", row.get("version") or ""))

    rows = []
    for row in evolution_rows:
        if row.get("record_id") not in firmware_ids:
            continue
        confidence = _float_or_zero(row.get("confidence"))
        if confidence < min_component_confidence:
            continue
        rows.append(
            {
                "normalized_id": row.get("normalized_id") or "",
                "record_id": row.get("record_id") or "",
                "raw_name": row.get("canonical_component") or "",
                "raw_version": row.get("component_version") or "unknown",
                "canonical_component": row.get("canonical_component") or "",
                "canonical_id": row.get("canonical_id") or "",
                "confidence": confidence,
                "rank": 1,
                "version": row.get("component_version") or "unknown",
            }
        )
    return rows


def _load_vulnerability_rows(
    *,
    mapping_path: Path,
    firmware_ids: set[str],
    statuses: set[str],
    min_mapping_confidence: float,
) -> List[Dict[str, Any]]:
    rows = []
    seen = set()
    for row in _load_jsonl(mapping_path):
        record_id = str(row.get("record_id") or "")
        if record_id not in firmware_ids:
            continue
        if str(row.get("mapping_status") or "").upper() not in statuses:
            continue
        if _float_or_zero(row.get("confidence")) < min_mapping_confidence:
            continue
        key = (
            record_id,
            str(row.get("canonical_id") or ""),
            str(row.get("version") or row.get("raw_version") or ""),
            str(row.get("vulnerability_id") or ""),
            str(row.get("mapping_status") or ""),
            str(row.get("match_method") or ""),
        )
        if key in seen:
            continue
        seen.add(key)
        rows.append(row)
    return rows


def _add_temporal_edges(
    graph: PropagationGraph,
    *,
    patch_delay_rows: Sequence[Dict[str, Any]],
    survival_rows: Sequence[Dict[str, Any]],
) -> None:
    nx_graph = graph.graph
    for row in patch_delay_rows:
        vendor = row.get("vendor") or "UNKNOWN"
        product = row.get("product") or ""
        model = row.get("model") or ""
        canonical_id = row.get("canonical_id") or ""
        vulnerability_id = str(row.get("vulnerability_id") or "").upper()
        if not canonical_id or not vulnerability_id:
            continue
        vendor_id = vendor_node_id(vendor)
        product_id = product_node_id(vendor, product, model)
        component_id = component_node_id(canonical_id)
        cve_id = cve_node_id(vulnerability_id)
        attrs = _temporal_attrs(row)
        increment_edge_count(nx_graph, product_id, cve_id, EDGE_AFFECTED_BY, **attrs)
        increment_edge_count(nx_graph, vendor_id, cve_id, EDGE_AFFECTED_BY, **attrs, product_ids_set=[product_id])
        increment_edge_count(nx_graph, component_id, cve_id, EDGE_AFFECTED_BY, **attrs, product_ids_set=[product_id], vendor_ids_set=[vendor_id])

    survival_by_key = {
        (
            row.get("vendor") or "UNKNOWN",
            row.get("product") or "",
            row.get("model") or "",
            row.get("canonical_id") or "",
            str(row.get("vulnerability_id") or "").upper(),
        ): row
        for row in survival_rows
    }
    for (vendor, product, model, canonical_id, vulnerability_id), row in survival_by_key.items():
        component_id = component_node_id(canonical_id)
        cve_id = cve_node_id(vulnerability_id)
        product_id = product_node_id(vendor, product, model)
        vendor_id = vendor_node_id(vendor)
        attrs = {
            "survival_days_set": [_int_or_none(row.get("survival_days"))],
            "affected_firmware_counts_set": [_int_or_none(row.get("affected_firmware_count"))],
            "first_seen_dates_set": [row.get("first_seen")],
            "last_seen_dates_set": [row.get("last_seen")],
        }
        for source in (component_id, product_id, vendor_id):
            if nx_graph.has_node(source) and nx_graph.has_node(cve_id):
                increment_edge_count(nx_graph, source, cve_id, EDGE_AFFECTED_BY, **attrs)

    _finalize_temporal_metrics(nx_graph)


def _temporal_attrs(row: Dict[str, Any]) -> Dict[str, Any]:
    delay = _int_or_none(row.get("patch_delay_days"))
    return {
        "confidence": row.get("max_mapping_confidence") or 0.0,
        "components_set": [row.get("canonical_component")],
        "canonical_ids_set": [row.get("canonical_id")],
        "vulnerability_ids_set": [str(row.get("vulnerability_id") or "").upper()],
        "patch_statuses_set": [row.get("patch_status")],
        "patch_delay_days_set": [delay],
        "first_seen_dates_set": [row.get("first_seen")],
        "last_seen_dates_set": [row.get("last_seen")],
        "first_clean_dates_set": [row.get("first_clean_release_date")],
        "affected_firmware_counts_set": [_int_or_none(row.get("affected_firmware_count"))],
    }


def _finalize_temporal_metrics(graph: Any) -> None:
    prefixes = {
        "patch_delay_days": "patch_delay_days",
        "survival_days": "survival_days",
        "affected_firmware_counts": "affected_firmware_count",
    }
    for _, _, data in graph.edges(data=True):
        for key, prefix in prefixes.items():
            values = _numeric_values(data.get(key))
            if not values:
                continue
            data[f"{prefix}_min"] = min(values)
            data[f"{prefix}_median"] = median(values)
            data[f"{prefix}_max"] = max(values)


def _node_rows(graph: PropagationGraph) -> List[Dict[str, Any]]:
    rows = []
    common = set(NODE_FIELDS) - {"node_id", "properties_json"}
    for node_id, data in sorted(graph.graph.nodes(data=True)):
        properties = json_safe_properties({key: value for key, value in data.items() if key not in common})
        rows.append(
            {
                "node_id": node_id,
                "node_type": data.get("node_type"),
                "vendor": data.get("vendor"),
                "product": data.get("product"),
                "model": data.get("model"),
                "record_id": data.get("record_id"),
                "canonical_component": data.get("canonical_component"),
                "canonical_id": data.get("canonical_id"),
                "version": data.get("version"),
                "vulnerability_id": data.get("vulnerability_id"),
                "properties_json": json.dumps(properties, sort_keys=True),
            }
        )
    return rows


def _node_link_data(graph: PropagationGraph) -> Dict[str, Any]:
    try:
        return json_graph.node_link_data(graph.graph, edges="links")
    except TypeError:
        return json_graph.node_link_data(graph.graph, link="links")


def _node_json_rows(graph: PropagationGraph) -> List[Dict[str, Any]]:
    rows = []
    for node_id, data in sorted(graph.graph.nodes(data=True)):
        rows.append({"node_id": node_id, **json_safe_properties(data)})
    return rows


def _edge_rows(graph: PropagationGraph) -> List[Dict[str, Any]]:
    rows = []
    common = {"edge_type", "count", "max_confidence", "product_count", "firmware_count", "mapping_count", "vulnerability_count"}
    for source, target, data in sorted(graph.graph.edges(data=True)):
        properties = json_safe_properties({key: value for key, value in data.items() if key not in common})
        rows.append(
            {
                "source": source,
                "target": target,
                "edge_type": data.get("edge_type"),
                "count": data.get("count"),
                "max_confidence": data.get("max_confidence"),
                "product_count": data.get("product_count"),
                "firmware_count": data.get("firmware_count"),
                "mapping_count": data.get("mapping_count"),
                "vulnerability_count": data.get("vulnerability_count"),
                "properties_json": json.dumps(properties, sort_keys=True),
            }
        )
    return rows


def _edge_json_rows(graph: PropagationGraph) -> List[Dict[str, Any]]:
    rows = []
    for source, target, data in sorted(graph.graph.edges(data=True)):
        rows.append({"source": source, "target": target, **json_safe_properties(data)})
    return rows


def _component_reuse_summary(graph: PropagationGraph) -> List[Dict[str, Any]]:
    rows = []
    nx_graph = graph.graph
    for node_id, data in nx_graph.nodes(data=True):
        if data.get("node_type") != NODE_COMPONENT:
            continue
        vendors = set()
        products = set()
        firmware = set()
        versions = set()
        vulnerabilities = set()
        for predecessor in nx_graph.predecessors(node_id):
            edge = nx_graph.get_edge_data(predecessor, node_id, default={})
            node = nx_graph.nodes[predecessor]
            if edge.get("edge_type") != EDGE_REUSES:
                continue
            if node.get("node_type") == NODE_VENDOR:
                vendors.add(predecessor)
                products.update(edge.get("product_ids", []))
                firmware.update(edge.get("firmware_ids", []))
            elif node.get("node_type") == NODE_PRODUCT:
                products.add(predecessor)
                firmware.update(edge.get("firmware_ids", []))
            elif node.get("node_type") == NODE_COMPONENT_VERSION:
                versions.add(node.get("version") or "")
        for successor in nx_graph.successors(node_id):
            edge = nx_graph.get_edge_data(node_id, successor, default={})
            if edge.get("edge_type") == EDGE_AFFECTED_BY and nx_graph.nodes[successor].get("node_type") == NODE_CVE:
                vulnerabilities.add(nx_graph.nodes[successor]["vulnerability_id"])
        rows.append(
            {
                "canonical_component": data.get("canonical_component") or "",
                "canonical_id": data.get("canonical_id") or "",
                "vendor_count": len(vendors),
                "product_count": len(products),
                "firmware_count": len(firmware),
                "version_count": len(values := {value for value in versions if value}),
                "vulnerability_count": len(vulnerabilities),
                "versions": json.dumps(sorted(values), sort_keys=True),
                "vulnerabilities": json.dumps(sorted(vulnerabilities), sort_keys=True),
            }
        )
    return sorted(rows, key=lambda row: (-int(row["vendor_count"]), -int(row["firmware_count"]), row["canonical_component"].casefold()))


def _vulnerability_propagation_summary(graph: PropagationGraph) -> List[Dict[str, Any]]:
    rows = []
    nx_graph = graph.graph
    for node_id, data in nx_graph.nodes(data=True):
        if data.get("node_type") != NODE_CVE:
            continue
        vendors = set()
        products = set()
        firmware = set()
        components = set()
        for predecessor in nx_graph.predecessors(node_id):
            edge = nx_graph.get_edge_data(predecessor, node_id, default={})
            node = nx_graph.nodes[predecessor]
            if edge.get("edge_type") != EDGE_AFFECTED_BY:
                continue
            if node.get("node_type") == NODE_VENDOR:
                vendors.add(predecessor)
            elif node.get("node_type") == NODE_PRODUCT:
                products.add(predecessor)
            elif node.get("node_type") == NODE_FIRMWARE:
                firmware.add(node.get("record_id"))
                products.add(node.get("product_node_id"))
                vendors.add(vendor_node_id(node.get("vendor") or "UNKNOWN"))
                components.update(edge.get("components", []))
            elif node.get("node_type") == NODE_COMPONENT:
                components.add(node.get("canonical_component") or "")
        rows.append(
            {
                "vulnerability_id": data.get("vulnerability_id") or "",
                "vendor_count": len(vendors),
                "product_count": len(products),
                "firmware_count": len(firmware),
                "component_count": len({value for value in components if value}),
                "severity": data.get("severity") or "",
                "published_at": data.get("published_at") or "",
                "kev": bool(data.get("kev")),
                "components": json.dumps(sorted({value for value in components if value}), sort_keys=True),
            }
        )
    return sorted(rows, key=lambda row: (-int(row["vendor_count"]), -int(row["firmware_count"]), row["vulnerability_id"]))


def _firmware_cve_index(graph: PropagationGraph) -> List[Dict[str, Any]]:
    rows = []
    for _, data in graph.graph.nodes(data=True):
        if data.get("node_type") != NODE_CVE:
            continue
        for row in graph.firmware_with_cve(data["vulnerability_id"]):
            output = dict(row)
            output["components"] = json.dumps(output.get("components") or [], sort_keys=True)
            output["component_versions"] = json.dumps(output.get("component_versions") or [], sort_keys=True)
            output["mapping_statuses"] = json.dumps(output.get("mapping_statuses") or [], sort_keys=True)
            rows.append(output)
    return sorted(rows, key=lambda row: (row["vulnerability_id"], row["vendor"], row["product"], row["firmware_version"]))


def _stringify_graph_rows(rows: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
    output = []
    for row in rows:
        item = dict(row)
        for key, value in list(item.items()):
            if isinstance(value, (list, tuple, set)):
                item[key] = json.dumps(sorted(value), sort_keys=True)
        output.append(item)
    return output


def _component_confidence(row: Dict[str, Any]) -> float:
    values = []
    for key in ("source_component_confidence", "confidence"):
        try:
            values.append(float(row.get(key)))
        except (TypeError, ValueError):
            continue
    return round(min(values), 4) if values else 0.0


def _float_or_zero(value: Any) -> float:
    try:
        return float(value or 0.0)
    except (TypeError, ValueError):
        return 0.0


def _int_or_none(value: Any) -> Optional[int]:
    if value in (None, ""):
        return None
    try:
        return int(float(value))
    except (TypeError, ValueError):
        return None


def _numeric_values(value: Any) -> List[int]:
    if value in (None, ""):
        return []
    items = value if isinstance(value, (list, tuple, set)) else [value]
    output = []
    for item in items:
        parsed = _int_or_none(item)
        if parsed is not None:
            output.append(parsed)
    return sorted(output)


def _markdown(summary: Dict[str, Any]) -> str:
    stats = summary["graph_stats"]
    lines = [
        f"# {summary['name']}",
        "",
        f"- generated_at: `{summary['generated_at']}`",
        f"- timeline_run_dir: `{summary['timeline_run_dir']}`",
        f"- vulnerability_mapping_path: `{summary['vulnerability_mapping_path']}`",
        f"- nodes: {stats['nodes']}",
        f"- edges: {stats['edges']}",
        f"- node_types: `{json.dumps(stats['node_types'], sort_keys=True)}`",
        f"- edge_types: `{json.dumps(stats['edge_types'], sort_keys=True)}`",
        f"- selected_component_rows: {summary['selected_component_rows']}",
        f"- selected_vulnerability_rows: {summary['selected_vulnerability_rows']}",
        "",
        "## Outputs",
        "",
    ]
    for key, value in summary["outputs"].items():
        lines.append(f"- {key}: `{value}`")
    lines.append("")
    return "\n".join(lines)
