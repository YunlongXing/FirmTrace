"""Neo4j export for propagation graphs."""

from __future__ import annotations

import csv
import json
from pathlib import Path
from typing import Dict

from firmtrace.propagation.graph import PropagationGraph, json_safe_properties


def export_neo4j_csv(propagation_graph: PropagationGraph, output_dir: Path) -> Dict[str, Path]:
    """Write Neo4j admin-import friendly node and edge CSV files."""

    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    nodes_path = output_dir / "nodes.csv"
    edges_path = output_dir / "edges.csv"
    cypher_path = output_dir / "import.cypher"

    graph = propagation_graph.graph
    node_fields = [
        "node_id:ID",
        ":LABEL",
        "node_type",
        "vendor",
        "product",
        "model",
        "record_id",
        "firmware_version",
        "release_date",
        "canonical_id",
        "canonical_component",
        "version",
        "vulnerability_id",
        "severity",
        "properties",
    ]
    edge_fields = [
        ":START_ID",
        ":END_ID",
        ":TYPE",
        "edge_type",
        "count:int",
        "max_confidence:float",
        "product_count:int",
        "firmware_count:int",
        "mapping_count:int",
        "vulnerability_count:int",
        "properties",
    ]
    with nodes_path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=node_fields)
        writer.writeheader()
        for node_id, data in sorted(graph.nodes(data=True)):
            label = data.get("node_type", "Node")
            common = {key for key in node_fields if not key.startswith(":") and key not in {"node_id:ID", "properties"}}
            properties = json_safe_properties({key: value for key, value in data.items() if key not in common})
            writer.writerow(
                {
                    "node_id:ID": node_id,
                    ":LABEL": label,
                    "node_type": label,
                    "vendor": data.get("vendor"),
                    "product": data.get("product"),
                    "model": data.get("model"),
                    "record_id": data.get("record_id"),
                    "firmware_version": data.get("firmware_version"),
                    "release_date": data.get("release_date"),
                    "canonical_id": data.get("canonical_id"),
                    "canonical_component": data.get("canonical_component"),
                    "version": data.get("version"),
                    "vulnerability_id": data.get("vulnerability_id"),
                    "severity": data.get("severity"),
                    "properties": json.dumps(properties, sort_keys=True),
                }
            )

    with edges_path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=edge_fields)
        writer.writeheader()
        for source, target, data in sorted(graph.edges(data=True)):
            edge_type = data.get("edge_type", "RELATED_TO").upper()
            common = {"edge_type", "count", "max_confidence", "product_count", "firmware_count", "mapping_count", "vulnerability_count"}
            properties = json_safe_properties({key: value for key, value in data.items() if key not in common})
            writer.writerow(
                {
                    ":START_ID": source,
                    ":END_ID": target,
                    ":TYPE": edge_type,
                    "edge_type": data.get("edge_type"),
                    "count:int": data.get("count"),
                    "max_confidence:float": data.get("max_confidence"),
                    "product_count:int": data.get("product_count"),
                    "firmware_count:int": data.get("firmware_count"),
                    "mapping_count:int": data.get("mapping_count"),
                    "vulnerability_count:int": data.get("vulnerability_count"),
                    "properties": json.dumps(properties, sort_keys=True),
                }
            )

    cypher_path.write_text(
        """// FIRMTRACE propagation graph import helper.
// The CSV files are formatted for neo4j-admin database import.
// Example:
// neo4j-admin database import full firmtrace \\
//   --nodes=nodes.csv \\
//   --relationships=edges.csv

CREATE INDEX vendor_name IF NOT EXISTS FOR (n:Vendor) ON (n.vendor);
CREATE INDEX product_name IF NOT EXISTS FOR (n:Product) ON (n.product);
CREATE INDEX firmware_record IF NOT EXISTS FOR (n:Firmware) ON (n.record_id);
CREATE INDEX component_id IF NOT EXISTS FOR (n:Component) ON (n.canonical_id);
CREATE INDEX component_version IF NOT EXISTS FOR (n:ComponentVersion) ON (n.canonical_id, n.version);
CREATE INDEX cve_id IF NOT EXISTS FOR (n:CVE) ON (n.vulnerability_id);
""",
        encoding="utf-8",
    )

    return {"nodes": nodes_path, "edges": edges_path, "cypher": cypher_path}
