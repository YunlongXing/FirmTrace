# Propagation Graph

## Goal

Phase 7 builds the FIRMTRACE propagation graph over the longitudinal dataset.
It connects vendors, products, firmware releases, components, component
versions, and CVEs so ecosystem-scale reuse and vulnerability propagation
questions can be answered directly.

The graph can be derived from SQLite tables for local exploration or from the
frozen Phase 4/5/6 artifacts for full-run measurement. It is not a separate
source of truth.

## Graph Model

Nodes:

- `Vendor`
- `Product`
- `Firmware`
- `Component`
- `ComponentVersion`
- `CVE`

Edges:

- `produces`: `Vendor -> Product`, `Product -> Firmware`
- `contains`: `Firmware -> ComponentVersion`
- `reuses`: `Vendor -> Component`, `Product -> Component`,
  `ComponentVersion -> Component`
- `affected_by`: `ComponentVersion -> CVE`, `Firmware -> CVE`

The direct `Firmware -> CVE` edge is materialized from stored vulnerability
mappings so "which firmware contains CVE Y?" does not require repeated graph
traversal during measurement.

Artifact graph runs also add temporal aggregation edges:

- `Product -> CVE`
- `Vendor -> CVE`
- `Component -> CVE`

These edges carry patch and survival properties such as `patch_statuses`,
`patch_delay_days_min`, `patch_delay_days_median`, `patch_delay_days_max`,
`survival_days_median`, `first_seen_dates`, and `first_clean_dates`.

## Data Sources

The graph builder reads:

- `firmware_records`
- `normalized_components`
- `vulnerability_mappings`

Default component graph construction uses rank-1 normalized components. The
API and CLI support confidence thresholds for component observations and
vulnerability mappings.

The artifact graph runner reads:

- Phase 6 `timeline_releases.csv`
- Phase 6 `component_version_evolution.csv`
- Phase 6 `vulnerability_survival.csv`
- Phase 6 `patch_delays.csv`
- Phase 5 `merged_vulnerability_mappings.jsonl`
- optional Phase 4 `normalized_top1_components.jsonl` for aliases, PURL, and CPE

## NetworkX API

```python
from firmtrace.propagation import PropagationGraphAPI
from firmtrace.storage import FirmwareRepository

repository = FirmwareRepository("data/firmtrace.sqlite")
api = PropagationGraphAPI(repository)
graph = api.build_graph(
    min_component_confidence=0.7,
    min_mapping_confidence=0.8,
    mapping_status="CONFIRMED",
)

vendors = graph.vendors_using_component("OpenSSL")
firmware = graph.firmware_with_cve("CVE-2020-0001")
reuse_count = graph.vendor_reuse_count("OpenSSL")
ranked = graph.most_reused_vulnerable_components(limit=20)
```

## CLI Queries

Which vendors use component X?

```bash
firmtrace --db data/firmtrace.sqlite graph-vendors-using-component OpenSSL
```

Which firmware contains CVE Y?

```bash
firmtrace --db data/firmtrace.sqlite graph-firmware-with-cve CVE-2020-0001
```

How many vendors reuse OpenSSL?

```bash
firmtrace --db data/firmtrace.sqlite graph-reuse-count OpenSSL
```

What are the most reused vulnerable components?

```bash
firmtrace --db data/firmtrace.sqlite graph-most-reused-vulnerable-components \
  --limit 25 \
  --mapping-status CONFIRMED
```

Graph summary:

```bash
firmtrace --db data/firmtrace.sqlite graph-stats
```

## Artifact Graph Run

Build a full-run temporal propagation graph from frozen artifacts:

```bash
firmtrace graph-artifact-run \
  --timeline-run-dir reports/timelines/full_run_precision8_timeline_patchdelay_dateaware_20260605 \
  --normalized-run-dir reports/component_normalization/full_run_precision8_normalized_20260605 \
  --vulnerability-mapping-dir reports/vulnerability_mapping/full_run_precision8_versioned_component_vendor_batches_official_20260605 \
  --output-dir reports/propagation_graph/full_run_precision8_graph_dateaware_20260605 \
  --name full_run_precision8_graph_dateaware_20260605 \
  --min-component-confidence 0.5 \
  --mapping-status CONFIRMED
```

The run writes:

- `propagation_graph_summary.json`
- `propagation_graph_node_link.json`: NetworkX node-link JSON
- `nodes.jsonl` and `edges.jsonl`: full node/edge attributes for analysis
- `nodes.csv` and `edges.csv`: stable summary CSVs
- `component_reuse_summary.csv`
- `vulnerability_propagation_summary.csv`
- `firmware_cve_index.csv`
- `most_reused_vulnerable_components.csv`
- `neo4j/nodes.csv`, `neo4j/edges.csv`, and `neo4j/import.cypher`

## Neo4j Export

Export nodes, edges, and an import helper:

```bash
firmtrace --db data/firmtrace.sqlite graph-export-neo4j \
  --output-dir exports/neo4j
```

The export writes:

- `nodes.csv`
- `edges.csv`
- `import.cypher`

The CSV files use Neo4j admin-import style columns:

- `node_id:ID`, `:LABEL` for nodes
- `:START_ID`, `:END_ID`, `:TYPE` for relationships

Common properties are emitted as first-class CSV columns. High-cardinality
arrays, such as firmware IDs, component versions, mapping IDs, and aliases, are
preserved in a JSON `properties` column.

## Measurement Notes

`most_reused_vulnerable_components` ranks components by vendors and firmware
containing vulnerable component versions, not merely by all observed versions of
the component. This keeps the query aligned with vulnerability propagation
rather than generic software popularity.
