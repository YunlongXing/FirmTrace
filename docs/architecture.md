# FIRMTRACE Architecture

## Purpose

FIRMTRACE is a measurement framework for building a publishable longitudinal
dataset of IoT firmware supply-chain risk. Its core output is a set of
normalized, versioned tables that preserve enough provenance to support
reproducible ecosystem-scale analysis.

The system is not organized around "scan one firmware image and report bugs."
It is organized around repeated measurement over time:

```mermaid
flowchart LR
  V["Vendor"] --> P["Product"]
  P --> F["Firmware Release"]
  F --> O["Component Occurrence"]
  O --> C["Component Version"]
  C --> M["Vulnerability Mapping"]
  M --> CVE["Vulnerability"]
```

## Pipeline Layers

1. Collection
   - discovers vendors, products, release pages, and downloadable firmware
   - stores raw collection evidence and immutable file hashes
   - emits `vendor`, `product`, and `firmware_release` records
   - implemented by `FirmwareRecord`, the SQLAlchemy SQLite repository, and
     collector plugins under `src/firmtrace/collectors`

2. Unpacking and SBOM Extraction
   - unpacks firmware images with reproducible tool versions
   - extracts package metadata, binary strings, file paths, and signatures
   - emits `component_version` and `component_occurrence` records
   - Phase 2 implements unpacking status and filesystem coverage in
     `firmware_extractions`; SBOM/component extraction will build on that
     output in the next phase
   - Phase 3 implements confidence-aware component identification in
     `component_identifications`, preserving package metadata, ELF metadata,
     binary strings, symbol signatures, and path evidence for each hypothesis

3. Component Normalization
   - maps raw observed names to canonical package names
   - attaches PURL, CPE, ecosystem, and alias metadata where available
   - merges equivalent component versions without dropping provenance
   - Phase 4 implements alias-preserving normalization in
     `normalized_components`, with exact and fuzzy candidate ranking plus
     normalization precision/recall evaluation

4. CVE Mapping
   - maps component versions to known vulnerabilities
   - records mapping source, affected/fixed status, confidence, and dates
   - emits `vulnerability` and `vulnerability_mapping` records
   - Phase 5 implements precision-oriented mapping in `vulnerability_mappings`
     using NVD/OSV affectedness evidence plus EPSS/KEV enrichment

5. Evolution Tracking
   - orders firmware releases per product
   - tracks component first/last seen dates, introduced/updated/removed
     lifecycle events, lifetime, and version evolution
   - emits timeline snapshots in `firmware_timelines`,
     `firmware_timeline_releases`, `component_lifecycles`, and
     `component_timeline_events`
   - Phase 6 implements this timeline database, a high-level API, CLI
     commands, and self-contained HTML/SVG visualizations

6. Measurement and Graph Analysis
   - constructs vendor-product-firmware-component-CVE propagation graphs
   - computes software reuse, patch delay, long-lived vulnerability, and risk
     concentration metrics
   - Phase 7 implements a NetworkX propagation graph, graph query API, CLI
     queries, and Neo4j CSV export for vendor/component/CVE reuse analysis
   - Phase 8 implements reproducible measurement scripts for RQ1-RQ5, emitting
     CSV reports, LaTeX tables, and publication-ready SVG figures
   - Phase 9 implements the full paper figure set as Matplotlib scripts with
     SVG, PDF, and 300-DPI PNG outputs

## Data Contract

Every pipeline stage writes normalized records rather than private intermediate
formats. This keeps the framework auditable: a later measurement should be able
to identify which source page, SBOM evidence, scanner output, or advisory
produced each row.

The Phase 1 Python package defines:

- deterministic ID constructors
- dataclass models for each table
- reference and format validation
- JSON-serializable table export

## Design Principles

- Longitudinal first: release dates, observation dates, and evolution edges are
  first-class data, not metadata afterthoughts.
- Provenance preserving: records carry `source_refs` so claims can be traced
  back to collection pages, binaries, SBOM extractors, advisories, or manual
  curation.
- Normalized but practical: component versions are canonical entities, while
  occurrences preserve firmware-specific evidence such as paths and extraction
  confidence.
- Reproducible measurement: code should be able to rebuild the same tables,
  graphs, and figures from versioned inputs.

## Phase Plan

1. Dataset schema and validation
2. Firmware collection pipeline
3. Firmware unpacking and SBOM extraction
4. Component normalization
5. CVE/advisory mapping
6. Firmware evolution tracking
7. Propagation graph construction
8. Measurement scripts
9. Reproducible evaluation harness
10. Publication-quality figures
