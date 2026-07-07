# FIRMTRACE

FIRMTRACE is a longitudinal dataset and measurement framework for studying
vulnerability propagation in the IoT firmware supply chain. It models the path:

```text
Vendor -> Product -> Firmware Release -> Component Version -> Vulnerability
```

The project is designed for ecosystem-scale measurement rather than one-off
firmware scanning. It preserves provenance across collection, extraction,
component identification, normalization, vulnerability mapping, firmware
timelines, and propagation graphs.

## What Is Included

- SQLite schema and SQLAlchemy-backed repository APIs.
- Vendor collector framework and metadata connectors.
- Firmware download materialization, hashing, duplicate detection, and QA.
- Recursive extraction pipeline with filesystem/container classification.
- Confidence-aware component identification from package metadata, ELF
  metadata, binary strings, symbol signatures, and path evidence.
- Component normalization with alias preservation, canonical identifiers, PURL
  and CPE candidates, fuzzy matching, and confidence scores.
- Vulnerability mapping against NVD, OSV, EPSS, and CISA KEV with confirmed and
  potential labels.
- Firmware timeline construction and patch-delay/survival measurements.
- NetworkX propagation graph construction and Neo4j CSV export.
- Measurement scripts for RQ-style CSV summaries, LaTeX tables, and lightweight
  SVG charts.
- Unit tests, implementation documentation, and selected derived result tables
  that help reproduce the reported measurements.

This public repository intentionally excludes raw firmware binaries, extracted
filesystem trees, generated manuscript text, manuscript figures, and any
machine-specific remote execution credentials.

## Repository Layout

```text
src/firmtrace/       Python package
tests/               Unit tests
docs/                Schema, pipeline, and reproducibility documentation
scripts/             Batch utilities used to run and audit experiments
results/             Selected derived result summaries
```

## Installation

```bash
python3 -m venv .venv
source .venv/bin/activate
python3 -m pip install -e .
```

Some extraction features require external tools such as `binwalk`, `unsquashfs`,
filesystem helpers, and archive utilities. The Python package keeps failed or
partial extraction results instead of discarding them, so the pipeline can still
record coverage when optional tools are unavailable.

## Tests

```bash
python3 -m pytest
```

## Common Commands

Initialize a collection database:

```bash
firmtrace --db data/firmtrace.sqlite init-db
```

List supported vendor collectors:

```bash
firmtrace vendors
```

Collect firmware metadata:

```bash
firmtrace --db data/firmtrace.sqlite collect \
  --vendor netgear \
  --output-jsonl reports/metadata/netgear.jsonl
```

Generate a download materialization plan:

```bash
firmtrace --db data/firmtrace.sqlite download-plan \
  --output-dir reports/download_plan \
  --blob-root data/firmware_blobs
```

Materialize firmware downloads:

```bash
firmtrace --db data/firmtrace.sqlite download-materialize \
  --jobs reports/download_plan/download_jobs.jsonl \
  --output-dir reports/download_run \
  --max-jobs 500
```

Generate an extraction manifest and run extraction:

```bash
firmtrace --db data/firmtrace.sqlite extraction-manifest \
  --download-run-dir reports/download_run \
  --output-dir reports/extraction_manifest

firmtrace extract-scheduled \
  --manifest reports/extraction_manifest/extraction_input_manifest.jsonl \
  --output-dir reports/extraction_run \
  --extraction-root data/extracted \
  --escalate-status FAILED \
  --escalate-status UNKNOWN
```

Identify and normalize components:

```bash
firmtrace component-manifest \
  --extraction-run-dir reports/extraction_run \
  --output-dir reports/component_manifest

firmtrace component-run-manifest \
  --manifest reports/component_manifest/component_identification_manifest.jsonl \
  --output-dir reports/component_identification

firmtrace normalize-run \
  --component-run-dir reports/component_identification \
  --output-dir reports/normalization
```

Map vulnerabilities and build timelines:

```bash
firmtrace vulnerability-run \
  --normalized-run-dir reports/normalization \
  --output-dir reports/vulnerability_mapping \
  --delay-seconds 6

firmtrace timeline-artifact-run \
  --normalized-run-dir reports/normalization \
  --vulnerability-mapping-dir reports/vulnerability_mapping \
  --output-dir reports/timelines
```

Build a propagation graph and measurement summaries:

```bash
firmtrace graph-artifact-run \
  --timeline-run-dir reports/timelines \
  --vulnerability-mapping-dir reports/vulnerability_mapping \
  --output-dir reports/propagation_graph

firmtrace measurements-artifact-run \
  --graph-run-dir reports/propagation_graph \
  --timeline-run-dir reports/timelines \
  --output-dir reports/measurements
```

## Derived Results

`results/` contains selected derived tables and summaries that are small enough
to publish and useful for checking reproducibility. They are not raw firmware
and do not contain generated manuscript assets. When firmware redistribution is
restricted, the recommended workflow is to reacquire firmware from vendor URLs,
verify hashes and file sizes, and rerun the same pipeline stages.

## Documentation

- [Architecture](docs/architecture.md)
- [Dataset schema](docs/dataset_schema.md)
- [Collection pipeline](docs/collection_pipeline.md)
- [Extraction pipeline](docs/extraction_pipeline.md)
- [Component identification](docs/component_identification.md)
- [Component normalization](docs/component_normalization.md)
- [Vulnerability mapping](docs/vulnerability_mapping.md)
- [Firmware timelines](docs/firmware_timelines.md)
- [Propagation graph](docs/propagation_graph.md)
- [Measurement scripts](docs/measurements.md)

