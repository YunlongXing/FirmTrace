# FIRMTRACE

FIRMTRACE is a longitudinal measurement framework for IoT firmware supply-chain risk. It links vendor and product metadata to firmware releases, recovered component versions, vulnerability mappings, product timelines, and propagation graphs.

This public repository contains the code, tests, documentation, and machine-readable result snapshot needed to reproduce the framework-level measurements. It intentionally does not contain raw firmware binaries, extracted firmware trees, manuscript text, generated paper figures, generated paper tables, or review workbooks.

The November 2026 private dataset freeze is **not** published here. The `results/` directory is a historical machine-readable snapshot, not a refreshed analysis of that freeze. In particular, version-range associations must not be read as verified device vulnerabilities or proof of multi-year CVE survival. The current update publishes source and tests only.

## Repository Layout

- `src/firmtrace/`: collection, extraction, component identification, normalization, vulnerability mapping, timeline, graph, and measurement code.
- `tests/`: unit tests for the core data model and pipeline components.
- `docs/`: implementation documentation, schema notes, and reproducibility-oriented runbooks.
- `scripts/`: command-line helpers for collection, extraction accounting, component and vulnerability processing, validation import, and measurement generation.
- `results/`: CSV/JSON/YAML snapshot of the latest machine-readable measurement outputs.
- `validation/`: CSV/JSON validation summaries and manual-review result exports.

## Quick Start

Create an isolated Python environment and install the package in editable mode:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -U pip
python -m pip install -e .
```

Run the core smoke tests:

```bash
make smoke
```

Run the complete unit test suite:

```bash
make test
```

## What Is Included

The result snapshot is intended to make the reported measurement state auditable without redistributing firmware images. It includes dataset accounting, corpus attrition, vendor coverage, release-date evidence summaries, component-family scope, validation summaries, mapping fanout, graph summaries, timeline-derived measurements, sensitivity outputs, and query-failure accounting.

The code preserves provenance at each stage. Collection records include source URLs, collection timestamps, file sizes, and hashes when available. Extraction records include status, filesystem type, file counts, extracted size, and failure reasons. Component and vulnerability records retain their evidence, match method, and confidence fields.

## What Is Not Included

Raw firmware images and extracted filesystem trees are not redistributed. Many firmware packages are vendor copyrighted or subject to redistribution constraints. The repository also excludes manuscript material and generated paper assets, including PDF, PNG, SVG, LaTeX, BibTeX, and spreadsheet workbooks.

## Reproducibility Notes

The public result files are derived artifacts. To reacquire firmware, use the collector and materialization pipeline against public vendor firmware distribution channels and verify downloads using recorded hashes and file sizes where available. Network availability and vendor portal changes can affect reacquisition.

Some pipeline stages optionally use external services such as NVD, OSV, EPSS, CISA KEV, and LLM-assisted validation. API keys should be provided through environment variables or local configuration files that are not committed to the repository.
