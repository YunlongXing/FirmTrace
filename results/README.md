# Derived Results

This directory contains selected derived outputs from a FIRMTRACE evaluation
run. The files are intentionally small and suitable for public release.

Included:

- `evaluation/aggregate_summary.json`: aggregate counts used to sanity-check the
  evaluation corpus and derived measurements.
- `evaluation/measurements/`: RQ-style CSV summaries for component reuse,
  vulnerability propagation, survival, patch delay, and component dominance.
- `evaluation/graph/`: component reuse and propagation graph summaries.
- `evaluation/timeline/timeline_releases.csv`: release-level timeline rows.
- `evaluation/quality/`: date-quality, survival-outlier, and NVD query-error
  accounting tables.
- `evaluation/robustness/`: sensitivity summaries for date quality,
  confirmed/potential mappings, userspace-only RQ5, and leave-one-vendor-out
  checks.
- `evaluation/validation/`: validation summaries and error taxonomies.

Excluded:

- Raw firmware binaries.
- Expanded filesystem trees.
- Large intermediate indexes such as firmware-CVE row indexes and patch-delay
  row dumps.
- Generated manuscript text, manuscript figures, and submission packaging.

To reproduce the full pipeline, reacquire firmware from vendor metadata,
verify SHA-256 hashes and file sizes, and run the collection, extraction,
component-identification, normalization, vulnerability-mapping, timeline,
graph, and measurement stages described in `docs/`.
