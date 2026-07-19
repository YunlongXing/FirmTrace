# Dataset Quality Coverage

## Goal

The dataset quality report turns frozen FIRMTRACE artifacts into a
publication-ready vendor coverage table. It is designed to support the dataset
description and limitations sections of the paper.

## Architecture

```text
Phase 2 extraction summary
        +
Phase 3 component coverage
        +
Phase 4 normalized top-1 components
        +
Phase 6 timeline and patch-delay rows
        +
Phase 7 firmware-CVE index
        |
        v
dataset-quality-artifact-run
        |
        +-- dataset_quality_by_vendor.csv
        +-- dataset_quality_by_vendor.tex
        +-- dataset_quality_by_vendor.md
        +-- dataset_quality_summary.json
```

The table intentionally separates two denominators:

- `analysis_firmware`: firmware releases that survive into the Phase 6/7
  longitudinal analysis baseline.
- `extraction_total` and `component_firmware`: upstream materialized firmware
  coverage used by the extraction and component-identification stages.

This keeps the paper honest when upstream extraction coverage is larger than the
precision-oriented analysis subset.

## Columns

- `vendor`
- `analysis_firmware`
- `product_timelines`
- `release_date_coverage_pct`
- `extraction_total`
- `extraction_usable_pct`
- `component_firmware`
- `component_coverage_pct`
- `identification_rows`
- `normalized_rows`
- `versioned_normalized_rows`
- `canonical_components`
- `confirmed_cves`
- `firmware_cve_rows`
- `patch_delay_rows`
- `patch_delay_computed_pct`
- `median_patch_delay_days`

## CLI

```bash
firmtrace dataset-quality-artifact-run \
  --timeline-releases reports/timelines/full_run_precision8_timeline_patchdelay_dateaware_20260605/timeline_releases.csv \
  --patch-delays reports/timelines/full_run_precision8_timeline_patchdelay_dateaware_20260605/patch_delays.csv \
  --vendor-patch-delay-summary reports/timelines/full_run_precision8_timeline_patchdelay_dateaware_20260605/vendor_patch_delay_summary.csv \
  --firmware-cve-index reports/propagation_graph/full_run_precision8_graph_dateaware_20260605/firmware_cve_index.csv \
  --extraction-by-vendor reports/extraction_analysis/vendor_batches_plus_asusfull_20260604/extraction_by_vendor.csv \
  --component-coverage-by-vendor reports/component_identification/full_run_precision8_sharded_merged_20260604/component_coverage_by_vendor.csv \
  --normalization-coverage-by-vendor reports/component_normalization/full_run_precision8_normalized_20260605/normalization_coverage_by_vendor.csv \
  --normalized-top1-components reports/component_normalization/full_run_precision8_normalized_20260605/normalized_top1_components.csv \
  --component-quality-by-vendor reports/component_identification/full_run_precision8_sharded_merged_20260604/audit/component_quality_by_vendor.csv \
  --output-dir reports/dataset_quality/full_run_precision8_quality_dateaware_20260605 \
  --name full_run_precision8_quality_dateaware_20260605
```

## Paper Use

Use the LaTeX output as a dataset-quality table near the dataset section. The
caption should state that the analysis baseline is the precision-oriented
six-vendor subset used for the longitudinal results, while extraction/component
coverage reflects the broader materialized firmware pool available to the
pipeline.

The generated LaTeX uses a full-width `table*` with `\resizebox{\linewidth}{!}`
for compact paper layout; include `graphicx` in templates that do not already
load it.
