# Measurement Scripts

## Goal

Phase 8 turns the FIRMTRACE database or versioned experiment outputs into
reproducible research outputs for the five measurement questions.

For every RQ, the runner emits:

- CSV report
- LaTeX table
- lightweight SVG chart

The default output layout is:

```text
reports/
  csv/
    rq1_component_reuse.csv
    rq2_vulnerability_propagation.csv
    rq3_vulnerability_survival.csv
    rq4_vendor_patch_delay.csv
    rq5_dominant_components.csv
  latex/
    rq1_component_reuse.tex
    ...
  figures/
    rq1_component_reuse.svg
    ...
  summary.json
```

## Inputs

The database-backed measurement runner reads:

- `firmware_records`
- `normalized_components`
- `vulnerability_mappings`
- the derived NetworkX propagation graph

By default, vulnerability measurements use `CONFIRMED` mappings only. Pass
`--mapping-status ALL` to include both confirmed and potential mappings.

The artifact-backed runner reads versioned Phase 6/7 outputs:

- Phase 7 `component_reuse_summary.csv`
- Phase 7 `vulnerability_propagation_summary.csv`
- Phase 7 `firmware_cve_index.csv`
- Phase 6 `vulnerability_survival.csv`
- Phase 6 `vendor_patch_delay_summary.csv`

This is the recommended path for stable evaluation numbers because it is tied
to a named baseline rather than a mutable SQLite working database.

## Research Questions

### RQ1: How Widely Are Software Components Reused?

Report: `rq1_component_reuse`

Rows are canonical components ranked by cross-vendor reuse. Metrics:

- `vendor_count`
- `product_count`
- `firmware_count`
- `version_count`
- `versions`

Figure: top components by firmware coverage.

### RQ2: How Do Vulnerabilities Propagate Across Vendors?

Report: `rq2_vulnerability_propagation`

Rows are CVEs ranked by how broadly they appear across vendors and firmware.
Metrics:

- `vendor_count`
- `product_count`
- `firmware_count`
- `component_count`
- `components`
- `first_seen`
- `last_seen`
- `propagation_span_days`

Figure: top CVEs by affected vendor count.

For date-bounded analyses, generate a clean RQ2 view before comparing
propagation rankings. This filters firmware-CVE observations by release-date
provenance and optionally excludes CVEs published after a stable cutoff date:

```bash
PYTHONPATH=src python3 scripts/generate_clean_rq2_measurements.py \
  --graph-dir reports/propagation_graph/<graph-run> \
  --timeline-dir reports/timelines/<timeline-run> \
  --output-dir reports/measurements/<run-name>_clean_rq2 \
  --name <run-name>_clean_rq2 \
  --min-release-date 2010-01-01 \
  --max-release-date 2026-06-26 \
  --min-date-confidence 0.7 \
  --max-published-date 2025-12-31
```

The clean RQ2 output preserves the normal RQ2 columns and adds support files:

- `support/rq2_clean_firmware_cve_index.csv`
- `support/rq2_removed_firmware_cve_sample.csv`
- `support/rq2_filter_reason_counts.csv`

Use the clean firmware-CVE index whenever the graph view and RQ2 table should
share the same date-bounded population.

### RQ3: How Long Do Vulnerabilities Survive?

Report: `rq3_vulnerability_survival`

Rows are product/component/CVE timelines. Survival is the observed span between
the first and last affected firmware release for that product/component/CVE
tuple.

Metrics:

- `first_seen`
- `last_seen`
- `survival_days`
- `affected_firmware_count`
- `still_present_latest`

`still_present_latest` is true when the newest observed firmware for the product
is still mapped to the vulnerability.

Figure: longest observed survival windows.

### RQ4: Which Vendors Patch Slowly?

Report: `rq4_vendor_patch_delay`

FIRMTRACE reports two patch-delay views per product/component/CVE. The
timeline-observed cleanup delay is:

```text
first later clean firmware release date - first affected firmware release date
```

A "clean" firmware is a later release in the same product timeline without that
product/component/CVE mapping. If no later clean release exists, the tuple is
counted as unpatched.

The disclosure-aware patch delay is:

```text
first later clean firmware release date - CVE publication date
```

If the clean release is on or before the CVE publication date, the
disclosure-aware delay is clamped to `0`. This distinguishes products that were
already clean at disclosure time from products that patched after disclosure.
RQ4 ranks vendors by `median_published_patch_delay_days` when available, and
falls back to `median_patch_delay_days` only when a vendor has no
publication-aware observations.

Metrics:

- `patched_vulnerability_count`
- `unpatched_vulnerability_count`
- `median_patch_delay_days`
- `mean_patch_delay_days`
- `max_patch_delay_days`
- `published_delay_observation_count`
- `median_published_patch_delay_days`
- `mean_published_patch_delay_days`
- `max_published_patch_delay_days`
- `product_count`

Figure: vendors with the slowest disclosure-aware median patch delays.

### RQ5: Which Components Dominate the IoT Ecosystem?

Report: `rq5_dominant_components`

Rows are canonical components ranked by firmware footprint, then vendor
coverage, then vulnerability count.

Metrics:

- `dominance_rank`
- `vendor_count`
- `product_count`
- `firmware_count`
- `version_count`
- `vulnerability_count`
- `versions`

Figure: components with the largest firmware footprint.

For a userspace-only RQ5 sensitivity view, regenerate the RQ5 table and figure
from a Phase 7 `component_reuse_summary.csv` while excluding kernel-space
components:

```bash
PYTHONPATH=src python3 scripts/generate_userspace_rq5.py \
  --component-reuse-csv reports/propagation_graph/<graph-run>/component_reuse_summary.csv \
  --output-dir reports/measurements/<run-name>_userspace_rq5 \
  --name <run-name>_userspace_rq5 \
  --top-n 20
```

By default this excludes `component:linux_kernel` / `Linux kernel` and emits
`csv/rq5_dominant_components_userspace.csv`,
`latex/rq5_dominant_components_userspace.tex`, and
`figures/rq5_dominant_components_userspace.svg`.

## CLI

Generate every report:

```bash
firmtrace --db data/firmtrace.sqlite measurements \
  --output-dir reports/measurement-run \
  --top-n 25 \
  --min-component-confidence 0.7 \
  --min-mapping-confidence 0.8 \
  --mapping-status CONFIRMED
```

The standalone entry point is equivalent:

```bash
firmtrace-measurements \
  --db data/firmtrace.sqlite \
  --output-dir reports/measurement-run
```

During development without installation:

```bash
PYTHONPATH=src python3 scripts/measurements.py \
  --db data/firmtrace.sqlite \
  --output-dir reports/measurement-run
```

Generate every report from official full-run artifacts:

```bash
firmtrace measurements-artifact-run \
  --graph-run-dir reports/propagation_graph/full_run_precision8_graph_dateaware_20260605 \
  --timeline-run-dir reports/timelines/full_run_precision8_timeline_patchdelay_dateaware_20260605 \
  --output-dir reports/measurements/full_run_precision8_measurements_dateaware_20260605 \
  --name full_run_precision8_measurements_dateaware_20260605 \
  --top-n 25
```

Artifact mode emits the same layout as database mode:

- `csv/rq1_component_reuse.csv`
- `csv/rq2_vulnerability_propagation.csv`
- `csv/rq3_vulnerability_survival.csv`
- `csv/rq4_vendor_patch_delay.csv`
- `csv/rq5_dominant_components.csv`
- matching LaTeX tables under `latex/`
- matching SVG figures under `figures/`
- `summary.json` with input artifact paths and source row counts

Artifact CSV loading raises Python's default CSV field-size limit before reading
large graph exports. This is needed for confirmed+potential sensitivity graphs,
where component/version list cells can exceed the standard 128 KiB parser
limit.

Quality-filtered measurement profiles can combine the base artifact outputs
with clean RQ2, clean RQ3/RQ4, and userspace-focused RQ5 replacement tables.
Keep the base run immutable, and write any quality-filtered outputs to a
separate directory with a descriptive run name.

## Quality-Adjusted RQ3/RQ4

Release-date inference can occasionally pick dates from embedded firmware text
that are not firmware release dates, such as SNMP/MIB `LAST-UPDATED` fields.
Keep the raw Phase 8 output immutable and generate a separate clean output for
date-sensitive questions:

```bash
PYTHONPATH=src python3 scripts/generate_quality_checks.py \
  --timeline-dir reports/timelines/<timeline-run> \
  --vulnerability-mapping-dir reports/vulnerability_mapping/<phase5-run> \
  --metadata-records reports/release_date_backfill/<backfill-run>/selected_component_manifest.netgear_backfilled.jsonl \
  --output-dir reports/quality_checks/<run-name>

PYTHONPATH=src python3 scripts/generate_clean_rq_measurements.py \
  --timeline-dir reports/timelines/<timeline-run> \
  --quality-check-dir reports/quality_checks/<run-name> \
  --output-dir reports/measurements/<run-name>_clean_rq3_rq4 \
  --name <run-name>_clean_rq3_rq4
```

The clean runner reads `survival_outlier_audit.csv` and excludes rows whose
recommendation is `exclude_or_recompute_without_first_date`. Matching uses the
product/component/CVE timeline key:

```text
vendor, product, model, canonical_component, vulnerability_id,
first_affected_record_id, last_affected_record_id
```

It then regenerates:

- `csv/rq3_vulnerability_survival_clean.csv`
- `csv/rq4_vendor_patch_delay_clean.csv`
- matching LaTeX tables under `latex/`
- matching SVG figures under `figures/`
- support CSVs under `support/`, including removed rows and the recomputed
  `vendor_patch_delay_summary_clean.csv`

The quality-check report derives its survival-outlier diagnosis from the
current run's audited maximum and flagged-row counts, so older one-off date
artifacts do not leak into later appendix text.

Use the clean RQ3/RQ4 values for date-sensitive analyses, and report the
raw-vs-clean sensitivity alongside them.

For a broader release-date policy sensitivity analysis, generate profile-level
tables:

```bash
PYTHONPATH=src python3 scripts/generate_date_quality_sensitivity.py \
  --timeline-dir reports/timelines/<timeline-run> \
  --metadata-records reports/release_date_backfill/<backfill-run>/selected_component_manifest.netgear_backfilled.jsonl \
  --output-dir reports/evaluation/date_quality_sensitivity/<run-name>
```

This emits three profiles:

- `all_dates`: every date available in the timeline artifact
- `confidence_ge_0_7`: only dates whose evidence confidence is at least `0.7`
- `conservative_no_embedded_pre2010`: confidence at least `0.7`, no embedded
  text dates, and no release dates before `2010-01-01`

Outputs include:

- `date_quality_sensitivity_summary.csv`
- `date_quality_survival_top.csv`
- `date_quality_vendor_patch_delay.csv`
- `date_quality_rq4_delta.csv`
- matching LaTeX tables and a Markdown summary

## Python API

```python
from pathlib import Path

from firmtrace.measurements import MeasurementRunner
from firmtrace.storage import FirmwareRepository

repository = FirmwareRepository("data/firmtrace.sqlite")
bundle = MeasurementRunner(repository).run(
    output_dir=Path("reports/measurement-run"),
    top_n=25,
    min_component_confidence=0.7,
    min_mapping_confidence=0.8,
    mapping_status="CONFIRMED",
)
```

Artifact API:

```python
from pathlib import Path

from firmtrace.measurements import ArtifactMeasurementRunner

bundle = ArtifactMeasurementRunner().run(
    graph_run_dir="reports/propagation_graph/full_run_precision8_graph_dateaware_20260605",
    timeline_run_dir="reports/timelines/full_run_precision8_timeline_patchdelay_dateaware_20260605",
    output_dir=Path("reports/measurement-run"),
    top_n=25,
)
```

## Figure Format

Figures are deterministic SVG bar charts. They are vector outputs suitable for
reports, LaTeX tables, and downstream conversion.
