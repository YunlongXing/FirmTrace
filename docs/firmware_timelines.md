# Firmware Timelines

## Goal

Phase 6 builds product-level firmware evolution timelines from collected
firmware metadata and normalized component observations.

For each product, FIRMTRACE orders firmware releases and records how canonical
components appear, change version, and disappear over time.

## Input Tables

Timeline construction reads:

- `firmware_records` for vendor, product, model, firmware version, release
  date, collection timestamp, download URL, and hash metadata
- `normalized_components` for canonical component identity, raw version,
  confidence, rank, aliases, PURL, and CPE

Only rank-1 normalized components at or above the requested confidence threshold
are used for lifecycle construction. Lower-ranked candidates remain preserved
in `normalized_components`, but they do not drive default timeline events.

## Release Ordering

Firmware releases are sorted by:

1. `release_date`
2. `collected_at`
3. `firmware_version`
4. `record_id`

This gives deterministic timelines even when vendor release dates are missing
or duplicated.

## Component Lifecycle Semantics

For every canonical component in a product timeline, FIRMTRACE stores:

- `first_seen`: release date of the first firmware where the component appears
- `last_seen`: release date of the last firmware where the component appears
- `introduced_record_id`: firmware record where the component first appears
- `removed_record_id`: first later firmware where the component is absent
- `removed_at`: release date of `removed_record_id`
- `lifetime_days`: days between `first_seen` and `last_seen`, when both dates
  are parseable ISO dates
- `versions`: distinct component versions in observation order
- `version_evolution`: every observed firmware/component version pair

Lifecycle events are:

- `introduced`: first observed occurrence, or reappearance after an absence
- `updated`: component version changed from the prior observed version
- `removed`: component was absent in the next firmware release after an active
  observation

A component present in the latest firmware has no `removed` event.

## SQLite Persistence

Phase 6 adds four timeline tables:

- `firmware_timelines`: one built timeline per vendor/product/model run
- `firmware_timeline_releases`: ordered release nodes for each timeline
- `component_lifecycles`: component-level first/last seen and version history
- `component_timeline_events`: queryable introduced/updated/removed events

Stored timelines are snapshots. Rebuilding a timeline later creates another
snapshot, which keeps measurement runs reproducible as upstream metadata and
component identification improve.

## API

Build and store a product timeline:

```python
from firmtrace.storage import FirmwareRepository
from firmtrace.timelines import TimelineAPI

repository = FirmwareRepository("data/firmtrace.sqlite")
timeline_id, timeline = TimelineAPI(repository).build_product_timeline(
    vendor="NETGEAR",
    product="Nighthawk R7000",
    model="R7000",
    min_confidence=0.7,
)
```

Read stored timelines:

```python
api = TimelineAPI(repository)
rows = api.list_timelines(vendor="NETGEAR")
timeline = api.get_timeline(timeline_id)
```

## CLI

Build a timeline:

```bash
firmtrace --db data/firmtrace.sqlite build-timeline \
  --vendor NETGEAR \
  --product "Nighthawk R7000" \
  --model R7000 \
  --min-confidence 0.7
```

List stored timelines:

```bash
firmtrace --db data/firmtrace.sqlite timeline-list --vendor NETGEAR
```

Inspect lifecycle rows and events:

```bash
firmtrace --db data/firmtrace.sqlite timeline-components TIMELINE_ID
firmtrace --db data/firmtrace.sqlite timeline-events TIMELINE_ID --event-type updated
```

Export an HTML/SVG visualization:

```bash
firmtrace --db data/firmtrace.sqlite timeline-visualize TIMELINE_ID \
  --output reports/r7000-timeline.html
```

Build full-run artifact timelines from Phase 4 and Phase 5 outputs:

```bash
firmtrace timeline-artifact-run \
  --normalized-run-dir reports/component_normalization/full_run_precision8_normalized_20260605 \
  --vulnerability-mapping-dir reports/vulnerability_mapping/full_run_precision8_versioned_component_vendor_batches_official_20260605 \
  --metadata-records reports/download_plan/download_plan_records.jsonl \
  --output-dir reports/timelines/full_run_precision8_timeline_patchdelay_20260605 \
  --name full_run_precision8_timeline_patchdelay_20260605 \
  --min-component-confidence 0.5 \
  --mapping-status CONFIRMED
```

`--metadata-records` is optional. When it is absent, FIRMTRACE still emits
release ordering, lifecycles, vulnerability survival rows, and patch-status
rows, but date-derived fields such as `patch_delay_days` remain empty.

## Date Provenance Contract

Paper runs should pass metadata records that include release-date provenance:

- `date_source`
- `date_confidence`
- `date_evidence`

The artifact runner propagates these fields into `timeline_releases.csv` and
then carries first/last/clean date provenance into
`vulnerability_survival.csv` and `patch_delays.csv`. This makes the RQ3/RQ4
tables auditable: every survival or patch-delay row can be traced back to the
release-date source used to compute it.

If a release has a date but no explicit confidence, the runner treats it as
existing metadata with `date_confidence=1.0`. Backfilled dates should provide a
lower confidence when they come from weaker sources such as HTTP
`Last-Modified` headers or embedded firmware text.

Date-quality sensitivity should be generated from the timeline directory:

```bash
PYTHONPATH=src python3 scripts/generate_date_quality_sensitivity.py \
  --timeline-dir reports/timelines/<run> \
  --metadata-records reports/metadata_records/<run>/metadata_records.date_provenance.jsonl \
  --output-dir reports/evaluation/date_quality_sensitivity/<run>
```

The strict profiles (`confidence_ge_0_7` and
`conservative_no_embedded_pre2010`) are expected to be non-empty for a
quality-filtered baseline. An empty strict profile means date confidence is not
flowing through the timeline/RQ rows and the patch-delay/survival claims are
not ready for strong interpretation.

## Full-Run Artifact Outputs

The artifact runner writes:

- `product_timelines.jsonl`: one complete timeline object per vendor/product/model
- `product_timeline_summary.csv`: release and component counts per timeline
- `timeline_releases.csv`: ordered firmware release nodes
- `component_lifecycles.csv`: first/last seen, lifetime, versions, and removal points
- `component_events.csv`: introduced, updated, and removed events
- `component_version_evolution.csv`: per-release component version observations
- `vulnerability_survival.csv`: product/component/CVE first and last affected observations
- `patch_delays.csv`: inferred first clean release and patch-delay rows
- `vendor_patch_delay_summary.csv`: median/mean/max delay and unpatched counts per vendor

Patch delay is observation-based. For each product/component/CVE tuple,
FIRMTRACE finds the first affected firmware and then searches later firmware in
the same product timeline:

- `PATCHED_CLEAN_VERSION`: the component is still present with a known version
  and no selected vulnerability mapping
- `PATCHED_REMOVED_COMPONENT`: the component is absent in the later firmware
- `UNKNOWN_VERSION_AFTER_AFFECTED`: the component is present, but the version is
  unknown, so the row is not treated as a confirmed patch
- `UNPATCHED`: no later clean firmware was observed
- `PATCHED_UNKNOWN_DATE`: a clean later firmware was observed, but one or both
  release dates were missing, so `patch_delay_days` cannot be computed

`patch_delay_days` is the observed cleanup interval from the first affected
firmware release to the first later clean firmware release. FIRMTRACE also
emits a disclosure-aware interval:

```text
published_patch_delay_days =
  first clean firmware release date - CVE publication date
```

When the clean release predates or equals the CVE publication date, the
published-aware delay is clamped to `0` and marked with
`published_patch_delay_basis=clean_release_before_or_on_publication`. This
avoids negative delays for products that had already moved to a clean component
version before public disclosure. Missing CVE publication dates or clean release
dates leave `published_patch_delay_days` empty.

`vendor_patch_delay_summary.csv` preserves the original observed timeline
statistics (`median_patch_delay_days`, `mean_patch_delay_days`,
`max_patch_delay_days`) and adds disclosure-aware statistics
(`median_published_patch_delay_days`, `mean_published_patch_delay_days`,
`max_published_patch_delay_days`) plus
`published_delay_observation_count`.

## Visualization

The timeline visualization is a self-contained HTML file with inline SVG:

- firmware releases are vertical columns
- components are rows
- observed versions appear at release intersections
- continuous lines show component presence across releases

This output is intentionally simple so later phases can generate publication
figures from the same database without changing the Phase 6 data contract.
