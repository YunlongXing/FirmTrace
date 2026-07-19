# Release Date Backfill

FIRMTRACE keeps firmware without dates, but date-aware timeline and patch-delay
measurements improve when release dates can be recovered after collection. The
release-date backfill stage annotates a firmware metadata manifest with
evidence-backed dates without discarding rows that remain unknown.

## Architecture

Input:

- `selected_component_manifest.jsonl` or another firmware metadata manifest
- optional `download_plan_records.jsonl` for source URL and plan provenance
- optional extracted firmware root for release notes and wrapper filenames

Evidence sources, from highest to lowest confidence:

- existing manifest `release_date`
- release-note or README text inside extracted firmware archives when the date
  is explicitly labeled as a release or publication date
- Synology DSM archive exact-file `Last modified` entries and Synology firmware
  object `Last-Modified` headers, kept as vendor-specific provenance
- source/support page context around the firmware version or filename
- release-note or firmware filenames containing dates
- download URL path dates, such as TP-Link upload directories
- firmware build dates, such as `Build 250421`
- HTTP `Last-Modified` headers as a low-confidence fallback

Every output row preserves:

- `original_release_date`
- `date_source`
- `date_confidence`
- `date_evidence`
- `date_candidates_json`

The downstream `release_date` field is filled only when the original date is
missing and a valid candidate is found.

## CLI

```bash
firmtrace release-date-backfill \
  --manifest reports/component_identification/supplemental_scale_20260605_precision8/selected_component_manifest.jsonl \
  --plan-records reports/download_plan/download_plan_records.jsonl \
  --extracted-root /home/dragon/firmtrace_experiments/extracted/metadata_baseline_v2_20260602/supplemental_scale_20260605/cheap_pass \
  --output-dir reports/release_date_backfill/supplemental_scale_20260605 \
  --name supplemental_scale_20260605_release_date_backfill \
  --vendor NETGEAR \
  --vendor TP-Link \
  --as-of-date 2026-06-06 \
  --enable-http \
  --request-delay-seconds 0.2
```

`--enable-http` performs `HEAD` requests for `Last-Modified` and fetches source
pages when available. It should be treated as fallback evidence, not as a
vendor-confirmed publication date. Dates found in arbitrary embedded text, such
as component changelogs, are retained only as low-confidence candidates so they
can be used for sensitivity analysis without entering the conservative
date-aware measurements.

Use `--disable-source-root` for HTTP-only vendor passes when manifest rows carry
large extraction `source_root` directories and local embedded-text evidence is
not desired.

For Synology, FIRMTRACE applies a vendor-specific rule before the generic source
page parser. DSM `.pat` URLs served from `global.synologydownload.com` expose
stable `Last-Modified` timestamps on the object itself, and archive directory
pages expose exact-file `Last modified` cells. These rows receive
`synology_download_last_modified` or `synology_archive_last_modified` evidence
with higher confidence than generic HTTP timestamps, while still preserving the
raw header or archive row in `date_evidence`.

## Outputs

- `release_date_backfill.jsonl` / `.csv`: one row per selected input firmware
- `selected_component_manifest.backfilled.jsonl` / `.csv`: manifest with filled
  `release_date` and evidence fields
- `release_date_backfill_by_vendor.csv`: date coverage by vendor
- `release_date_backfill_summary.json`
- `release_date_backfill.md`

Rows that remain missing keep an empty `release_date`; they still participate in
non-date measurements and graph construction.

When a supplemental vendor run is backfilled separately, merge it with the
baseline metadata manifest before rerunning Phase 6:

```bash
PYTHONPATH=src python3 scripts/merge_metadata_manifests.py \
  --manifest reports/release_date_backfill/<baseline>/selected_component_manifest.backfilled.jsonl \
  --manifest reports/release_date_backfill/<synology>/selected_component_manifest.backfilled.jsonl \
  --output-dir reports/release_date_backfill/<combined> \
  --name <combined>
```

Later manifests fill missing fields in earlier manifests, but existing
non-empty baseline dates are preserved.

## NETGEAR Vendor-Specific Backfill

NETGEAR exposes older firmware rows through Salesforce Apex product-detail
payloads, but many rows no longer populate the structured `ReleaseDate` field.
For those rows FIRMTRACE provides a dedicated artifact runner:

```bash
firmtrace netgear-release-date-backfill \
  --manifest reports/release_date_backfill/expanded_10vendor_selected_manifest_final_20260607/selected_component_manifest.backfilled.jsonl \
  --plan-records reports/download_plan/download_plan_records.jsonl \
  --output-dir reports/release_date_backfill/netgear_vendor_backfill_20260610 \
  --name netgear_vendor_backfill_20260610 \
  --as-of-date 2026-06-10 \
  --request-delay-seconds 0.1 \
  --min-confidence 0.7
```

The NETGEAR runner queries `sw_nfb_downloadCenterController.getProductDetailSection`
once per product token and matches firmware rows by exact download URL,
filename, and version. It then fuses:

- exact API `ReleaseDate` values with high confidence
- release-note KB pages when the article text contains an explicit release or
  publication date
- ZIP package metadata for embedded release-note files, such as
  `*_Release_Notes.html`, as vendor-package evidence

KB `Last Updated` timestamps are retained as low-confidence candidates because
they often reflect support-site maintenance rather than firmware publication.
They do not enter the conservative manifest at the default `--min-confidence
0.7`.

## Evidence Validation and Sensitivity

Publication measurements should make date assumptions explicit. The NETGEAR
runner therefore has companion evaluation commands for validation, unresolved
row triage, and RQ4 sensitivity analysis.

Validate ZIP release-note timestamps against NETGEAR rows that already have an
independent known date:

```bash
firmtrace netgear-zip-date-eval \
  --manifest reports/release_date_backfill/expanded_10vendor_selected_manifest_final_20260607/selected_component_manifest.backfilled.jsonl \
  --output-dir reports/evaluation/netgear_zip_date_validation \
  --name netgear_zip_date_validation_known_dates_20260610 \
  --as-of-date 2026-06-10
```

Rows whose current date source is `netgear_zip_release_note_mtime` are excluded
by default, so the validation is not self-confirming. The output reports exact,
within-1-day, within-7-day, within-30-day, and over-30-day agreement buckets.

Classify NETGEAR rows that still lack a release date:

```bash
firmtrace netgear-missing-date-triage \
  --backfill-rows reports/release_date_backfill/netgear_vendor_backfill_full_20260610/netgear_release_date_backfill.jsonl \
  --manifest reports/release_date_backfill/netgear_vendor_backfill_full_20260610/selected_component_manifest.netgear_backfilled.jsonl \
  --plan-records reports/download_plan/download_plan_records.jsonl \
  --output-dir reports/evaluation/netgear_missing_date_triage \
  --name netgear_missing_date_triage_20260610
```

The triage keeps every unresolved row and assigns a reason category such as
`non_firmware_auxiliary_package`, `low_confidence_only`,
`zip_without_release_note_mtime`, or `api_unmatched_no_vendor_evidence`.

Compare patch-delay summaries across date-evidence policies:

```bash
firmtrace patch-delay-sensitivity \
  --variant conservative_release_backfill reports/measurements/expanded_10vendor_confirmed_release_backfilled_20260607/csv/rq4_vendor_patch_delay.csv \
  --variant netgear_zip_release_note_mtime reports/measurements/expanded_10vendor_confirmed_netgear_backfilled_20260610/csv/rq4_vendor_patch_delay.csv \
  --output-dir reports/evaluation/patch_delay_sensitivity \
  --name patch_delay_sensitivity_netgear_zip_20260610
```

The first `--variant` is the baseline. The generated CSVs include per-vendor
metric deltas so RQ4 can report whether conservative, ZIP-mtime, or
low-confidence HTTP `Last-Modified` policies change the conclusions.
