# Firmware Extraction Pipeline

## Goal

Phase 2 maximizes firmware extraction coverage while preserving every failed
attempt. A firmware image that cannot be unpacked is still stored with status,
failure reason, detected filesystem type, and zero extracted files.

## Firmware Download Materialization Plan

Before extraction, convert the frozen metadata baseline into an explicit
download materialization plan. This step does not download firmware. It assigns
each firmware record a stable local blob path, groups records into vendor
batches, deduplicates known identical SHA-256 blobs, and records the validation
policy that the downloader must enforce.

```bash
firmtrace --db baselines/metadata_baseline_v2_20260602.sqlite download-plan \
  --output-dir reports/metadata_baseline_v2_20260602/download_plan \
  --blob-root data/firmware_blobs/metadata_baseline_v2_20260602 \
  --name metadata_baseline_v2_20260602_download_plan \
  --batch-size 100
```

The plan writes:

- `download_plan_manifest.json`: plan metadata, aggregate counts, validation
  policy, and output paths
- `download_plan_records.jsonl` / `.csv`: one row per firmware record, including
  `record_id`, expected hash/size, target path, batch id, and download action
- `download_jobs.jsonl` / `.csv`: one row per unique blob download job
- `vendor_download_summary.csv`: per-vendor record, job, batch, and known-size
  counts
- `download_batches.csv`: batch-level job counts and estimated known-size bytes
- `materialization_plan.md`: human-readable execution plan

Execution policy for the later downloader:

- write to `target_path + ".part"` and atomically rename after validation
- always compute SHA-256 and file size after download
- require an exact SHA-256 match when metadata provides `sha256`
- record file-size mismatches when metadata provides `file_size`
- preserve failed downloads with HTTP status, failure reason, retry count, and
  original metadata row
- use conservative concurrency by default: 4 global workers and 1 worker per
  vendor

## Firmware Download Materialization Executor

The executor consumes `download_jobs.jsonl` and writes immutable run evidence.

For very large vendors, first derive a bounded subset of the generated download
plan. This keeps materialization reproducible when a full vendor plan exceeds
the disk budget:

```bash
firmtrace download-select-jobs \
  --jobs reports/vendor/download_plan/download_jobs.jsonl \
  --output-dir reports/vendor/download_selection_small \
  --max-jobs 500 \
  --max-job-bytes 26214400 \
  --byte-budget 10737418240
```

Selectors can also constrain URL patterns when a vendor mixes lightweight
patches and full firmware images:

```bash
firmtrace download-select-jobs \
  --jobs reports/vendor/download_plan/download_jobs.jsonl \
  --output-dir reports/vendor/download_selection_release \
  --url-contains /DSM/release/ \
  --url-exclude debug \
  --max-jobs 100 \
  --byte-budget 32212254720
```

The selected `download_jobs.jsonl` has the same schema as the full plan and can
be passed directly to `download-materialize`.
It is resume-safe at the completed-file level: if `target_path` already exists,
the executor validates the local file and records `SKIPPED_EXISTING` instead of
fetching it again. Failed or mismatched downloads are preserved separately and
never promoted to the canonical target path. The executor also rejects obvious
HTML/login/OAuth responses, even when no expected SHA-256 is available, so
authentication pages are not mistaken for firmware blobs.

Dry-run the first 50 jobs:

```bash
firmtrace download-materialize \
  --jobs reports/metadata_baseline_v2_20260602/download_plan/download_jobs.jsonl \
  --output-dir reports/metadata_baseline_v2_20260602/download_runs/dry_run_50 \
  --max-jobs 50 \
  --dry-run
```

Run a conservative 50-job pilot:

```bash
firmtrace download-materialize \
  --jobs reports/metadata_baseline_v2_20260602/download_plan/download_jobs.jsonl \
  --output-dir reports/metadata_baseline_v2_20260602/download_runs/pilot_50 \
  --max-jobs 50 \
  --timeout 60 \
  --retry-limit 3 \
  --retry-backoff 5,30,120
```

Run one vendor batch:

```bash
firmtrace download-materialize \
  --jobs reports/metadata_baseline_v2_20260602/download_plan/download_jobs.jsonl \
  --output-dir reports/metadata_baseline_v2_20260602/download_runs/netgear_0001 \
  --vendor NETGEAR \
  --batch-id netgear-0001
```

The executor writes:

- `download_run_summary.json`: selected job count, completed/failed counts,
  byte totals, filters, execution parameters, and output paths
- `download_results.jsonl` / `.csv`: one row per attempted job with status,
  attempts, HTTP status, expected and actual hash/size, preserved failed path,
  and failure reason
- `download_vendor_summary.csv`: per-vendor download, skip, mismatch, failure,
  and byte totals
- `download_run_summary.md`: human-readable run report

Statuses:

- `DOWNLOADED`: blob fetched, validated, and atomically moved to `target_path`
- `SKIPPED_EXISTING`: `target_path` already exists and passed validation
- `HASH_MISMATCH`: expected SHA-256 did not match; downloaded bytes preserved
  outside the canonical target path
- `CONTENT_REJECTED`: payload looks like HTML, login, or OAuth content rather
  than firmware; downloaded bytes are preserved outside the canonical target
  path
- `FAILED`: network, HTTP, or stream failure; partial bytes are preserved when
  available
- `DRY_RUN`: selected for execution but no network request was made

## Download QA and Scaling Plan

After each pilot, generate an aggregate QA report over the run directories that
should count toward the current baseline. This folds repeated observations of
the same job into one final state, preferring usable materialized blobs and
preserving precise remediation signals such as `CONTENT_REJECTED`.

```bash
firmtrace download-qa \
  --jobs reports/metadata_baseline_v2_20260602/download_plan/download_jobs.jsonl \
  --run-dir reports/metadata_baseline_v2_20260602/download_runs/max_jobs_500 \
  --run-dir reports/metadata_baseline_v2_20260602/download_runs/vendor_pilots_50/netgear \
  --output-dir reports/metadata_baseline_v2_20260602/download_qa \
  --name metadata_baseline_v2_20260602_download_qa
```

The QA step writes:

- `download_qa_summary.json`: aggregate observed/completed/failed counts
- `download_qa_vendor_summary.csv`: per-vendor failure rate, size mismatch
  rate, and materialized bytes
- `download_qa_status_by_vendor.csv`: status distribution by vendor
- `download_qa_failures.csv`: all non-materialized terminal states
- `download_qa_auth_required.csv`: rejected login/OAuth/HTML payloads
- `download_qa_size_mismatches.csv`: expected versus actual size drift
- `download_qa_materialized_jobs.jsonl`: unique jobs ready for extraction
- `download_full_run_strategy.csv`: recommended next step per vendor
- `download_qa.md`: human-readable pilot report

The strategy file is the gate for scaling from 50-job pilots to 500-job pilots
and full vendor runs. Vendors with high content rejection rates should be fixed
at the connector/authentication layer before running at full scale.

## Extraction Input Manifest

Phase 2 starts from a record-level manifest of successfully materialized blobs.
This manifest maps every original firmware record back to the local blob path,
including records that reuse the same download job. Failed firmware records are
not discarded; they remain visible in the download QA failure tables and can be
retried after connector fixes.

```bash
firmtrace extraction-input-manifest \
  --plan-records reports/metadata_baseline_v2_20260602/download_plan/download_plan_records.jsonl \
  --run-dir reports/metadata_baseline_v2_20260602/download_runs/max_jobs_500 \
  --run-dir reports/metadata_baseline_v2_20260602/download_runs/vendor_pilots_50/netgear \
  --output-dir reports/metadata_baseline_v2_20260602/extraction_input_manifest \
  --name metadata_baseline_v2_20260602_extraction_inputs
```

The manifest step writes:

- `extraction_input_manifest.jsonl` / `.csv`: one row per materialized firmware
  record with `record_id`, `job_id`, vendor/product/model/version, local
  `target_path`, actual hash/size, expected hash/size, materialization status,
  and source run directory
- `extraction_input_manifest.json`: JSON wrapper for downstream batch systems
- `extraction_input_vendor_summary.csv`: record rows, unique jobs, duplicate
  rows, size mismatches, and byte totals per vendor
- `extraction_input_manifest_summary.json` and `.md`: reproducibility metadata

## Manifest-Driven Extraction Runs

Use `extract-manifest` for pilots and full extraction runs. It consumes the
record-level materialized manifest, extracts each local firmware blob, and
writes run artifacts without discarding failed inputs.

Run a 100-record round-robin pilot across vendors:

```bash
firmtrace extract-manifest \
  --manifest reports/metadata_baseline_v2_20260602/extraction_input_manifest_scale_500_full_20260602/extraction_input_manifest.jsonl \
  --output-dir reports/metadata_baseline_v2_20260602/extraction_runs/pilot_100 \
  --extraction-root extracted/metadata_baseline_v2_20260602/pilot_100 \
  --limit 100 \
  --sample-strategy round-robin \
  --binwalk-timeout 300
```

For a fast smoke test that exercises only standard-library recursive archives
and embedded filesystem fallback, add `--no-binwalk`.

The extraction run writes:

- `extraction_manifest_run_summary.json`: selected count, FULL/PARTIAL/FAILED
  counts, success rate, extracted file totals, execution parameters, and output
  paths
- `extraction_results.jsonl` / `.csv`: one row per firmware record with
  vendor/product/model/version, source blob path, status, failure reason,
  filesystem type, file count, extracted size, and output directory
- `selected_manifest.jsonl` / `.csv`: the exact input subset used for the run
- `extraction_success_by_vendor.csv`: success rate per vendor
- `extraction_success_by_filesystem.csv`: success rate per detected filesystem
- `extraction_failures.csv`: failed rows with failure reasons
- `extraction_manifest_run.md`: human-readable run report

When a writable experiment database should receive extraction rows, pass
`--store --db path/to/experiment.sqlite`. For immutable metadata baselines,
prefer artifact-only pilot runs and import/store selected results after QA.

## QNAP Inner Payload Second Stage

QNAP full firmware often appears as an outer ZIP containing one large QFIX or
encrypted `.img` payload. The generic archive pass can unpack the ZIP, but it
may stop before the component-bearing files. The QNAP second-stage extractor is
vendor-specific and does not execute vendor shell scripts.

Handled payloads:

- QFIX shell wrappers: parse the embedded `dd if=${0} bs=N skip=M | tar zx`
  command, seek to `N * M`, and safely extract the gzip tar payload.
- QNAP encrypted `.img`: parse the `icpnas` footer, use a local PC1 helper with
  `QNAPNASVERSION4` or `QNAPNASVERSION5`, validate that the decrypted output is
  gzip, then safely extract the resulting tarball.
- Deferred inner files: `.ubi` / `.ubifs` payloads are preserved and counted as
  escalation targets for a node with UBIFS tooling.
- QNAP UBI payloads: after `ubireader_extract_files`, QNAP stores another
  payload layer under `rootfs2/boot` (`rootfs2.tgz`, `rootfs_ext.tgz`, and
  `qpkg.tar`). Use `scripts/run_qnap_ubi_payload_second_stage.py` to expand
  these into component-bearing userspace trees before Phase 3.

Run the focused second-stage extractor over QNAP rows:

```bash
firmtrace qnap-inner-extract-manifest \
  --manifest reports/metadata_baseline_v2_20260602/extraction_input_manifest/extraction_input_manifest.jsonl \
  --output-dir reports/metadata_baseline_v2_20260602/extraction_runs/qnap_inner_second_stage \
  --extraction-root extracted/metadata_baseline_v2_20260602/qnap_inner_second_stage \
  --pc1-path /path/to/PC1
```

The command writes standard Phase 2 artifacts, including
`extraction_results.jsonl`, so the output directory can be passed directly to
`component-input-manifest`. QNAP-specific columns record candidate counts,
QFIX payloads, encrypted images, decrypted images, deferred payloads, and
failure reasons.

For deferred UBI payloads that have already been extracted with `ubi-reader`,
run the second-stage payload expander:

```bash
PYTHONPATH=src python3 scripts/run_qnap_ubi_payload_second_stage.py \
  --input-results reports/metadata_baseline_v2_20260602/extraction_runs/qnap_ubi/extraction_results.jsonl \
  --output-dir reports/metadata_baseline_v2_20260602/extraction_runs/qnap_ubi_payload_second_stage \
  --extraction-root extracted/metadata_baseline_v2_20260602/qnap_ubi_payload_second_stage \
  --name qnap_ubi_payload_second_stage
```

The second-stage runner writes a standard `extraction_results.jsonl` and
`extraction_manifest_run_summary.json`, so it can be fed into the normal
`component-input-manifest` command.

The general `extract` and `extract-manifest` commands also accept
`--qnap-pc1-path`. When the helper is unavailable, encrypted `.img` records are
preserved with an explicit failure reason instead of being discarded.

## Scheduled Extraction Runs

Use `extract-scheduled` for large runs where full recursive binwalk would be too
expensive for every firmware image. The scheduler runs:

1. cheap pass: recursive archive extraction and embedded filesystem fallback
   with binwalk disabled
2. binwalk escalation: only records that failed, remained `UNKNOWN`, or match a
   priority vendor selected with `--escalate-vendor`
3. best-result merge: prefer FULL over PARTIAL over FAILED, and prefer the
   binwalk result when it adds a more specific filesystem/container type

Example:

```bash
firmtrace extract-scheduled \
  --manifest reports/metadata_baseline_v2_20260602/extraction_input_manifest_scale_500_full_20260602/extraction_input_manifest.jsonl \
  --output-dir reports/metadata_baseline_v2_20260602/extraction_runs/scheduled_full \
  --extraction-root extracted/metadata_baseline_v2_20260602/scheduled_full \
  --sample-strategy first \
  --escalate-vendor Linksys \
  --escalation-sample-strategy round-robin \
  --binwalk-timeout 300
```

The scheduled run writes:

- `cheap_pass/`: complete artifact set from the cheap pass
- `binwalk_escalation/`: complete artifact set for escalated records
- `escalation_candidates.jsonl` / `.csv`: exact records selected for binwalk
  and their reasons (`failed`, `unknown_filesystem`, `priority_vendor`)
- `scheduled_best_results.jsonl` / `.csv`: one best row per input record with
  the selected stage and both cheap/binwalk status fields preserved
- `scheduled_success_by_vendor.csv`
- `scheduled_success_by_filesystem.csv`
- `scheduled_extraction_summary.json` and `.md`

This allows the full dataset to get cheap coverage first while reserving
binwalk for the rows where it changes the measurement outcome.

## Batch QA Reports

After vendor-batched runs finish, aggregate their scheduled best results before
starting a much larger vendor. This produces a stable metadata baseline for the
extraction experiment and highlights systematic partial-extraction causes such
as repeated SquashFS offsets.

```bash
firmtrace extraction-batch-report \
  --run-dir reports/metadata_baseline_v2_20260602/extraction_runs/vendor_batches_20260603/zyxel \
  --run-dir reports/metadata_baseline_v2_20260602/extraction_runs/vendor_batches_20260603/d_link \
  --run-dir reports/metadata_baseline_v2_20260602/extraction_runs/vendor_batches_20260603/belkin \
  --run-dir reports/metadata_baseline_v2_20260602/extraction_runs/vendor_batches_20260603/linksys \
  --run-dir reports/metadata_baseline_v2_20260602/extraction_runs/vendor_batches_20260603/netgear \
  --run-dir reports/metadata_baseline_v2_20260602/extraction_runs/vendor_batches_20260603/tp_link \
  --output-dir reports/metadata_baseline_v2_20260602/extraction_analysis/vendor_batches_20260603 \
  --name vendor_batches_20260603 \
  --focus-vendor TP-Link
```

The report writes:

- `batch_summary.csv`: one row per run directory
- `extraction_by_vendor.csv`: FULL/PARTIAL/FAILED counts and rates per vendor
- `extraction_by_filesystem.csv`: extraction coverage per filesystem/container
- `extraction_by_vendor_filesystem.csv`: vendor and filesystem cross-tab
- `nonfull_failure_reasons.csv`: grouped PARTIAL/FAILED reasons
- `partial_offset_clusters.csv`: repeated offset failures with product/model
  concentration, useful for TP-Link SquashFS root-cause analysis
- `<name>.json` and `<name>.md`: reproducible manifest and human-readable
  summary

## Archive Sync Between Execution and Storage Nodes

For large extraction experiments, keep privileged extraction on a sudo-capable
execution node and move stable artifacts to a high-capacity archive node after
each batch. The execution node needs tools such as `binwalk`, `unsquashfs`, and
MTD/JFFS2/UBIFS helpers; the archive node only needs enough space to preserve
the baseline evidence.

Recommended split:

- execution node: firmware extraction, temporary expanded filesystems, toolchain
  maintenance, and batch-level QA
- archive node: metadata baseline DBs, firmware blobs, extraction run reports,
  component/SBOM outputs, measurement CSVs, figures, logs, checksums, and DONE
  markers

Generate a plan without transferring data:

```bash
firmtrace archive-sync \
  --run-dir reports/metadata_baseline_v2_20260602/extraction_runs/pilot_100_binwalk_20260602 \
  --destination user@archive.example.org:/path/to/firmtrace_archive/metadata_baseline \
  --output-dir reports/metadata_baseline_v2_20260602/archive_sync/pilot_100_binwalk_20260602 \
  --include-firmware \
  --firmware-root /home/dragon/firmtrace_experiments/firmware_blobs/metadata_baseline_v2_20260602 \
  --include-extracted-policy none
```

The command writes:

- `archive_sync_plan.json`: complete transfer plan and execution status
- `archive_sync_items.jsonl` / `.csv`: one rsync item per report directory,
  firmware blob, or selected extracted tree
- `archive_sync_checksums.jsonl`: SHA-256 evidence for report files and
  firmware blobs
- `archive_sync_firmware_files.txt`: relative firmware paths used by a batched
  `rsync --files-from` transfer, avoiding one SSH password prompt per firmware
  file
- `archive_sync_extracted_files.txt`: relative extracted tree paths used by a
  batched recursive `rsync --files-from` transfer when selected extracted
  outputs share the same extraction root
- `archive_sync_commands.sh`: executable rsync command list
- `archive_sync.md`: human-readable transfer report
- `ARCHIVE_SYNC_DONE.json`: written only after a successful non-dry-run execute

When the extraction root is inferred from `scheduled_extraction_summary.json`,
batched extracted-tree commands preserve the run context from
`extraction_runs/<batch>/<run>`. For example, a run directory ending in
`extraction_runs/vendor_batches_20260603/asus_remaining_after500` archives its
expanded trees under
`extracted/vendor_batches_20260603/asus_remaining_after500/` while keeping the
`--files-from` entries relative to the local extraction root. Inspect
`archive_sync_commands.jsonl` before execution to confirm this destination
prefix.

Run the transfer only after inspecting the plan:

```bash
firmtrace archive-sync \
  --run-dir reports/metadata_baseline_v2_20260602/extraction_runs/pilot_100_binwalk_20260602 \
  --destination user@archive.example.org:/path/to/firmtrace_archive/metadata_baseline \
  --output-dir reports/metadata_baseline_v2_20260602/archive_sync/pilot_100_binwalk_20260602 \
  --include-firmware \
  --firmware-root /home/dragon/firmtrace_experiments/firmware_blobs/metadata_baseline_v2_20260602 \
  --include-extracted-policy none \
  --execute
```

During `--execute`, FIRMTRACE creates missing destination directories before
each `rsync` call. This keeps a fresh archive root from failing on nested paths
such as `reports/extraction_runs/<run>`.

Use `--include-extracted-policy failed`, `sample`, `failed-and-sample`, or `all`
only when the expanded filesystem trees are needed for reproduction. In the
default `none` mode, the workflow archives raw firmware and extraction evidence
but leaves expanded trees on the execution node for cleanup after downstream
SBOM/component extraction finishes.

If an older archive was created before run-prefixed extracted-tree destinations
were enabled, generate a dry-run migration plan before moving anything:

```bash
firmtrace archive-reindex-plan \
  --run-dir reports/metadata_baseline_v2_20260602/extraction_runs/vendor_batches_20260603/asus_remaining_after500 \
  --archive-root /home/dragon/firmtrace_archive/metadata_baseline_v2_20260602 \
  --output-dir reports/metadata_baseline_v2_20260602/archive_reindex/vendor_batches_20260603 \
  --legacy-root extracted
```

The resulting `archive_reindex_apply.sh` is intended to run on the archive
node. It defaults to `DRY_RUN=1`, printing `MOVE`, `SKIP`, and `MISSING`
actions. Set `DRY_RUN=0` only after the dry-run output has been reviewed.

## Pipeline

```mermaid
flowchart LR
  FW["Firmware File"] --> Detect["Filesystem Detection"]
  FW --> Binwalk["Binwalk -Me"]
  FW --> Recursive["Recursive Archive Extraction"]
  Recursive --> Embedded["Embedded SquashFS Fallback"]
  Binwalk --> Output["Extraction Output"]
  Recursive --> Output
  Embedded --> Output
  Output --> Summary["ExtractionResult"]
  Detect --> Summary
  Summary --> SQLite["firmware_extractions"]
```

The pipeline combines:

- binwalk recursive extraction when `binwalk` is installed
- standard-library recursive extraction for TAR, GZIP, ZIP, and ASCII CPIO
- embedded SquashFS carving with `unsquashfs -offset` when binwalk is absent or
  unavailable
- filesystem/archive detection by magic bytes, with `file(1)` as a fallback
- JBOOT vendor container signatures from binwalk output
- SQLite persistence for all extraction attempts

The embedded fallback first unwraps vendor ZIP/TAR/GZIP containers, then scans
the recovered firmware blobs for SquashFS magic offsets. Successful
`unsquashfs` runs contribute files and set the effective filesystem type to
`SQUASHFS`. Failed candidate offsets are preserved in extraction metadata, but
do not downgrade a successful extraction because byte-level magic scans can
produce false candidates inside compressed or binary data.

## Recognized Filesystems and Archives

The detector recognizes:

- `SQUASHFS`
- `CRAMFS`
- `UBIFS`
- `JFFS2`
- `EXT`
- `CPIO`
- `TAR`
- `GZIP`
- `ZIP`
- `AR` Unix ar/Debian-package style containers
- `JBOOT` vendor boot/container signatures identified from binwalk output
- `SERCOMM` vendor firmware signatures identified from binwalk output
- `COBALT` boot ROM signatures identified from binwalk output
- `SYNOLOGY_PAT` packed Synology DSM `.pat` headers with `?? ad be ef`
  magic; this is a vendor-container classification signal, not a successful
  filesystem extraction by itself

The recursive archive extractor handles `TAR`, `GZIP`, `ZIP`, `CPIO`, and `AR`.
`SERCOMM`, `COBALT`, `JBOOT`, and `SYNOLOGY_PAT` are classification signals
for failure attribution unless a nested standard archive or filesystem can also
be carved.

`UNKNOWN` now distinguishes opaque samples after escalation. When binwalk was
attempted and no known magic or binwalk signature was found, failed rows use the
failure reason `no extractor handled filesystem type UNKNOWN (no known magic or
binwalk signature)`.

## Extraction Status

`FULL`

The pipeline extracted at least one file and no extraction stage reported a
failure.

`PARTIAL`

The pipeline extracted at least one file, but one or more stages reported a
failure. For example, binwalk may fail while recursive TAR extraction still
recovers files.

`FAILED`

The pipeline extracted zero files. The original firmware is never discarded;
the database row stores `failure_reason`, `filesystem_type`, `firmware_sha256`,
and output location.

Missing optional tools, such as `binwalk`, are recorded in result metadata. A
missing binwalk binary does not downgrade a successful standard-library archive
or embedded SquashFS extraction.

## Stored Fields

Each extraction attempt is stored in `firmware_extractions`:

- `extraction_id`
- `record_id`
- `firmware_path`
- `firmware_sha256`
- `output_dir`
- `extraction_status`
- `failure_reason`
- `filesystem_type`
- `number_of_files`
- `extracted_size`
- `started_at`
- `finished_at`
- `binwalk_used`
- `recursive_depth`
- `tool_versions`
- `extracted_files_sample`
- `metadata`

## CLI

Extract one firmware:

```bash
firmtrace --db data/firmtrace.sqlite extract firmware.bin \
  --record-id fw_example \
  --output-root data/extracted
```

Extract without binwalk:

```bash
firmtrace --db data/firmtrace.sqlite extract firmware.tar \
  --no-binwalk \
  --output-root data/extracted
```

List extraction attempts:

```bash
firmtrace --db data/firmtrace.sqlite extraction-list --limit 20
```

Generate success rates per vendor:

```bash
firmtrace --db data/firmtrace.sqlite extraction-stats --group-by vendor
```

Generate success rates per filesystem:

```bash
firmtrace --db data/firmtrace.sqlite extraction-stats --group-by filesystem_type
```

The standalone evaluation script exposes the same measurement:

```bash
PYTHONPATH=src python3 scripts/extraction_success_rate.py \
  --db data/firmtrace.sqlite \
  --group-by filesystem_type \
  --format csv
```

## Evaluation Metrics

For each group, the evaluation output includes:

- `total`
- `full`
- `partial`
- `failed`
- `success_rate = (full + partial) / total`
- `full_rate = full / total`

This supports the required extraction success-rate analysis per vendor and per
filesystem.
