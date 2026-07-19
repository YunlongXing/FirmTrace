# Scale-to-10k Firmware Expansion Runbook

This runbook records the operational plan for expanding the FIRMTRACE
date-fixed paper baseline from 4,962 analyzed firmware releases toward 10,000.

## Inputs

- Current analyzed timeline:
  `timelines/scale_gt5000_signature_expanded_plus_synology_success211_plus_ubiquiti_escalation_precision_filtered_datefix_userspace_confirmed_dated_20260626`
- Expansion plan:
  `scale_expansion_plan/datefix_to_10k_analyzed_20260626`
- Selected metadata records:
  `firmware_expansion_selected_records.jsonl`
- Selected-record SQLite DB:
  `selected_records.sqlite`
- Download plan:
  `download_plan/scale10k_datefix_selected_20260626`

## Target

The expansion plan selects 6,718 additional firmware records. With an expected
75% materialization/extraction/component-identification success rate, this is
intended to add about 5,038 analyzed releases and reach 10,000 total analyzed
firmware releases.

## Execution Placement

Run download materialization and cheap extraction on the 129 node because these
steps do not require sudo and the node has enough storage for large firmware
blobs. Reserve the 100 node for later escalation cases that need privileged
filesystem tooling.

## Materialization

Use `scripts/run_scale10k_materialization.sh` to run one materialization job per
vendor with bounded parallelism. The script writes vendor-level logs, download
QA artifacts, and the Phase 2 extraction input manifest.

Example:

```bash
BASE=/home/dragon/firmtrace_experiments/reports/metadata_baseline_v2_plus_vendor_expansion_20260606
RUN=scale10k_datefix_selected_20260626
FIRMTRACE=/home/dragon/firmtrace_experiments/FIRMTRACE/.venv/bin/firmtrace

bash /home/dragon/firmtrace_experiments/FIRMTRACE/scripts/run_scale10k_materialization.sh \
  --jobs "$BASE/download_plan/$RUN/download_jobs.jsonl" \
  --plan-records "$BASE/download_plan/$RUN/download_plan_records.jsonl" \
  --run-root "$BASE/download_runs/$RUN" \
  --qa-dir "$BASE/download_qa/$RUN" \
  --manifest-dir "$BASE/extraction_input_manifests/$RUN" \
  --firmtrace-bin "$FIRMTRACE" \
  --parallelism 4 \
  --timeout 120
```

## Monitoring

The recommended tmux session name is `firmtrace_scale10k_materialize`.

```bash
tmux attach -t firmtrace_scale10k_materialize
tail -f "$BASE/download_runs/$RUN/logs/vendor_qnap.log"
```

After completion, inspect:

- `$BASE/download_qa/$RUN/download_qa_summary.json`
- `$BASE/download_qa/$RUN/download_vendor_summary.csv`
- `$BASE/extraction_input_manifests/$RUN/extraction_input_manifest.jsonl`

## Next Step

After materialization QA stabilizes, run Phase 2 cheap extraction on the
generated extraction manifest. Send failed or unsupported filesystem classes to
the 100 node for binwalk/privileged escalation.
