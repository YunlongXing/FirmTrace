#!/usr/bin/env bash
set -euo pipefail

BASE="${BASE:-/home/dragon/firmtrace_experiments/reports/metadata_baseline_v2_plus_vendor_expansion_20260606}"
REPO="${REPO:-/home/dragon/firmtrace_experiments/FIRMTRACE}"
ARCHIVE_SESSION="${ARCHIVE_SESSION:-firmtrace_scale10k_archive_cleanup}"
EXTRACT_SESSION="${EXTRACT_SESSION:-firmtrace_scale10k_phase2_remaining_cheap}"

ARCHIVE_DIR="$BASE/archives/cleanup_20260627"
SHARDS_JSONL="$BASE/extraction_input_manifests/scale10k_datefix_selected_20260626_remaining_shards_20260627/extraction_shards.jsonl"
OUTPUT_ROOT="$BASE/extraction_runs/scale10k_datefix_selected_20260626_remaining_cheap_shards_20260627"
EXTRACTION_ROOT="/home/dragon/firmtrace_experiments/extracted/metadata_baseline_v2_plus_vendor_expansion_20260606/scale10k_datefix_selected_20260626_remaining_cheap_shards_20260627"
FIRMTRACE_BIN="$REPO/.venv/bin/firmtrace"

mkdir -p "$ARCHIVE_DIR" "$OUTPUT_ROOT"

tmux kill-session -t "$ARCHIVE_SESSION" 2>/dev/null || true
tmux kill-session -t "$EXTRACT_SESSION" 2>/dev/null || true

tmux new-session -d -s "$ARCHIVE_SESSION" \
  "bash -lc 'cd \"$REPO\" && bash scripts/archive_scale10k_cleanup.sh 2>&1 | tee \"$ARCHIVE_DIR/archive_cleanup.log\"'"

tmux new-session -d -s "$EXTRACT_SESSION" \
  "bash -lc 'while tmux has-session -t \"$ARCHIVE_SESSION\" 2>/dev/null; do echo \"[runner] waiting_for_archive_cleanup \$(date -Is)\"; sleep 60; done; cd \"$REPO\" && bash scripts/run_extraction_shards.sh --shards-jsonl \"$SHARDS_JSONL\" --output-root \"$OUTPUT_ROOT\" --extraction-root \"$EXTRACTION_ROOT\" --firmtrace-bin \"$FIRMTRACE_BIN\" --parallelism 1 --min-free-gb 450 2>&1 | tee \"$BASE/extraction_runs/scale10k_datefix_selected_20260626_remaining_cheap_shards_20260627_runner.log\"'"

tmux ls
