#!/usr/bin/env bash
set -euo pipefail

BASE="${BASE:-/home/dragon/firmtrace_experiments/reports/metadata_baseline_v2_plus_vendor_expansion_20260606}"
ARCHIVE_DIR="${ARCHIVE_DIR:-$BASE/archives/cleanup_20260627}"
EXTRACTED_SMALL="${EXTRACTED_SMALL:-/home/dragon/firmtrace_experiments/extracted/metadata_baseline_v2_plus_vendor_expansion_20260606/scale10k_datefix_selected_20260626_smallvendors_cheap_20260626}"
KERNEL_ONLY="${KERNEL_ONLY:-$BASE/vulnerability_mapping/scale_gt5000_signature_expanded_precision_filtered_kernel_only_batches_20260614}"

mkdir -p "$ARCHIVE_DIR"

echo "[archive] start $(date -Is)"

if [[ -d "$EXTRACTED_SMALL" ]]; then
  small_archive="$ARCHIVE_DIR/scale10k_smallvendors_extracted_20260626.tar.zst"
  if [[ ! -f "$small_archive" ]]; then
    tar -I "zstd -T0 -3" -cf "$small_archive" -C "$(dirname "$EXTRACTED_SMALL")" "$(basename "$EXTRACTED_SMALL")"
    sha256sum "$small_archive" > "$small_archive.sha256"
  fi
  rm -rf "$EXTRACTED_SMALL"
  echo "[archive] removed_smallvendors_extracted $(date -Is)"
else
  echo "[archive] smallvendors_extracted_missing_or_already_removed $(date -Is)"
fi

if [[ -d "$KERNEL_ONLY" ]]; then
  kernel_archive="$ARCHIVE_DIR/kernel_only_mapping_raw_20260614.tar.zst"
  if [[ ! -f "$kernel_archive" ]]; then
    tar -I "zstd -T0 -3" -cf "$kernel_archive" -C "$(dirname "$KERNEL_ONLY")" "$(basename "$KERNEL_ONLY")"
    sha256sum "$kernel_archive" > "$kernel_archive.sha256"
  fi
  rm -rf \
    "$KERNEL_ONLY/batches" \
    "$KERNEL_ONLY/merged_vulnerability_mappings.csv" \
    "$KERNEL_ONLY/merged_vulnerability_mappings.jsonl"
  echo "[archive] pruned_kernel_only_raw $(date -Is)"
else
  echo "[archive] kernel_only_mapping_missing_or_already_pruned $(date -Is)"
fi

df -h /home/dragon/firmtrace_experiments
du -sh "$ARCHIVE_DIR" || true
echo "[archive] done $(date -Is)"
