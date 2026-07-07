#!/usr/bin/env bash
set -euo pipefail

usage() {
  cat <<'EOF'
Usage:
  run_extraction_shards.sh \
    --shards-jsonl PATH/extraction_shards.jsonl \
    --output-root PATH/extraction_runs/run_name \
    --extraction-root PATH/extracted/run_name \
    [--firmtrace-bin PATH/firmtrace] \
    [--parallelism 1] \
    [--min-free-gb 500]

Runs Phase 2 cheap extraction for each shard manifest. The script checks free
space before launching each shard and stops launching new shards when the
filesystem drops below --min-free-gb.
EOF
}

SHARDS_JSONL=""
OUTPUT_ROOT=""
EXTRACTION_ROOT=""
FIRMTRACE_BIN="${FIRMTRACE_BIN:-firmtrace}"
PARALLELISM="${PARALLELISM:-1}"
MIN_FREE_GB="${MIN_FREE_GB:-500}"
MAX_DEPTH="${MAX_DEPTH:-4}"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --shards-jsonl)
      SHARDS_JSONL="$2"
      shift 2
      ;;
    --output-root)
      OUTPUT_ROOT="$2"
      shift 2
      ;;
    --extraction-root)
      EXTRACTION_ROOT="$2"
      shift 2
      ;;
    --firmtrace-bin)
      FIRMTRACE_BIN="$2"
      shift 2
      ;;
    --parallelism)
      PARALLELISM="$2"
      shift 2
      ;;
    --min-free-gb)
      MIN_FREE_GB="$2"
      shift 2
      ;;
    --help|-h)
      usage
      exit 0
      ;;
    *)
      echo "Unknown argument: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

if [[ -z "$SHARDS_JSONL" || -z "$OUTPUT_ROOT" || -z "$EXTRACTION_ROOT" ]]; then
  usage >&2
  exit 2
fi

if [[ ! -f "$SHARDS_JSONL" ]]; then
  echo "Missing shards JSONL: $SHARDS_JSONL" >&2
  exit 1
fi

mkdir -p "$OUTPUT_ROOT/logs" "$OUTPUT_ROOT/status" "$EXTRACTION_ROOT"

free_gb_for_path() {
  local path="$1"
  df -BG "$path" | awk 'NR==2 {gsub("G", "", $4); print $4}'
}

run_shard() {
  local shard_json="$1"
  local shard_name manifest vendor
  shard_name="$(python3 -c 'import json,sys; r=json.loads(sys.argv[1]); print(r["shard_name"])' "$shard_json")"
  manifest="$(python3 -c 'import json,sys; r=json.loads(sys.argv[1]); print(r["manifest_jsonl"])' "$shard_json")"
  vendor="$(python3 -c 'import json,sys; r=json.loads(sys.argv[1]); print(r.get("vendor","UNKNOWN"))' "$shard_json")"
  local out_dir="$OUTPUT_ROOT/$shard_name"
  local root_dir="$EXTRACTION_ROOT/$shard_name"
  local log_file="$OUTPUT_ROOT/logs/$shard_name.log"
  local done_file="$OUTPUT_ROOT/status/$shard_name.done"
  local skipped_file="$OUTPUT_ROOT/status/$shard_name.skipped_low_space"

  if [[ -f "$done_file" || -f "$out_dir/extraction_manifest_run_summary.json" ]]; then
    echo "[$(date -Is)] skip existing shard=$shard_name vendor=$vendor"
    return 0
  fi

  local free_gb
  free_gb="$(free_gb_for_path "$EXTRACTION_ROOT")"
  if (( free_gb < MIN_FREE_GB )); then
    echo "[$(date -Is)] stop low_space shard=$shard_name free_gb=$free_gb min_free_gb=$MIN_FREE_GB" | tee "$skipped_file"
    return 75
  fi

  mkdir -p "$out_dir" "$root_dir"
  echo "[$(date -Is)] start shard=$shard_name vendor=$vendor free_gb=$free_gb"
  "$FIRMTRACE_BIN" extract-manifest \
    --manifest "$manifest" \
    --output-dir "$out_dir" \
    --extraction-root "$root_dir" \
    --name "$shard_name" \
    --no-binwalk \
    --max-depth "$MAX_DEPTH" \
    > "$log_file" 2>&1
  touch "$done_file"
  echo "[$(date -Is)] done shard=$shard_name vendor=$vendor"
}

export OUTPUT_ROOT EXTRACTION_ROOT FIRMTRACE_BIN MIN_FREE_GB MAX_DEPTH
export -f free_gb_for_path run_shard

set +e
xargs -r -d '\n' -P "$PARALLELISM" -I '{}' bash -lc 'run_shard "$@"' _ '{}' < "$SHARDS_JSONL"
status=$?
set -e

python3 - "$OUTPUT_ROOT" <<'PY'
import csv
import json
import pathlib
import sys

root = pathlib.Path(sys.argv[1])
rows = []
for out in sorted(root.iterdir()):
    if not out.is_dir() or out.name in {"logs", "status"}:
        continue
    summary = out / "extraction_manifest_run_summary.json"
    if summary.exists():
        data = json.loads(summary.read_text())
        rows.append({
            "shard": out.name,
            "total": data.get("total"),
            "full": data.get("full"),
            "partial": data.get("partial"),
            "failed": data.get("failed"),
            "success_rate": data.get("success_rate"),
            "usable_rate": data.get("usable_rate"),
        })
path = root / "shard_extraction_progress.csv"
with path.open("w", newline="", encoding="utf-8") as handle:
    writer = csv.DictWriter(handle, fieldnames=["shard", "total", "full", "partial", "failed", "success_rate", "usable_rate"])
    writer.writeheader()
    writer.writerows(rows)
print(f"wrote {path}")
PY

exit "$status"
