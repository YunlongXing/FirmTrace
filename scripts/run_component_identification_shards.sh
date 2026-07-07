#!/usr/bin/env bash
set -euo pipefail

usage() {
  cat <<'EOF'
Usage:
  run_component_identification_shards.sh \
    --manifest PATH/component_manifest.jsonl \
    --output-root PATH/component_runs/run_shards \
    --vendors-file PATH/vendors.txt \
    [--firmtrace-bin PATH/firmtrace] \
    [--parallelism 3]

Runs Phase 3 component identification as one shard per vendor, then merges the
finished shard artifacts into a standard component run.
EOF
}

MANIFEST=""
OUTPUT_ROOT=""
VENDORS_FILE=""
FIRMTRACE_BIN="${FIRMTRACE_BIN:-firmtrace}"
PARALLELISM="${PARALLELISM:-3}"
MIN_CONFIDENCE="${MIN_CONFIDENCE:-0.0}"
MAX_FILE_SIZE="${MAX_FILE_SIZE:-20971520}"
MAX_STRING_FILES="${MAX_STRING_FILES:-50000}"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --manifest)
      MANIFEST="$2"
      shift 2
      ;;
    --output-root)
      OUTPUT_ROOT="$2"
      shift 2
      ;;
    --vendors-file)
      VENDORS_FILE="$2"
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

if [[ -z "$MANIFEST" || -z "$OUTPUT_ROOT" || -z "$VENDORS_FILE" ]]; then
  usage >&2
  exit 2
fi

if [[ ! -f "$MANIFEST" ]]; then
  echo "Missing component manifest: $MANIFEST" >&2
  exit 1
fi

if [[ ! -f "$VENDORS_FILE" ]]; then
  echo "Missing vendors file: $VENDORS_FILE" >&2
  exit 1
fi

mkdir -p "$OUTPUT_ROOT/logs" "$OUTPUT_ROOT/shards" "$OUTPUT_ROOT/merged"

slugify() {
  printf '%s' "$1" | tr '[:upper:]' '[:lower:]' | sed -E 's/[^a-z0-9]+/-/g; s/^-+//; s/-+$//'
}

run_vendor() {
  local vendor="$1"
  local slug
  slug="$(slugify "$vendor")"
  local out_dir="$OUTPUT_ROOT/shards/vendor_$slug"
  local log_file="$OUTPUT_ROOT/logs/vendor_$slug.log"

  if [[ -f "$out_dir/component_identification_run_summary.json" ]]; then
    echo "[$(date -Is)] skip existing vendor=$vendor out=$out_dir"
    return 0
  fi

  mkdir -p "$out_dir"
  echo "[$(date -Is)] start vendor=$vendor out=$out_dir"
  "$FIRMTRACE_BIN" identify-components-manifest \
    --manifest "$MANIFEST" \
    --output-dir "$out_dir" \
    --name "component_identification_$slug" \
    --vendor "$vendor" \
    --min-confidence "$MIN_CONFIDENCE" \
    --max-file-size "$MAX_FILE_SIZE" \
    --max-string-files "$MAX_STRING_FILES" \
    > "$log_file" 2>&1
  echo "[$(date -Is)] done vendor=$vendor out=$out_dir"
}

export MANIFEST OUTPUT_ROOT FIRMTRACE_BIN MIN_CONFIDENCE MAX_FILE_SIZE MAX_STRING_FILES
export -f slugify run_vendor

xargs -r -d '\n' -P "$PARALLELISM" -I '{}' bash -lc 'run_vendor "$@"' _ '{}' < "$VENDORS_FILE"

RUN_ARGS=()
while IFS= read -r run_dir; do
  RUN_ARGS+=(--run-dir "$run_dir")
done < <(find "$OUTPUT_ROOT/shards" -mindepth 1 -maxdepth 1 -type d -name 'vendor_*' | sort)

"$FIRMTRACE_BIN" component-merge-runs \
  "${RUN_ARGS[@]}" \
  --output-dir "$OUTPUT_ROOT/merged" \
  --name "$(basename "$OUTPUT_ROOT")_merged"

echo "[$(date -Is)] component shard run finished"
echo "output_root=$OUTPUT_ROOT"
echo "merged_dir=$OUTPUT_ROOT/merged"
