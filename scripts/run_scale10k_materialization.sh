#!/usr/bin/env bash
set -euo pipefail

usage() {
  cat <<'EOF'
Usage:
  run_scale10k_materialization.sh \
    --jobs PATH/download_jobs.jsonl \
    --plan-records PATH/download_plan_records.jsonl \
    --run-root PATH/download_runs/scale10k_run \
    --qa-dir PATH/download_qa/scale10k_run \
    --manifest-dir PATH/extraction_input_manifests/scale10k_run \
    [--firmtrace-bin PATH/firmtrace] \
    [--parallelism 4] \
    [--timeout 120]

Runs firmware materialization per vendor with bounded parallelism, then writes
download QA artifacts and a Phase 2 extraction input manifest.
EOF
}

JOBS=""
PLAN_RECORDS=""
RUN_ROOT=""
QA_DIR=""
MANIFEST_DIR=""
FIRMTRACE_BIN="${FIRMTRACE_BIN:-firmtrace}"
PARALLELISM="${PARALLELISM:-4}"
TIMEOUT="${TIMEOUT:-120}"
RETRY_LIMIT="${RETRY_LIMIT:-3}"
RETRY_BACKOFF="${RETRY_BACKOFF:-5,30,120}"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --jobs)
      JOBS="$2"
      shift 2
      ;;
    --plan-records)
      PLAN_RECORDS="$2"
      shift 2
      ;;
    --run-root)
      RUN_ROOT="$2"
      shift 2
      ;;
    --qa-dir)
      QA_DIR="$2"
      shift 2
      ;;
    --manifest-dir)
      MANIFEST_DIR="$2"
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
    --timeout)
      TIMEOUT="$2"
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

if [[ -z "$JOBS" || -z "$PLAN_RECORDS" || -z "$RUN_ROOT" || -z "$QA_DIR" || -z "$MANIFEST_DIR" ]]; then
  usage >&2
  exit 2
fi

if [[ ! -f "$JOBS" ]]; then
  echo "Missing jobs file: $JOBS" >&2
  exit 1
fi

if [[ ! -f "$PLAN_RECORDS" ]]; then
  echo "Missing plan records file: $PLAN_RECORDS" >&2
  exit 1
fi

mkdir -p "$RUN_ROOT" "$QA_DIR" "$MANIFEST_DIR" "$RUN_ROOT/logs"

VENDORS_FILE="$RUN_ROOT/vendors.txt"
python3 - "$JOBS" > "$VENDORS_FILE" <<'PY'
import json
import sys

vendors = set()
with open(sys.argv[1], encoding="utf-8") as handle:
    for line in handle:
        if not line.strip():
            continue
        row = json.loads(line)
        vendor = str(row.get("vendor") or "").strip()
        if vendor:
            vendors.add(vendor)
for vendor in sorted(vendors):
    print(vendor)
PY

run_vendor() {
  local vendor="$1"
  local slug
  slug="$(printf '%s' "$vendor" | tr '[:upper:]' '[:lower:]' | sed -E 's/[^a-z0-9]+/-/g; s/^-+//; s/-+$//')"
  local out_dir="$RUN_ROOT/vendor_${slug}"
  local log_file="$RUN_ROOT/logs/vendor_${slug}.log"

  if [[ -f "$out_dir/download_run_summary.json" ]]; then
    echo "[$(date -Is)] skip existing vendor=$vendor out=$out_dir"
    return 0
  fi

  echo "[$(date -Is)] start vendor=$vendor out=$out_dir"
  "$FIRMTRACE_BIN" download-materialize \
    --jobs "$JOBS" \
    --output-dir "$out_dir" \
    --vendor "$vendor" \
    --timeout "$TIMEOUT" \
    --retry-limit "$RETRY_LIMIT" \
    --retry-backoff "$RETRY_BACKOFF" \
    > "$log_file" 2>&1
  echo "[$(date -Is)] done vendor=$vendor out=$out_dir"
}

export JOBS RUN_ROOT FIRMTRACE_BIN TIMEOUT RETRY_LIMIT RETRY_BACKOFF
export -f run_vendor

xargs -r -d '\n' -P "$PARALLELISM" -I '{}' bash -lc 'run_vendor "$@"' _ '{}' < "$VENDORS_FILE"

RUN_ARGS=()
while IFS= read -r run_dir; do
  RUN_ARGS+=(--run-dir "$run_dir")
done < <(find "$RUN_ROOT" -mindepth 1 -maxdepth 1 -type d -name 'vendor_*' | sort)

"$FIRMTRACE_BIN" download-qa \
  --jobs "$JOBS" \
  "${RUN_ARGS[@]}" \
  --output-dir "$QA_DIR" \
  --name "$(basename "$QA_DIR")"

"$FIRMTRACE_BIN" extraction-input-manifest \
  --plan-records "$PLAN_RECORDS" \
  "${RUN_ARGS[@]}" \
  --output-dir "$MANIFEST_DIR" \
  --name "$(basename "$MANIFEST_DIR")"

echo "[$(date -Is)] scale materialization finished"
echo "run_root=$RUN_ROOT"
echo "qa_dir=$QA_DIR"
echo "manifest_dir=$MANIFEST_DIR"
