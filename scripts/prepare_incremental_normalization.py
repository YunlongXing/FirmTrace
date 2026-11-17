"""Prepare an auditable, conservative observation delta for CVE mapping."""

from __future__ import annotations

import argparse
import hashlib
import json
from collections import Counter
from pathlib import Path

from firmtrace.collection.download_runs import write_json, write_jsonl
from firmtrace.vulnerabilities.versioning import is_unknown_version


TRANSIENT_FIELDS = {"normalization_index", "identification_index", "normalized_at"}


def fingerprint(row):
    # Evidence metadata and confidence remain part of observation identity.
    payload = {k: v for k, v in row.items() if k not in TRANSIENT_FIELDS}
    return hashlib.sha256(json.dumps(payload, sort_keys=True).encode()).hexdigest()


def load_rows(path):
    with Path(path).open() as handle:
        for line in handle:
            if line.strip():
                row = json.loads(line)
                if not row.get("record_id") or not row.get("canonical_id"):
                    raise ValueError(f"missing observation identity in {path}")
                yield row


def prepare(source, baseline, output):
    output = Path(output)
    output.mkdir(parents=True, exist_ok=False)
    prior = {fingerprint(row) for row in load_rows(baseline)}
    seen = set()
    kept, audit = [], []
    counts = Counter()
    for row in load_rows(source):
        counts["input_rows"] += 1
        key = fingerprint(row)
        reason = "already_in_baseline" if key in prior else "duplicate_in_batch" if key in seen else ""
        if reason:
            counts[reason] += 1
            audit.append({"reason": reason, "fingerprint": key, "source_row": row})
        else:
            kept.append(row)
            seen.add(key)
    queries = {}
    for row in kept:
        if is_unknown_version(row.get("raw_version")):
            continue
        key = tuple(str(row.get(k) or "") for k in ("canonical_id", "raw_version", "purl", "cpe"))
        item = queries.setdefault(key, {"canonical_id": key[0], "version": key[1], "purl": key[2], "cpe": key[3], "rows": 0, "vendors": set()})
        item["rows"] += 1
        item["vendors"].add(row.get("vendor", ""))
    query_rows = [{**v, "vendors": sorted(v["vendors"])} for _, v in sorted(queries.items())]
    write_jsonl(output / "normalized_top1_components.jsonl", kept)
    write_jsonl(output / "deduplication_audit.jsonl", audit)
    write_jsonl(output / "unique_query_plan.jsonl", query_rows)
    summary = {
        **dict(counts), "source": str(source), "baseline": str(baseline),
        "delta_rows": len(kept),
        "versioned_rows": sum(not is_unknown_version(r.get("raw_version")) for r in kept),
        "unknown_version_rows": sum(is_unknown_version(r.get("raw_version")) for r in kept),
        "unique_queries": len(queries),
        "deduplication_policy": "Exact observation content except run indices and normalization timestamp; changed evidence and confidence are retained.",
    }
    assert counts["input_rows"] == len(kept) + len(audit)
    write_json(output / "incremental_normalization_summary.json", summary)
    return summary


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", required=True, type=Path)
    parser.add_argument("--baseline", required=True, type=Path)
    parser.add_argument("--output-dir", required=True, type=Path)
    args = parser.parse_args()
    print(json.dumps(prepare(args.source, args.baseline, args.output_dir), indent=2))
