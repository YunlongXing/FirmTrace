"""Preserve dated-source and coverage audits with the private dataset freeze."""

from __future__ import annotations

import argparse
from hashlib import sha256
import json
from pathlib import Path
import shutil


BATCH = Path("/workspace/dragon/firmtrace-scale/results/scale_batch2_materialization_20260912_214221")
FOLLOWUP = Path("/workspace/dragon/firmtrace-scale/results/reviewer_followup_20261028")
SOURCES = {
    "synology/official_api_snapshot.json": BATCH / "synology_official_release_notes_20261029/api_snapshot.json",
    "synology/date_audit.csv": BATCH / "synology_official_release_notes_20261029/synology_release_note_dates.csv",
    "synology/summary.json": BATCH / "synology_official_release_notes_20261029/summary.json",
    "mikrotik/changelog_snapshot.html": BATCH / "mikrotik_official_changelog_20261101/changelog_snapshot.html",
    "mikrotik/date_audit.json": BATCH / "mikrotik_official_changelog_20261101/mikrotik_date_audit.json",
    "mikrotik/summary.json": BATCH / "mikrotik_official_changelog_20261101/summary.json",
    "avm/date_audit.jsonl": BATCH / "avm_official_release_notes_20261102/avm_date_audit.jsonl",
    "avm/summary.json": BATCH / "avm_official_release_notes_20261102/summary.json",
    "avm/product_key_audit.csv": BATCH / "avm_product_key_audit_20261102/avm_product_key_audit.csv",
    "avm/product_key_summary.json": BATCH / "avm_product_key_audit_20261102/summary.json",
    "coverage/by_vendor.csv": BATCH / "coverage_bias_avm_date_20261102/coverage_by_vendor.csv",
    "coverage/summary.json": BATCH / "coverage_bias_avm_date_20261102/summary.json",
    "applicability/curl_condition_matrix.jsonl": FOLLOWUP / "conditional_curl_matrix_20261104/curl_condition_matrix.jsonl",
    "applicability/curl_matrix_summary.json": FOLLOWUP / "conditional_curl_matrix_20261104/summary.json",
    "applicability/static_input_summary.json": FOLLOWUP / "conditional_static_inputs_all_20261104/summary.json",
}


def digest(path: Path) -> str:
    return sha256(path.read_bytes()).hexdigest()


def freeze(root: Path) -> dict:
    quality_dir = root / "quality"
    manifest_path = root / "quality_manifest.json"
    if quality_dir.exists() or manifest_path.exists():
        raise FileExistsError("quality snapshot already frozen")
    entries = []
    for relative, source in sorted(SOURCES.items()):
        if not source.is_file():
            raise FileNotFoundError(source)
        target = quality_dir / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, target)
        entries.append({"file": str(target.relative_to(root)), "source_path": str(source),
                        "sha256": digest(target), "size_bytes": target.stat().st_size})
    manifest_path.write_text(json.dumps({"files": entries}, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    with (root / "SHA256SUMS").open("a", encoding="utf-8") as handle:
        for entry in entries:
            handle.write(f"{entry['sha256']}  {entry['file']}\n")
        handle.write(f"{digest(manifest_path)}  quality_manifest.json\n")
    return {"quality_files": len(entries)}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dataset_dir", type=Path)
    args = parser.parse_args()
    print(json.dumps(freeze(args.dataset_dir)))


if __name__ == "__main__":
    main()
