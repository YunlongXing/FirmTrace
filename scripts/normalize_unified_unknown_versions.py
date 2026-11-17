"""Correct literal 'unknown' version markers in a pre-release unified freeze."""

from __future__ import annotations

import argparse
from hashlib import sha256
import json
from pathlib import Path
import sqlite3


def digest(path: Path) -> str:
    result = sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(4 * 1024 * 1024), b""):
            result.update(chunk)
    return result.hexdigest()


def normalize(root: Path) -> dict:
    if (root / "dataset_profile.json").exists():
        raise FileExistsError("cannot amend a profiled release")
    database = root / "firmtrace_unified.sqlite"
    summary_path = root / "unified_summary.json"
    summary = json.loads(summary_path.read_text(encoding="utf-8"))
    db = sqlite3.connect(database)
    unknown = db.execute("SELECT COUNT(*) FROM component_versions WHERE version = 'unknown'").fetchone()[0]
    existing_empty = db.execute("SELECT COUNT(*) FROM component_versions WHERE version = ''").fetchone()[0]
    if not unknown or existing_empty:
        raise ValueError(f"unexpected pre-migration state: unknown={unknown}, empty={existing_empty}")
    db.execute("UPDATE component_versions SET version = '' WHERE version = 'unknown'")
    db.commit()
    versioned = db.execute("SELECT COUNT(*) FROM component_versions WHERE version != ''").fetchone()[0]
    if db.execute("PRAGMA quick_check").fetchone()[0] != "ok":
        raise RuntimeError("SQLite quick check failed after migration")
    db.close()
    summary["component_versioned_rows"] = versioned
    summary["unknown_version_rows"] = unknown
    summary["version_marker_migration"] = "Literal 'unknown' normalized to empty version; no advisory association inferred."
    summary_path.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    checksum_path = root / "SHA256SUMS"
    lines = checksum_path.read_text(encoding="utf-8").splitlines()
    replacements = {database.name: digest(database), summary_path.name: digest(summary_path)}
    updated = []
    for line in lines:
        _, name = line.split("  ", 1)
        updated.append(f"{replacements[name]}  {name}" if name in replacements else line)
    checksum_path.write_text("\n".join(updated) + "\n", encoding="utf-8")
    return {"normalized_unknown_rows": unknown, "versioned_rows": versioned}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dataset_dir", type=Path)
    args = parser.parse_args()
    print(json.dumps(normalize(args.dataset_dir)))


if __name__ == "__main__":
    main()
