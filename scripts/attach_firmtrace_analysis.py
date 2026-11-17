"""Move a verified analysis snapshot onto the final collection freeze."""

from __future__ import annotations

import argparse
import json
from pathlib import Path


def attach(source: Path, target: Path) -> int:
    manifest = source / "analysis_manifest.json"
    if not manifest.is_file() or not (source / "analysis").is_dir():
        raise FileNotFoundError("analysis snapshot is incomplete")
    if (target / "analysis").exists() or (target / "analysis_manifest.json").exists():
        raise FileExistsError("target already has analysis snapshot")
    entries = json.loads(manifest.read_text(encoding="utf-8"))["files"]
    checksum_lines = (source / "SHA256SUMS").read_text(encoding="utf-8").splitlines()
    analysis_lines = [line for line in checksum_lines if "  analysis/" in line or line.endswith("  analysis_manifest.json")]
    if len(analysis_lines) != len(entries) + 1:
        raise ValueError("analysis checksum manifest is incomplete")
    for entry in entries:
        if not (source / entry["file"]).is_file():
            raise FileNotFoundError(entry["file"])
    (source / "analysis").rename(target / "analysis")
    manifest.rename(target / "analysis_manifest.json")
    with (target / "SHA256SUMS").open("a", encoding="utf-8") as handle:
        for line in analysis_lines:
            handle.write(line + "\n")
    return len(entries)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("target", type=Path)
    args = parser.parse_args()
    print(json.dumps({"attached_files": attach(args.source, args.target)}))


if __name__ == "__main__":
    main()
