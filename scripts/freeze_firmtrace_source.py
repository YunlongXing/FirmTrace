"""Create and verify a private, reproducible source handoff archive."""

from __future__ import annotations

import argparse
import gzip
from hashlib import sha256
import io
import json
from pathlib import Path
import tarfile


DOCS = (
    "docs/architecture.md",
    "docs/dataset_release.md",
    "docs/dataset_schema.md",
    "docs/dataset_positioning.md",
    "docs/release_smoke_test_20261105.md",
    "docs/agentic_timeline_pilot_20261105.md",
)
ROOT_FILES = ("README.md", "pyproject.toml", "Makefile")
SCRIPT_SUFFIXES = {".py", ".sh", ".mjs"}


def digest(data: bytes) -> str:
    return sha256(data).hexdigest()


def source_paths(root: Path) -> list[Path]:
    paths = [root / name for name in (*ROOT_FILES, *DOCS)]
    paths += sorted((root / "src/firmtrace").rglob("*.py"))
    paths += sorted(path for path in (root / "scripts").iterdir()
                    if path.is_file() and path.suffix in SCRIPT_SUFFIXES)
    paths += sorted((root / "tests").glob("test_*.py"))
    if any(not path.is_file() or path.is_symlink() for path in paths):
        raise ValueError("source file missing or symlinked")
    return sorted(set(paths))


def freeze(root: Path, output: Path) -> dict:
    if output.exists():
        raise FileExistsError(output)
    paths = source_paths(root)
    output.mkdir(parents=True)
    archive_path = output / "firmtrace_source.tar.gz"
    entries = []
    with archive_path.open("wb") as raw:
        with gzip.GzipFile(fileobj=raw, mode="wb", filename="", mtime=0, compresslevel=6) as compressed:
            with tarfile.open(fileobj=compressed, mode="w") as archive:
                for path in paths:
                    name = path.relative_to(root).as_posix()
                    data = path.read_bytes()
                    info = tarfile.TarInfo(name)
                    info.size = len(data)
                    info.mode = 0o644
                    info.mtime = 0
                    archive.addfile(info, io.BytesIO(data))
                    entries.append({"path": name, "size_bytes": len(data), "sha256": digest(data)})
    manifest = {
        "scope": "Private source handoff; no raw firmware, paper text, figures, or experiment outputs",
        "archive": archive_path.name,
        "archive_sha256": digest(archive_path.read_bytes()),
        "files": entries,
    }
    (output / "source_manifest.json").write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return {"files": len(entries), "archive_sha256": manifest["archive_sha256"]}


def verify(output: Path) -> dict:
    manifest = json.loads((output / "source_manifest.json").read_text(encoding="utf-8"))
    archive_path = output / manifest["archive"]
    errors = []
    if digest(archive_path.read_bytes()) != manifest["archive_sha256"]:
        errors.append("archive checksum mismatch")
    expected = {row["path"]: row for row in manifest["files"]}
    with tarfile.open(archive_path, "r:gz") as archive:
        actual = {}
        for member in archive:
            if not member.isfile() or member.name.startswith("/") or ".." in Path(member.name).parts:
                errors.append(f"unsafe member: {member.name}")
                continue
            data = archive.extractfile(member).read()
            actual[member.name] = {"path": member.name, "size_bytes": len(data), "sha256": digest(data)}
    if actual != expected:
        errors.append("file manifest mismatch")
    return {"ok": not errors, "files": len(actual), "errors": errors}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("code_root", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    freeze(args.code_root, args.output)
    report = verify(args.output)
    print(json.dumps(report, indent=2))
    if not report["ok"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
