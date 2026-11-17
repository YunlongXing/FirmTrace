"""Attach a checksummed core-code snapshot to a private dataset freeze."""

from __future__ import annotations

import argparse
from hashlib import sha256
import io
import json
from pathlib import Path
import tarfile


CORE_MODULES = (
    "collection", "collectors", "components", "extraction", "normalization",
    "vulnerabilities", "timelines", "propagation", "measurements",
)
CORE_SCRIPTS = (
    "build_firmtrace_dataset.py", "freeze_firmtrace_analysis.py",
    "attach_firmtrace_analysis.py", "build_firmtrace_unified.py",
    "profile_firmtrace_dataset.py", "verify_firmtrace_freeze.py",
    "freeze_firmtrace_code.py", "freeze_firmtrace_quality.py",
    "normalize_unified_unknown_versions.py", "attach_firmtrace_extraction_evidence.py",
)


def digest(path: Path) -> str:
    result = sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            result.update(chunk)
    return result.hexdigest()


def freeze(code_root: Path, dataset_root: Path, *, replace: bool = False) -> dict:
    target = dataset_root / "firmtrace_core_code.tar.gz"
    manifest_path = dataset_root / "code_manifest.json"
    readme_path = dataset_root / "README.md"
    positioning_path = dataset_root / "POSITIONING.md"
    outputs = (target, manifest_path, readme_path, positioning_path)
    if not replace and any(path.exists() for path in outputs):
        raise FileExistsError("core code snapshot already frozen")
    package = code_root / "src/firmtrace"
    files = [package / name for name in ("__init__.py", "ids.py", "schema.py", "storage.py")]
    for module in CORE_MODULES:
        files.extend(sorted((package / module).rglob("*.py")))
    files.extend(code_root / "scripts" / name for name in CORE_SCRIPTS)
    files.extend((code_root / "tests" / name for name in
                  ("test_build_firmtrace_dataset.py", "test_build_firmtrace_unified.py",
                   "test_collection_records.py", "test_downloader.py", "test_seed_discovery.py")))
    if any(not path.is_file() for path in files):
        raise FileNotFoundError("core code source is incomplete")
    entries = []
    with tarfile.open(target, "w:gz", compresslevel=6) as archive:
        for path in sorted(set(files)):
            relative = path.relative_to(code_root)
            data = path.read_bytes()
            info = tarfile.TarInfo(str(relative))
            info.size = len(data)
            info.mode = 0o644
            info.mtime = 0
            archive.addfile(info, io.BytesIO(data))
            entries.append({"path": str(relative), "sha256": sha256(data).hexdigest(),
                            "size_bytes": len(data)})
    readme_path.write_bytes((code_root / "docs/dataset_release.md").read_bytes())
    positioning_path.write_bytes((code_root / "docs/dataset_positioning.md").read_bytes())
    manifest = {"scope": "core collection and measurement modules, excluding paper prose and figures",
                "files": entries, "archive_sha256": digest(target)}
    manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    checksum_path = dataset_root / "SHA256SUMS"
    old_lines = checksum_path.read_text(encoding="utf-8").splitlines()
    replaced_names = {path.name for path in outputs}
    retained = [line for line in old_lines if line.split("  ", 1)[1] not in replaced_names]
    added = [f"{digest(path)}  {path.name}" for path in outputs]
    checksum_path.write_text("\n".join(retained + added) + "\n", encoding="utf-8")
    return {"code_files": len(entries), "archive_bytes": target.stat().st_size}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("code_root", type=Path)
    parser.add_argument("dataset_root", type=Path)
    parser.add_argument("--replace", action="store_true", help="refresh code and documentation before final release")
    args = parser.parse_args()
    print(json.dumps(freeze(args.code_root, args.dataset_root, replace=args.replace), indent=2))


if __name__ == "__main__":
    main()
