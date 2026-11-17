import json

import pytest

from scripts.freeze_firmtrace_source import freeze, verify


def test_source_handoff_is_reproducible_and_excludes_unrelated_files(tmp_path):
    root = tmp_path / "repo"
    for name in ("README.md", "Makefile", "pyproject.toml",
                 "docs/architecture.md", "docs/dataset_release.md",
                 "docs/dataset_schema.md", "docs/dataset_positioning.md",
                 "docs/release_smoke_test_20261105.md",
                 "docs/agentic_timeline_pilot_20261105.md",
                 "src/firmtrace/__init__.py", "scripts/example.py",
                 "tests/test_example.py", "revision/paper.tex"):
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(name)
    first = freeze(root, tmp_path / "first")
    second = freeze(root, tmp_path / "second")
    assert first == second
    assert verify(tmp_path / "first")["ok"]
    manifest = json.loads((tmp_path / "first/source_manifest.json").read_text())
    assert not any(row["path"].startswith("revision/") for row in manifest["files"])
    with pytest.raises(FileExistsError):
        freeze(root, tmp_path / "first")
