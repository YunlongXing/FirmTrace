import csv
import hashlib
import importlib.util
import json
from pathlib import Path
import sys


def _load_module():
    script = Path(__file__).resolve().parents[1] / "scripts" / "freeze_artifact_index.py"
    spec = importlib.util.spec_from_file_location("freeze_artifact_index", script)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def test_freeze_artifact_index_writes_checksums_and_key_numbers(tmp_path):
    module = _load_module()
    artifact = tmp_path / "measurement"
    artifact.mkdir()
    (artifact / "summary.json").write_text(json.dumps({"rows": 3, "nested": {"ok": True}}), encoding="utf-8")
    (artifact / "report.csv").write_text("a,b\n1,2\n", encoding="utf-8")

    summary = module.freeze_artifact_index(
        artifacts=[("measurement", artifact)],
        output_dir=tmp_path / "freeze",
        name="fixture_freeze",
    )

    assert summary["artifact_count"] == 1
    assert summary["file_count"] == 2
    rows = _read_csv(tmp_path / "freeze" / "artifact_index.csv")
    report = next(row for row in rows if row["relative_path"] == "report.csv")
    expected_hash = hashlib.sha256((artifact / "report.csv").read_bytes()).hexdigest()
    assert report["sha256"] == expected_hash
    assert report["line_count"] == "2"
    key_numbers = json.loads((tmp_path / "freeze" / "key_numbers.json").read_text(encoding="utf-8"))
    assert key_numbers["summary_scalars"]["measurement/summary.json"]["rows"] == 3
    assert key_numbers["summary_scalars"]["measurement/summary.json"]["nested.ok"] is True
    assert "fixture_freeze" in (tmp_path / "freeze" / "artifact_freeze.md").read_text(encoding="utf-8")


def _read_csv(path):
    with path.open(newline="", encoding="utf-8") as handle:
        return list(csv.DictReader(handle))
