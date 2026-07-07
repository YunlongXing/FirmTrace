import importlib.util
import json
from pathlib import Path
import sys


def _load_merge_module():
    script = Path(__file__).resolve().parents[1] / "scripts" / "merge_metadata_manifests.py"
    spec = importlib.util.spec_from_file_location("merge_metadata_manifests", script)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def test_merge_metadata_manifests_fills_missing_fields_and_preserves_dates(tmp_path):
    module = _load_merge_module()
    base = tmp_path / "base.jsonl"
    supplement = tmp_path / "supplement.jsonl"
    _write_jsonl(
        base,
        [
            {"record_id": "fw1", "vendor": "NETGEAR", "release_date": "2020-01-01", "product": "Router"},
            {"record_id": "fw2", "vendor": "Synology", "release_date": "", "product": "DSM"},
        ],
    )
    _write_jsonl(
        supplement,
        [
            {
                "record_id": "fw2",
                "vendor": "Synology",
                "release_date": "2026-03-19",
                "date_source": "synology_download_last_modified",
            },
            {"record_id": "fw3", "vendor": "Synology", "release_date": "2026-03-20", "product": "DSM"},
        ],
    )

    summary = module.merge_metadata_manifests(
        manifests=[base, supplement],
        output_dir=tmp_path / "out",
    )

    assert summary["input_rows"] == 4
    assert summary["merged_rows"] == 3
    assert summary["duplicate_rows"] == 1
    rows = {row["record_id"]: row for row in _load_jsonl(tmp_path / "out" / "metadata_records.merged.jsonl")}
    assert rows["fw1"]["release_date"] == "2020-01-01"
    assert rows["fw2"]["release_date"] == "2026-03-19"
    assert rows["fw2"]["date_source"] == "synology_download_last_modified"
    assert rows["fw3"]["release_date"] == "2026-03-20"


def _write_jsonl(path, rows):
    path.write_text("\n".join(json.dumps(row) for row in rows) + "\n", encoding="utf-8")


def _load_jsonl(path):
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
