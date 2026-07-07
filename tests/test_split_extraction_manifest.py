import json
from pathlib import Path

from scripts.split_extraction_manifest import split_extraction_manifest


def _write_jsonl(path: Path, rows):
    path.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")


def test_split_extraction_manifest_groups_by_vendor_and_excludes_records(tmp_path):
    manifest = tmp_path / "manifest.jsonl"
    exclude = tmp_path / "exclude.jsonl"
    _write_jsonl(
        manifest,
        [
            {"record_id": "a1", "vendor": "AVM", "actual_file_size": 10},
            {"record_id": "a2", "vendor": "AVM", "actual_file_size": 10},
            {"record_id": "q1", "vendor": "QNAP", "actual_file_size": 30},
            {"record_id": "q2", "vendor": "QNAP", "actual_file_size": 30},
            {"record_id": "q3", "vendor": "QNAP", "actual_file_size": 30},
        ],
    )
    _write_jsonl(exclude, [{"record_id": "a2"}])

    summary = split_extraction_manifest(
        manifest=manifest,
        output_dir=tmp_path / "out",
        name="test_shards",
        exclude_manifest=exclude,
        max_rows=2,
        max_bytes=60,
    )

    assert summary["input_rows"] == 5
    assert summary["excluded_rows"] == 1
    assert summary["selected_rows"] == 4
    assert summary["shard_count"] == 3

    shard_rows = [
        json.loads(line)
        for line in Path(summary["outputs"]["shards_jsonl"]).read_text(encoding="utf-8").splitlines()
    ]
    assert [row["shard_name"] for row in shard_rows] == ["avm_0001", "qnap_0001", "qnap_0002"]
    assert [row["rows"] for row in shard_rows] == [1, 2, 1]
    assert all(Path(row["manifest_jsonl"]).exists() for row in shard_rows)
