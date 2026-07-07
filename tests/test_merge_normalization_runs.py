import json
from pathlib import Path

from scripts.merge_normalization_runs import main


def _write_jsonl(path: Path, rows):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row) + "\n")


def _source(path: Path, name: str, rows):
    path.mkdir(parents=True)
    _write_jsonl(path / "normalized_components.jsonl", rows)
    _write_jsonl(path / "normalized_top1_components.jsonl", rows)
    (path / "normalization_alias_database.json").write_text(
        json.dumps(
            {
                "entries": [
                    {
                        "canonical_component": "OpenSSL",
                        "canonical_id": "component:openssl",
                        "aliases": ["openssl"],
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    (path / "normalization_run_summary.json").write_text(json.dumps({"name": name}), encoding="utf-8")


def _row(index, record_id, vendor, version):
    return {
        "normalization_index": index,
        "identification_index": index,
        "identification_id": f"id-{record_id}",
        "record_id": record_id,
        "vendor": vendor,
        "product": "router",
        "model": "m1",
        "firmware_version": "1.0",
        "raw_name": "OpenSSL",
        "raw_version": version,
        "canonical_component": "OpenSSL",
        "canonical_id": "component:openssl",
        "rank": 1,
        "confidence": 0.995,
        "match_type": "exact_alias",
        "match_score": 1.0,
        "purl": f"pkg:generic/openssl@{version}",
        "cpe": f"cpe:2.3:a:openssl:openssl:{version}:*:*:*:*:*:*:*",
    }


def test_merge_normalization_runs_reindexes_and_summarizes(tmp_path, monkeypatch):
    source_a = tmp_path / "source-a"
    source_b = tmp_path / "source-b"
    output = tmp_path / "combined"
    _source(source_a, "source_a", [_row(10, "fw-a", "ASUS", "1.0.1u")])
    _source(source_b, "source_b", [_row(10, "fw-b", "Ubiquiti", "1.1.1w")])

    monkeypatch.setattr(
        "sys.argv",
        [
            "merge_normalization_runs.py",
            "--source",
            f"baseline={source_a}",
            "--source",
            f"ubiquiti={source_b}",
            "--output-dir",
            str(output),
            "--name",
            "combined_test",
        ],
    )

    assert main() == 0

    rows = [
        json.loads(line)
        for line in (output / "normalized_top1_components.jsonl").read_text().splitlines()
    ]
    assert [row["normalization_index"] for row in rows] == [1, 2]
    assert [row["vendor"] for row in rows] == ["ASUS", "Ubiquiti"]

    summary = json.loads((output / "normalization_run_summary.json").read_text())
    assert summary["name"] == "combined_test"
    assert summary["top1_rows"] == 2
    assert summary["unique_vendors"] == 2
    assert summary["versioned_top1_rows"] == 2
    assert [source["label"] for source in summary["sources"]] == ["baseline", "ubiquiti"]
    assert (output / "normalization_alias_database.json").exists()


def test_merge_normalization_runs_can_dedupe_record_ids_prefer_first(tmp_path, monkeypatch):
    source_a = tmp_path / "source-a"
    source_b = tmp_path / "source-b"
    output = tmp_path / "combined"
    _source(source_a, "source_a", [_row(10, "fw-a", "ASUS", "1.0.1u")])
    _source(
        source_b,
        "source_b",
        [
            _row(10, "fw-a", "ASUS", "1.0.1u"),
            _row(11, "fw-b", "Ubiquiti", "1.1.1w"),
        ],
    )

    monkeypatch.setattr(
        "sys.argv",
        [
            "merge_normalization_runs.py",
            "--source",
            f"baseline={source_a}",
            "--source",
            f"delta={source_b}",
            "--output-dir",
            str(output),
            "--name",
            "combined_deduped_test",
            "--dedupe-record-id-prefer-first",
        ],
    )

    assert main() == 0

    rows = [
        json.loads(line)
        for line in (output / "normalized_top1_components.jsonl").read_text().splitlines()
    ]
    assert [row["record_id"] for row in rows] == ["fw-a", "fw-b"]
    assert [row["normalization_index"] for row in rows] == [1, 2]

    summary = json.loads((output / "normalization_run_summary.json").read_text())
    assert summary["top1_rows"] == 2
    assert summary["unique_firmware"] == 2
    assert summary["sources"][0]["skipped_duplicate_record_ids"] == 0
    assert summary["sources"][1]["skipped_duplicate_record_ids"] == 1
