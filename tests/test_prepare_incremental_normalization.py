import json

from scripts.prepare_incremental_normalization import prepare


def test_delta_preserves_changed_evidence_and_unknown_versions(tmp_path):
    row = {"record_id": "fw1", "canonical_id": "openssl", "raw_version": "1.0.2", "confidence": .9, "metadata_json": "evidence-a"}
    baseline = tmp_path / "baseline.jsonl"
    source = tmp_path / "source.jsonl"
    baseline.write_text(json.dumps(row) + "\n")
    changed = {**row, "metadata_json": "evidence-b"}
    other = {**row, "record_id": "fw2"}
    unknown = {**other, "raw_version": "unknown"}
    rows = [{**row, "normalized_at": "later", "normalization_index": 5}, changed, other, {**other, "identification_index": 88}, unknown]
    source.write_text("".join(json.dumps(r) + "\n" for r in rows))
    result = prepare(source, baseline, tmp_path / "out")
    assert result["already_in_baseline"] == 1
    assert result["duplicate_in_batch"] == 1
    assert result["delta_rows"] == 3
    assert result["versioned_rows"] == 2
    assert result["unknown_version_rows"] == 1
    assert result["unique_queries"] == 1
    audit = [json.loads(l) for l in (tmp_path / "out/deduplication_audit.jsonl").read_text().splitlines()]
    assert len(audit) == 2 and all("source_row" in r for r in audit)
