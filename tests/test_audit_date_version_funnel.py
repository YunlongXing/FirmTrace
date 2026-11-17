import csv
import json

from scripts.audit_date_version_funnel import audit, is_versioned


def write_jsonl(path, rows):
    path.write_text("".join(json.dumps(row) + "\n" for row in rows))


def test_is_versioned_requires_kept_version():
    assert is_versioned({"raw_version": "1.2.3", "precision_filter_action": "keep"})
    assert not is_versioned({"raw_version": "unknown", "precision_filter_action": "keep"})
    assert not is_versioned({"raw_version": "1.2.3", "precision_filter_action": "demote_version"})


def test_funnel_counts_distinct_dated_release_hashes(tmp_path):
    plan, materialized, usable, normalized = (tmp_path / name for name in ("p.jsonl", "m.jsonl", "u.jsonl", "n.jsonl"))
    write_jsonl(plan, [{"record_id": rid, "vendor": "Example"} for rid in ("a", "b", "c")])
    write_jsonl(materialized, [
        {"record_id": "a", "vendor": "Example", "product": "P", "model": "M", "release_date": "2020-01-01", "actual_sha256": "ha"},
        {"record_id": "b", "vendor": "Example", "product": "P", "model": "M", "release_date": "2021-01-01", "actual_sha256": "hb"},
        {"record_id": "c", "vendor": "Example", "product": "P", "model": "M", "release_date": None, "actual_sha256": "hc"},
    ])
    write_jsonl(usable, [{"record_id": rid} for rid in ("a", "b", "c")])
    write_jsonl(normalized, [{"record_id": rid, "raw_version": "1.0", "precision_filter_action": "keep"} for rid in ("a", "b", "c")])
    summary = audit(plan, materialized, usable, normalized, tmp_path / "out")
    assert summary["totals"]["usable_dated_versioned"] == 2
    assert summary["totals"]["dated_versioned_multi_release_keys"] == 1
    with (tmp_path / "out/date_version_funnel_by_vendor.csv").open() as handle:
        assert list(csv.DictReader(handle))[0]["vendor"] == "Example"
