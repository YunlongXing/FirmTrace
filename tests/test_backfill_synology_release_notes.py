import csv
from datetime import date
import json

from scripts.backfill_synology_release_notes import build, note_index


def test_note_index_requires_exact_update_and_valid_date():
    payload = {"info": {"versions": {"DSM": {"all_versions": [
        {"version": "6.2.4-25556 Update 2", "publish_date": "2021-08-17"},
        {"version": "6.2.4-25556 Update 3", "publish_date": "2022-01-11"},
        {"version": "6.2.4-25556 Update 4", "publish_date": "2027-01-01"},
    ]}}}}
    index = note_index(payload, date(2026, 10, 29))
    assert index[("25556", "2")][0]["publish_date"] == "2021-08-17"
    assert ("25556", "4") not in index


def test_build_preserves_proxy_and_unrelated_manifest_rows(tmp_path):
    manifest = tmp_path / "manifest.jsonl"
    old = {"record_id": "a", "vendor": "Synology", "firmware_version": "25556-2", "release_date": None}
    other = {"record_id": "b", "vendor": "Other", "firmware_version": "25556-2", "release_date": None}
    manifest.write_text(json.dumps(old) + "\n" + json.dumps(other) + "\n")
    audit = tmp_path / "audit.csv"
    with audit.open("w", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=["record_id", "head_date", "archive_date"])
        writer.writeheader()
        writer.writerow({"record_id": "a", "head_date": "2021-09-01", "archive_date": "2021-08-27"})
    api = tmp_path / "api.json"
    api.write_text(json.dumps({"info": {"versions": {"DSM": {"all_versions": [
        {"version": "6.2.4-25556 Update 2", "publish_date": "2021-08-17"}
    ]}}}}))
    summary = build(manifest, audit, api, tmp_path / "output", cutoff=date(2026, 10, 29))
    assert summary["matched_rows"] == 1
    assert summary["official_vs_head_different"] == 1
    assert summary["official_vs_archive_different"] == 1
    with (tmp_path / "output" / "extraction_input_manifest.release_notes.jsonl").open() as handle:
        rows = [json.loads(line) for line in handle]
    assert rows[0]["release_date"] == "2021-08-17"
    assert rows[0]["date_source"] == "synology_dsm_release_note_api"
    assert rows[1] == other
    assert old["release_date"] is None
