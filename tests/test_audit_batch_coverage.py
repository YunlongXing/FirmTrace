import csv
import json

import pytest

from scripts.audit_batch_coverage import audit


def _write(path, rows):
    path.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")


def test_coverage_tracks_vendor_attrition_and_official_dates(tmp_path):
    plan = tmp_path / "plan.jsonl"
    materialized = tmp_path / "materialized.jsonl"
    usable = tmp_path / "usable.jsonl"
    _write(plan, [
        {"record_id": "a", "vendor": "Synology", "release_date": None},
        {"record_id": "b", "vendor": "Synology", "release_date": None},
        {"record_id": "c", "vendor": "Edimax", "release_date": "2020-01-01"},
        {"record_id": "d", "vendor": "MikroTik", "release_date": None},
        {"record_id": "e", "vendor": "AVM", "release_date": None},
    ])
    _write(materialized, [
        {"record_id": "a", "vendor": "Synology", "release_date": "2021-08-17", "date_source": "synology_dsm_release_note_api"},
        {"record_id": "b", "vendor": "Synology", "release_date": "2021-08-17", "date_source": "synology_dsm_release_note_api"},
        {"record_id": "d", "vendor": "MikroTik", "release_date": "2024-05-30", "date_source": "mikrotik_official_changelog"},
        {"record_id": "e", "vendor": "AVM", "release_date": "2026-08-01", "date_source": "avm_official_release_note"},
    ])
    _write(usable, [{"record_id": "a", "vendor": "Synology"}, {"record_id": "d", "vendor": "MikroTik"},
                    {"record_id": "e", "vendor": "AVM"}])

    summary = audit(plan, materialized, usable, tmp_path / "out")
    rows = {row["vendor"]: row for row in csv.DictReader((tmp_path / "out/coverage_by_vendor.csv").open())}
    assert summary["totals"]["planned"] == 5
    assert summary["totals"]["usable_with_date"] == 3
    assert summary["totals"]["official_date_backfilled"] == 4
    assert rows["Edimax"]["materialized"] == "0"
    assert rows["Synology"]["official_date_backfilled"] == "2"
    assert rows["Synology"]["date_rate_usable"] == "1.0"
    assert rows["MikroTik"]["official_date_backfilled"] == "1"
    assert rows["AVM"]["official_date_backfilled"] == "1"


def test_coverage_rejects_inconsistent_stage_membership(tmp_path):
    plan = tmp_path / "plan.jsonl"
    materialized = tmp_path / "materialized.jsonl"
    usable = tmp_path / "usable.jsonl"
    _write(plan, [{"record_id": "a", "vendor": "A"}])
    _write(materialized, [{"record_id": "b", "vendor": "A"}])
    _write(usable, [])
    with pytest.raises(ValueError, match="not a subset"):
        audit(plan, materialized, usable, tmp_path / "out")
