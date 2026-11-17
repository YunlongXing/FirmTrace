import json
from datetime import date

from scripts.backfill_mikrotik_changelog import build, parse_changelog


HTML = b'''<div class="flex items-center justify-between">
<div><span>7.15</span><div>Stable</div></div><span>2024-05-30</span></div>
<div class="flex items-center justify-between">
<div><span>7.20.7</span><div>Long-term</div></div><span>2026-01-08</span></div>
<div class="flex items-center justify-between">
<div><span>7.30</span><div>Stable</div></div><span>2027-01-08</span></div>'''


def test_parse_changelog_excludes_future_and_keeps_channels():
    assert parse_changelog(HTML, date(2026, 11, 1)) == {
        "7.15": [{"date": "2024-05-30", "channel": "Stable"}],
        "7.20.7": [{"date": "2026-01-08", "channel": "Long-term"}],
    }


def test_build_preserves_input_and_provenance(tmp_path):
    manifest = tmp_path / "input.jsonl"
    original = [
        {"vendor": "MikroTik", "record_id": "a", "firmware_version": "7.15"},
        {"vendor": "MikroTik", "record_id": "b", "firmware_version": "7.99"},
        {"vendor": "Other", "record_id": "c", "firmware_version": "7.15"},
    ]
    manifest.write_text("".join(json.dumps(row) + "\n" for row in original))
    snapshot = tmp_path / "snapshot.html"
    snapshot.write_bytes(HTML)
    summary = build(manifest, snapshot, tmp_path / "out", date(2026, 11, 1))
    assert summary["newly_dated"] == 1
    assert summary["status_counts"] == {"EXACT": 1, "NO_MATCH": 1}
    assert [json.loads(line) for line in manifest.read_text().splitlines()] == original
    rows = [json.loads(line) for line in (
        tmp_path / "out" / "extraction_input_manifest.mikrotik_changelog.jsonl"
    ).read_text().splitlines()]
    assert rows[0]["release_date"] == "2024-05-30"
    assert rows[0]["date_source"] == "mikrotik_official_changelog"
    assert "sha256=" in rows[0]["date_evidence"]
    assert rows[1].get("release_date") is None
    assert rows[2] == original[2]
