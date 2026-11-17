import csv
import json
from types import SimpleNamespace

from scripts.audit_synology_date_sources import audit


def test_audit_keeps_disagreeing_date_sources_separate(tmp_path):
    manifest = tmp_path / "manifest.jsonl"
    rows = [
        {"vendor": "Synology", "record_id": "a", "model": "1019+",
         "firmware_version": "25556-2", "download_url": "https://example/a.pat",
         "source_url": "https://example/archive"},
        {"vendor": "Synology", "record_id": "b", "model": "1020+",
         "firmware_version": "25556-2", "download_url": "https://example/b.pat",
         "source_url": "https://example/archive"},
    ]
    manifest.write_text("".join(json.dumps(row) + "\n" for row in rows))
    backfill = tmp_path / "backfill.csv"
    with backfill.open("w", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=["record_id", "backfilled_release_date", "date_source", "date_confidence"])
        writer.writeheader()
        writer.writerows([
            {"record_id": "a", "backfilled_release_date": "2021-09-01", "date_source": "synology_download_last_modified", "date_confidence": "0.78"},
            {"record_id": "b", "backfilled_release_date": "2021-09-01", "date_source": "synology_download_last_modified", "date_confidence": "0.78"},
        ])
    html = "<table><tr><td><a href='a.pat'>a.pat</a></td><td>Fri, 27 Aug 2021 10:00:00 GMT</td></tr></table>"
    calls = []
    def get(url):
        calls.append(url)
        return SimpleNamespace(status_code=200, text=html)
    summary = audit(manifest, backfill, tmp_path / "out", get=get, delay=0)
    assert calls == ["https://example/archive"]
    assert summary["different_date"] == 1
    assert summary["unresolved"] == 1
    assert summary["median_day_delta_head_minus_archive"] == 5
    with (tmp_path / "out" / "synology_date_source_audit.csv").open(newline="") as handle:
        output = list(csv.DictReader(handle))
    assert output[0]["archive_date"] == "2021-08-27"
    assert output[0]["head_date"] == "2021-09-01"
    assert output[1]["audit_status"] == "NO_EXACT_ARCHIVE_MATCH"


def test_audit_bounds_remote_pages(tmp_path):
    manifest = tmp_path / "manifest.jsonl"
    manifest.write_text(json.dumps({"vendor": "Synology", "record_id": "a", "source_url": "https://example/archive"}) + "\n")
    backfill = tmp_path / "backfill.csv"
    backfill.write_text("record_id,backfilled_release_date\na,2021-09-01\n")
    try:
        audit(manifest, backfill, tmp_path / "out", max_pages=0)
    except ValueError:
        pass
    else:
        assert False, "invalid page bound should fail"
