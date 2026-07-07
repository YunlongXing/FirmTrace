import csv
import json

from firmtrace.collection.release_dates import backfill_release_dates, collect_release_date_candidates
from firmtrace.cli import main


def test_release_date_backfill_uses_release_notes_url_build_and_last_modified(tmp_path):
    manifest = tmp_path / "selected_component_manifest.jsonl"
    extracted_root = tmp_path / "extracted"
    notes_dir = extracted_root / "rec_notes" / "recursive" / "firmware.zip"
    notes_dir.mkdir(parents=True)
    (notes_dir / "ReleaseNotes_router_fw_1.0.html").write_text(
        "<html><body>Firmware Version 1.0<br>Release Date: April 17, 2024</body></html>",
        encoding="utf-8",
    )
    fixture = tmp_path / "http_fixture.json"
    fixture.write_text(
        json.dumps(
            {
                "urls": {
                    "https://downloads.example.test/head-only.zip": {
                        "headers": {"Last-Modified": "Tue, 13 Feb 2024 12:00:00 GMT"}
                    }
                }
            }
        ),
        encoding="utf-8",
    )
    rows = [
        _row("rec_existing", "NETGEAR", "1.0.0", "https://downloads.example.test/existing.zip", "2023-01-02"),
        _row("rec_notes", "NETGEAR", "1.0.1", "https://downloads.example.test/notes.zip", ""),
        _row(
            "rec_tplink",
            "TP-Link",
            "1.6_2.5.0 Build 250421 Rel.80702",
            "https://static.tp-link.com/upload/firmware/2025/202506/20250603/router.zip",
            "",
        ),
        _row("rec_head", "TP-Link", "1.0.0", "https://downloads.example.test/head-only.zip", ""),
    ]
    manifest.write_text("\n".join(json.dumps(row) for row in rows) + "\n", encoding="utf-8")

    summary = backfill_release_dates(
        manifest=str(manifest),
        output_dir=str(tmp_path / "backfill"),
        name="fixture_backfill",
        extracted_root=str(extracted_root),
        as_of_date="2026-06-06",
        fixture_file=str(fixture),
    )

    assert summary["selected_rows"] == 4
    assert summary["existing_release_date_rows"] == 1
    assert summary["backfilled_rows"] == 4
    assert summary["newly_backfilled_rows"] == 3
    assert summary["still_missing_rows"] == 0
    assert summary["source_counts"]["existing_metadata"] == 1
    assert summary["source_counts"]["extracted_release_note_text"] == 1
    assert summary["source_counts"]["download_url_date"] == 1
    assert summary["source_counts"]["fixture_last_modified"] == 1

    backfilled = _load_jsonl(tmp_path / "backfill" / "selected_component_manifest.backfilled.jsonl")
    by_id = {row["record_id"]: row for row in backfilled}
    assert by_id["rec_existing"]["release_date"] == "2023-01-02"
    assert by_id["rec_notes"]["release_date"] == "2024-04-17"
    assert by_id["rec_notes"]["date_source"] == "extracted_release_note_text"
    assert by_id["rec_tplink"]["release_date"] == "2025-06-03"
    assert by_id["rec_tplink"]["date_source"] == "download_url_date"
    assert by_id["rec_head"]["release_date"] == "2024-02-13"
    assert by_id["rec_head"]["date_confidence"] == 0.4

    csv_rows = list(csv.DictReader((tmp_path / "backfill" / "release_date_backfill_by_vendor.csv").read_text().splitlines()))
    assert {row["vendor"] for row in csv_rows} == {"NETGEAR", "TP-Link"}


def test_collect_release_date_candidates_rejects_future_dates(tmp_path):
    row = _row(
        "rec_future",
        "TP-Link",
        "1.0 Build 270101",
        "https://static.tp-link.com/upload/firmware/2027/202701/20270101/router.zip",
        "",
    )

    candidates = collect_release_date_candidates(row, cutoff=__import__("datetime").date(2026, 6, 6))

    assert candidates == []


def test_synology_backfill_uses_download_last_modified_without_source_fetch(tmp_path):
    row = _row(
        "rec_synology",
        "Synology",
        "86009-3",
        "https://global.synologydownload.com/download/DSM/criticalupdate/update_pack/86009-3/synology_apollolake_1019%2B.pat",
        "",
    )
    row["source_url"] = "https://archive.synology.com/download/Os/DSM/7.3.2-86009-3"
    client = _FixtureHttpClient(
        head_headers={"Last-Modified": "Thu, 19 Mar 2026 22:07:23 GMT"},
        get_text="<html>should not be fetched</html>",
        fail_on_get=True,
    )

    candidates = collect_release_date_candidates(row, http_client=client, cutoff=__import__("datetime").date(2026, 6, 21))

    assert client.head_calls == [row["download_url"]]
    assert client.get_calls == []
    by_source = {candidate.source: candidate for candidate in candidates}
    assert by_source["synology_download_last_modified"].release_date == "2026-03-19"
    assert by_source["synology_download_last_modified"].confidence == 0.78


def test_synology_backfill_parses_archive_index_last_modified_when_head_missing(tmp_path):
    row = _row(
        "rec_synology_archive",
        "Synology",
        "86009-3",
        "https://global.synologydownload.com/download/DSM/criticalupdate/update_pack/86009-3/synology_apollolake_1019%2B.pat",
        "",
    )
    row["source_url"] = "https://archive.synology.com/download/Os/DSM/7.3.2-86009-3"
    html = """
    <table>
      <tr>
        <th><a href="https://global.synologydownload.com/download/DSM/criticalupdate/update_pack/86009-3/synology_apollolake_1019%2B.pat">synology_apollolake_1019+ .pat</a></th>
        <td>Tue, 17 Mar 2026 14:07:24 GMT</td>
        <td>3.9MB</td>
      </tr>
      <tr>
        <th><a href="https://global.synologydownload.com/download/DSM/criticalupdate/update_pack/86009-3/synology_other_1019%2B.pat">synology_other_1019+.pat</a></th>
        <td>Mon, 16 Mar 2026 14:07:24 GMT</td>
        <td>3.9MB</td>
      </tr>
    </table>
    """
    client = _FixtureHttpClient(head_headers={}, get_text=html)

    candidates = collect_release_date_candidates(row, http_client=client, cutoff=__import__("datetime").date(2026, 6, 21))

    by_source = {candidate.source: candidate for candidate in candidates}
    assert by_source["synology_archive_last_modified"].release_date == "2026-03-17"
    assert by_source["synology_archive_last_modified"].confidence == 0.88


def test_release_date_backfill_keeps_embedded_changelog_dates_low_confidence(tmp_path):
    manifest = tmp_path / "selected_component_manifest.jsonl"
    extracted_root = tmp_path / "extracted"
    notes_dir = extracted_root / "rec_changelog" / "recursive" / "firmware.bin" / "usr" / "sbin" / "easyrsa"
    notes_dir.mkdir(parents=True)
    (notes_dir / "ChangeLog").write_text(
        "3.0.0-rc1 (2013/12/01)\n",
        encoding="utf-8",
    )
    manifest.write_text(
        json.dumps(_row("rec_changelog", "NETGEAR", "1.0.0", "https://downloads.example.test/fw.bin", ""))
        + "\n",
        encoding="utf-8",
    )

    backfill_release_dates(
        manifest=str(manifest),
        output_dir=str(tmp_path / "backfill"),
        extracted_root=str(extracted_root),
        as_of_date="2026-06-06",
    )

    updated = _load_jsonl(tmp_path / "backfill" / "selected_component_manifest.backfilled.jsonl")
    assert updated[0]["release_date"] == "2013-12-01"
    assert updated[0]["date_source"] == "extracted_text_date"
    assert updated[0]["date_confidence"] < 0.6


def test_release_date_backfill_can_disable_manifest_source_root_scan(tmp_path):
    manifest = tmp_path / "selected_component_manifest.jsonl"
    source_root = tmp_path / "source_root"
    source_root.mkdir()
    (source_root / "ChangeLog").write_text("Release Date: April 17, 2024\n", encoding="utf-8")
    row = _row("rec_source_root", "Synology", "86009-3", "https://downloads.example.test/fw.pat", "")
    row["source_root"] = str(source_root)
    manifest.write_text(json.dumps(row) + "\n", encoding="utf-8")

    summary = backfill_release_dates(
        manifest=str(manifest),
        output_dir=str(tmp_path / "backfill"),
        as_of_date="2026-06-21",
        use_manifest_source_root=False,
    )

    assert summary["backfilled_rows"] == 0
    updated = _load_jsonl(tmp_path / "backfill" / "selected_component_manifest.backfilled.jsonl")
    assert updated[0].get("release_date") in ("", None)


def test_cli_release_date_backfill(tmp_path, capsys):
    manifest = tmp_path / "manifest.jsonl"
    manifest.write_text(
        json.dumps(
            _row(
                "rec_cli",
                "TP-Link",
                "1.0.0",
                "https://static.tp-link.com/upload/firmware/2024/202405/20240502/router.zip",
                "",
            )
        )
        + "\n",
        encoding="utf-8",
    )

    assert (
        main(
            [
                "release-date-backfill",
                "--manifest",
                str(manifest),
                "--output-dir",
                str(tmp_path / "out"),
                "--as-of-date",
                "2026-06-06",
            ]
        )
        == 0
    )
    outputs = json.loads(capsys.readouterr().out)
    assert outputs["updated_manifest_jsonl"].endswith("selected_component_manifest.backfilled.jsonl")
    updated = _load_jsonl(tmp_path / "out" / "selected_component_manifest.backfilled.jsonl")
    assert updated[0]["release_date"] == "2024-05-02"


def _row(record_id, vendor, firmware_version, download_url, release_date):
    return {
        "record_id": record_id,
        "vendor": vendor,
        "product": "Router",
        "model": "RX",
        "firmware_version": firmware_version,
        "release_date": release_date,
        "download_url": download_url,
        "firmware_path": "",
        "source_root": "",
        "archive_relative_path": "",
    }


def _load_jsonl(path):
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


class _FixtureResponse:
    def __init__(self, url, headers=None, text=""):
        self.url = url
        self.status_code = 200
        self.headers = headers or {}
        self.text = text


class _FixtureHttpClient:
    def __init__(self, *, head_headers, get_text="", fail_on_get=False):
        self.head_headers = head_headers
        self.get_text = get_text
        self.fail_on_get = fail_on_get
        self.head_calls = []
        self.get_calls = []

    def head(self, url):
        self.head_calls.append(url)
        return _FixtureResponse(url, headers=self.head_headers)

    def get(self, url):
        self.get_calls.append(url)
        if self.fail_on_get:
            raise AssertionError("GET should not be called")
        return _FixtureResponse(url, text=self.get_text)
