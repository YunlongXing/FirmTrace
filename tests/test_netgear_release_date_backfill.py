import json
import zipfile

from firmtrace.collection.http import HttpResponse
from firmtrace.collection.netgear_release_dates import backfill_netgear_release_dates


class FakeNetgearClient:
    def __init__(self):
        self.posts = []
        self.gets = []

    def post_json(self, url, payload, headers=None):
        del url, headers
        product = payload["params"]["productName"]
        self.posts.append(product)
        downloads = {
            "r7000": [
                {
                    "DownloadType": "Firmware",
                    "Title": "Firmware Version 1.0.11.100",
                    "ReleaseDate": "04/12/2024",
                    "DownloadURL": "https://www.downloads.netgear.com/files/GDC/R7000/R7000-V1.0.11.100.zip",
                    "ReleaseNotesKB": "https://kb.netgear.com/000000001",
                }
            ],
            "gs810emx": [
                {
                    "DownloadType": "Firmware",
                    "Title": "Firmware Version 1.0.0.1",
                    "ReleaseDate": None,
                    "DownloadURL": "https://www.downloads.netgear.com/files/GDC/GS810EMX/GS810EMX_V1.0.0.1.zip",
                    "ReleaseNotesKB": "https://kb.netgear.com/000053244",
                }
            ],
        }.get(product, [])
        text = json.dumps({"returnValue": json.dumps({"Downloads": downloads})})
        return HttpResponse(url="https://www.netgear.com/support/webruntime/api/apex/execute", status_code=200, headers={}, text=text)

    def get(self, url):
        self.gets.append(url)
        html = """
        <html><body>
          <h1>GS810EMX Firmware Version 1.0.0.1</h1>
          <div class="article-last-updated">Last Updated:07/07/2025</div>
        </body></html>
        """
        return HttpResponse(url=url, status_code=200, headers={}, text=html)


def test_netgear_release_date_backfill_uses_api_and_zip_release_note_mtime(tmp_path):
    zip_path = tmp_path / "gs810emx.zip"
    with zipfile.ZipFile(zip_path, "w") as archive:
        info = zipfile.ZipInfo("GS810EMX_V1.0.0.1_Release_Notes.html")
        info.date_time = (2018, 1, 8, 13, 13, 30)
        archive.writestr(info, "<html>Initial release.</html>")

    manifest = tmp_path / "manifest.jsonl"
    rows = [
        {
            "record_id": "api-date",
            "vendor": "NETGEAR",
            "product": "Nighthawk",
            "model": "R7000",
            "firmware_version": "1.0.11.100",
            "download_url": "https://www.downloads.netgear.com/files/GDC/R7000/R7000-V1.0.11.100.zip",
            "release_date": "",
        },
        {
            "record_id": "zip-date",
            "vendor": "NETGEAR",
            "product": "Switch",
            "model": "GS810EMX",
            "firmware_version": "1.0.0.1",
            "download_url": "https://www.downloads.netgear.com/files/GDC/GS810EMX/GS810EMX_V1.0.0.1.zip",
            "firmware_path": str(zip_path),
            "release_date": "",
        },
        {
            "record_id": "asus-ignored",
            "vendor": "ASUS",
            "model": "RT-AC68U",
            "firmware_version": "3.0.0.4",
            "download_url": "https://example.test/asus.zip",
            "release_date": "",
        },
    ]
    manifest.write_text("\n".join(json.dumps(row) for row in rows) + "\n", encoding="utf-8")

    plan = tmp_path / "plan.jsonl"
    plan.write_text(
        "\n".join(
            [
                json.dumps({"record_id": "api-date", "source_url": "https://www.netgear.com/support/webruntime/api/apex/execute#product=r7000"}),
                json.dumps({"record_id": "zip-date", "source_url": "https://www.netgear.com/support/webruntime/api/apex/execute#product=gs810emx"}),
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    summary = backfill_netgear_release_dates(
        manifest=str(manifest),
        plan_records=str(plan),
        output_dir=str(tmp_path / "out"),
        as_of_date="2026-06-10",
        http_client=FakeNetgearClient(),
    )

    assert summary["selected_rows"] == 2
    assert summary["backfilled_rows"] == 2
    updated = _load_jsonl(tmp_path / "out" / "selected_component_manifest.netgear_backfilled.jsonl")
    by_id = {row["record_id"]: row for row in updated}
    assert by_id["api-date"]["release_date"] == "2024-04-12"
    assert by_id["api-date"]["date_source"] == "netgear_product_detail_api_release_date"
    assert by_id["zip-date"]["release_date"] == "2018-01-08"
    assert by_id["zip-date"]["date_source"] == "netgear_zip_release_note_mtime"
    assert by_id["asus-ignored"]["release_date"] == ""

    backfill = _load_jsonl(tmp_path / "out" / "netgear_release_date_backfill.jsonl")
    zip_row = {row["record_id"]: row for row in backfill}["zip-date"]
    candidates = json.loads(zip_row["candidates_json"])
    assert any(candidate["source"] == "netgear_kb_last_updated" for candidate in candidates)
    assert zip_row["date_source"] == "netgear_zip_release_note_mtime"


def _load_jsonl(path):
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
