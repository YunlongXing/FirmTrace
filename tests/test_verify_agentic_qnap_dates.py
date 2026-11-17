import json

from scripts.verify_agentic_qnap_dates import _safe_source, verify


def test_qnap_exact_model_version_file_and_date(monkeypatch, tmp_path):
    source = "https://www.qnap.com/api/v1/download/resources?locale_set=en-us&model=TVS-h877AX"
    task = {"record_id": "fw1", "vendor": "QNAP", "model": "TVS-h877AX",
            "firmware_version": "5.2.9.3451 Build 20260327", "release_date": "2026-04-02",
            "download_url": "https://download.qnap.com/Storage/fw.zip", "source_url": source}
    tasks = tmp_path / "tasks.jsonl"
    tasks.write_text(json.dumps(task) + "\n")
    body = json.dumps({"model_name": "TVS-h877AX", "downloads": {"firmware": [{
        "version": "5.2.9.3451  Build 20260327", "published_at": "2026-04-02",
        "links": {"global": "//download.qnap.com/Storage/fw.zip"}}]}}).encode()

    class Response:
        content = body
        headers = {"content-type": "application/json"}

        def raise_for_status(self):
            return None

        def json(self):
            return json.loads(self.content)

    monkeypatch.setattr("scripts.verify_agentic_qnap_dates.requests.get", lambda *args, **kwargs: Response())
    result = verify(tasks, tmp_path / "out", max_models=1)
    assert result["exact_official_dates"] == 1
    row = json.loads((tmp_path / "out/date_evidence.jsonl").read_text())
    assert row["date_agrees_with_existing"]
    assert not _safe_source("http://127.0.0.1/api/v1/download/resources?model=TVS-h877AX", "TVS-h877AX")


def test_oversized_source_is_unresolved_without_snapshot(monkeypatch, tmp_path):
    task = {"record_id": "fw2", "vendor": "QNAP", "model": "TVS-h1288X",
            "firmware_version": "5.2.9", "release_date": None,
            "download_url": "https://download.qnap.com/fw.zip",
            "source_url": "https://www.qnap.com/api/v1/download/resources?model=TVS-h1288X"}
    tasks = tmp_path / "tasks.jsonl"
    tasks.write_text(json.dumps(task) + "\n")

    class Response:
        content = b"x" * 3_000_001
        headers = {"content-type": "application/json"}

        def raise_for_status(self):
            return None

    monkeypatch.setattr("scripts.verify_agentic_qnap_dates.requests.get", lambda *args, **kwargs: Response())
    result = verify(tasks, tmp_path / "out", max_models=1)
    assert result["exact_official_dates"] == 0
    row = json.loads((tmp_path / "out/date_evidence.jsonl").read_text())
    assert row["status"] == "UNRESOLVED"
    assert row["unresolved_reason"] == "SOURCE_TOO_LARGE"
    assert not list((tmp_path / "out").glob("qnap_*.json"))
