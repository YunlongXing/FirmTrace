import json
from pathlib import Path

from firmtrace.collection.download_plan import generate_download_materialization_plan
from firmtrace.collection.downloader import (
    DownloadStream,
    STATUS_CONTENT_REJECTED,
    STATUS_DOWNLOADED,
    STATUS_HASH_MISMATCH,
    STATUS_SKIPPED_EXISTING,
    materialize_download_plan,
)
from firmtrace.collection.hashing import hash_bytes
from firmtrace.collection.records import FirmwareRecord
from firmtrace.storage import FirmwareRepository


class FixtureFetcher:
    def __init__(self, payloads):
        self.payloads = payloads
        self.calls = []

    def __call__(self, url):
        self.calls.append(url)
        payload = self.payloads[url]
        return DownloadStream(
            final_url=url,
            status_code=200,
            headers={"content-length": str(len(payload))},
            chunks=[payload[:2], payload[2:]],
        )


class ExplodingFetcher:
    def __call__(self, url):
        raise AssertionError(f"unexpected fetch: {url}")


def test_materialize_downloads_job_and_writes_evidence(tmp_path):
    payload = b"firmware-v1"
    jobs = _plan_for_records(
        tmp_path,
        [
            FirmwareRecord(
                vendor="VendorA",
                product="Router X",
                model="RX1000",
                firmware_version="1.0.0",
                download_url="https://downloads.example.test/rx1000.bin",
                sha256=hash_bytes(payload).sha256,
                file_size=len(payload),
                collected_at="2026-06-01T12:00:00+00:00",
            )
        ],
    )

    summary = materialize_download_plan(
        jobs_path=str(jobs),
        output_dir=str(tmp_path / "run"),
        fetcher=FixtureFetcher({"https://downloads.example.test/rx1000.bin": payload}),
        retry_limit=1,
        retry_backoff=[],
    )

    results = _read_jsonl(tmp_path / "run" / "download_results.jsonl")
    target = Path(results[0]["target_path"])
    assert summary["downloaded_jobs"] == 1
    assert summary["completed_jobs"] == 1
    assert results[0]["status"] == STATUS_DOWNLOADED
    assert results[0]["actual_sha256"] == hash_bytes(payload).sha256
    assert target.read_bytes() == payload


def test_materialize_skips_existing_valid_target_for_resume(tmp_path):
    payload = b"firmware-v1"
    jobs = _plan_for_records(
        tmp_path,
        [
            FirmwareRecord(
                vendor="VendorA",
                product="Router X",
                model="RX1000",
                firmware_version="1.0.0",
                download_url="https://downloads.example.test/rx1000.bin",
                sha256=hash_bytes(payload).sha256,
                file_size=len(payload),
                collected_at="2026-06-01T12:00:00+00:00",
            )
        ],
    )
    materialize_download_plan(
        jobs_path=str(jobs),
        output_dir=str(tmp_path / "run1"),
        fetcher=FixtureFetcher({"https://downloads.example.test/rx1000.bin": payload}),
        retry_limit=1,
        retry_backoff=[],
    )

    summary = materialize_download_plan(
        jobs_path=str(jobs),
        output_dir=str(tmp_path / "run2"),
        fetcher=ExplodingFetcher(),
        retry_limit=1,
        retry_backoff=[],
    )

    results = _read_jsonl(tmp_path / "run2" / "download_results.jsonl")
    assert summary["skipped_existing_jobs"] == 1
    assert results[0]["status"] == STATUS_SKIPPED_EXISTING
    assert results[0]["failure_reason"] == ""


def test_materialize_preserves_sha_mismatch_without_creating_target(tmp_path):
    payload = b"unexpected-firmware"
    jobs = _plan_for_records(
        tmp_path,
        [
            FirmwareRecord(
                vendor="VendorA",
                product="Router X",
                model="RX1000",
                firmware_version="1.0.0",
                download_url="https://downloads.example.test/rx1000.bin",
                sha256="a" * 64,
                file_size=len(payload),
                collected_at="2026-06-01T12:00:00+00:00",
            )
        ],
    )

    summary = materialize_download_plan(
        jobs_path=str(jobs),
        output_dir=str(tmp_path / "run"),
        fetcher=FixtureFetcher({"https://downloads.example.test/rx1000.bin": payload}),
        retry_limit=1,
        retry_backoff=[],
    )

    results = _read_jsonl(tmp_path / "run" / "download_results.jsonl")
    target = Path(results[0]["target_path"])
    preserved = Path(results[0]["preserved_path"])
    assert summary["hash_mismatch_jobs"] == 1
    assert summary["failed_jobs"] == 1
    assert results[0]["status"] == STATUS_HASH_MISMATCH
    assert results[0]["failure_reason"] == "expected_sha256_mismatch"
    assert not target.exists()
    assert preserved.read_bytes() == payload


def test_materialize_records_size_mismatch_as_downloaded_metadata_warning(tmp_path):
    payload = b"size-drift"
    jobs = _plan_for_records(
        tmp_path,
        [
            FirmwareRecord(
                vendor="VendorB",
                product="Camera Y",
                model="CY200",
                firmware_version="2.0.0",
                download_url="https://downloads.example.test/cy200.img",
                file_size=999,
                collected_at="2026-06-01T12:00:00+00:00",
            )
        ],
    )

    summary = materialize_download_plan(
        jobs_path=str(jobs),
        output_dir=str(tmp_path / "run"),
        fetcher=FixtureFetcher({"https://downloads.example.test/cy200.img": payload}),
        retry_limit=1,
        retry_backoff=[],
    )

    results = _read_jsonl(tmp_path / "run" / "download_results.jsonl")
    assert summary["downloaded_jobs"] == 1
    assert summary["file_size_mismatch_jobs"] == 1
    assert results[0]["status"] == STATUS_DOWNLOADED
    assert results[0]["file_size_mismatch"] is True
    assert Path(results[0]["target_path"]).read_bytes() == payload


def test_materialize_rejects_html_login_payload_without_expected_hash(tmp_path):
    payload = (
        b"<!doctype html><html><head><title>Login</title></head>"
        b"<body>Sign in with OAuth2 to download firmware</body></html>"
    )
    jobs = _plan_for_records(
        tmp_path,
        [
            FirmwareRecord(
                vendor="VendorC",
                product="Gateway Z",
                model="GZ300",
                firmware_version="3.0.0",
                download_url="https://portal.example.test/firmwares?model=GZ300",
                collected_at="2026-06-01T12:00:00+00:00",
            )
        ],
    )

    summary = materialize_download_plan(
        jobs_path=str(jobs),
        output_dir=str(tmp_path / "run"),
        fetcher=FixtureFetcher({"https://portal.example.test/firmwares?model=GZ300": payload}),
        retry_limit=1,
        retry_backoff=[],
    )

    results = _read_jsonl(tmp_path / "run" / "download_results.jsonl")
    target = Path(results[0]["target_path"])
    preserved = Path(results[0]["preserved_path"])
    assert summary["downloaded_jobs"] == 0
    assert summary["completed_jobs"] == 0
    assert summary["failed_jobs"] == 1
    assert summary["content_rejected_jobs"] == 1
    assert results[0]["status"] == STATUS_CONTENT_REJECTED
    assert results[0]["failure_reason"] == "content_rejected:html_login_or_oauth_payload"
    assert not target.exists()
    assert preserved.read_bytes() == payload


def _plan_for_records(tmp_path, records):
    db = tmp_path / "firmtrace.sqlite"
    repository = FirmwareRepository(str(db))
    repository.init_schema()
    repository.ingest_records("fixture", "Fixture", records)
    generate_download_materialization_plan(
        db_path=str(db),
        output_dir=str(tmp_path / "plan"),
        blob_root=str(tmp_path / "blobs"),
        name="test_plan",
        batch_size=10,
    )
    return tmp_path / "plan" / "download_jobs.jsonl"


def _read_jsonl(path):
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
