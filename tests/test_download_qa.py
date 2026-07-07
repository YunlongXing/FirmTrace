import csv
import json

from firmtrace.collection.download_qa import generate_download_qa_report
from firmtrace.collection.downloader import (
    STATUS_CONTENT_REJECTED,
    STATUS_DOWNLOADED,
    STATUS_FAILED,
    STATUS_SKIPPED_EXISTING,
)


def test_download_qa_summarizes_failures_and_strategy(tmp_path):
    jobs = tmp_path / "download_jobs.jsonl"
    _write_jsonl(
        jobs,
        [
            _job("job_1", "ASUS"),
            _job("job_2", "ASUS"),
            _job("job_3", "Zyxel"),
            _job("job_4", "TP-Link"),
            _job("job_5", "Linksys"),
        ],
    )
    run1 = tmp_path / "run1"
    run2 = tmp_path / "run2"
    run1.mkdir()
    run2.mkdir()
    _write_jsonl(
        run1 / "download_results.jsonl",
        [
            _result("job_1", "ASUS", STATUS_DOWNLOADED, actual_size=11, expected_size=10, size_mismatch=True),
            _result("job_2", "ASUS", STATUS_FAILED, failure_reason="download_exception:Timeout"),
            _result("job_3", "Zyxel", "HASH_MISMATCH", failure_reason="expected_sha256_mismatch"),
        ],
    )
    _write_jsonl(
        run2 / "download_results.jsonl",
        [
            _result("job_2", "ASUS", STATUS_SKIPPED_EXISTING, actual_size=20),
            _result(
                "job_3",
                "Zyxel",
                STATUS_CONTENT_REJECTED,
                failure_reason="content_rejected:html_login_or_oauth_payload",
                final_url="https://account.zyxel.com/oauth2/authorize",
                actual_size=2272,
            ),
            _result("job_4", "TP-Link", STATUS_DOWNLOADED, actual_size=30),
        ],
    )

    report = generate_download_qa_report(
        jobs_path=str(jobs),
        run_dirs=[str(run1), str(run2)],
        output_dir=str(tmp_path / "qa"),
        name="fixture_qa",
    )

    assert report["planned_jobs"] == 5
    assert report["observed_unique_jobs"] == 4
    assert report["completed_jobs"] == 3
    assert report["failed_jobs"] == 1
    assert report["content_rejected_jobs"] == 1
    asus = _by_vendor(report["vendor_summary"])["ASUS"]
    assert asus["completed_jobs"] == 2
    assert asus["file_size_mismatch_jobs"] == 1
    strategy = _by_vendor(report["strategy"])
    assert strategy["Zyxel"]["recommended_next_step"] == "fix_auth_or_signed_url_connector_then_rerun_vendor"
    assert strategy["Linksys"]["recommended_next_step"] == "run_vendor_full_remaining"

    auth_rows = _read_csv(tmp_path / "qa" / "download_qa_auth_required.csv")
    assert len(auth_rows) == 1
    assert auth_rows[0]["vendor"] == "Zyxel"
    materialized = (tmp_path / "qa" / "download_qa_materialized_jobs.jsonl").read_text(encoding="utf-8")
    assert "job_2" in materialized


def _job(job_id, vendor):
    return {
        "job_id": job_id,
        "batch_id": f"{vendor.casefold()}-0001",
        "vendor": vendor,
        "download_url": f"https://downloads.example.test/{job_id}.bin",
        "target_path": f"/blobs/{job_id}.bin",
        "expected_sha256": "",
        "expected_file_size": 10,
    }


def _result(
    job_id,
    vendor,
    status,
    *,
    actual_size=0,
    expected_size=10,
    size_mismatch=False,
    failure_reason="",
    final_url="",
):
    return {
        "job_id": job_id,
        "batch_id": f"{vendor.casefold()}-0001",
        "vendor": vendor,
        "status": status,
        "download_url": f"https://downloads.example.test/{job_id}.bin",
        "final_url": final_url,
        "target_path": f"/blobs/{job_id}.bin",
        "temp_path": f"/blobs/{job_id}.bin.part",
        "preserved_path": "",
        "expected_sha256": "",
        "actual_sha256": "a" * 64 if status in {STATUS_DOWNLOADED, STATUS_SKIPPED_EXISTING} else "",
        "expected_file_size": expected_size,
        "actual_file_size": actual_size,
        "bytes_written": actual_size,
        "file_size_mismatch": size_mismatch,
        "attempts": 1,
        "http_status": 200,
        "started_at": "2026-06-01T00:00:00+00:00",
        "finished_at": "2026-06-01T00:00:01+00:00",
        "elapsed_seconds": 1.0,
        "failure_reason": failure_reason,
    }


def _by_vendor(rows):
    return {row["vendor"]: row for row in rows}


def _write_jsonl(path, rows):
    path.write_text("\n".join(json.dumps(row, sort_keys=True) for row in rows) + "\n", encoding="utf-8")


def _read_csv(path):
    with path.open(newline="", encoding="utf-8") as handle:
        return list(csv.DictReader(handle))
