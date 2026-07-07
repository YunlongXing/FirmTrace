import json

from firmtrace.collection.downloader import (
    STATUS_CONTENT_REJECTED,
    STATUS_DOWNLOADED,
    STATUS_SKIPPED_EXISTING,
)
from firmtrace.collection.extraction_manifest import generate_extraction_input_manifest


def test_extraction_manifest_preserves_record_rows_for_materialized_jobs(tmp_path):
    plan_records = tmp_path / "download_plan_records.jsonl"
    _write_jsonl(
        plan_records,
        [
            _plan_record("rec_1", "job_1", "ASUS", action="download"),
            _plan_record("rec_2", "job_1", "ASUS", action="reuse"),
            _plan_record("rec_3", "job_2", "Zyxel", action="download"),
            _plan_record("rec_4", "job_3", "TP-Link", action="download"),
        ],
    )
    run_dir = tmp_path / "run"
    run_dir.mkdir()
    _write_jsonl(
        run_dir / "download_results.jsonl",
        [
            _result("job_1", "ASUS", STATUS_SKIPPED_EXISTING, actual_size=100),
            _result(
                "job_2",
                "Zyxel",
                STATUS_CONTENT_REJECTED,
                actual_size=2272,
                failure_reason="content_rejected:html_login_or_oauth_payload",
            ),
            _result("job_3", "TP-Link", STATUS_DOWNLOADED, actual_size=300),
        ],
    )

    report = generate_extraction_input_manifest(
        plan_records_path=str(plan_records),
        run_dirs=[str(run_dir)],
        output_dir=str(tmp_path / "manifest"),
        name="fixture_manifest",
    )

    assert report["planned_record_rows"] == 4
    assert report["materialized_record_rows"] == 3
    assert report["materialized_unique_jobs"] == 2
    rows = _read_jsonl(tmp_path / "manifest" / "extraction_input_manifest.jsonl")
    assert [row["record_id"] for row in rows] == ["rec_1", "rec_2", "rec_4"]
    assert rows[1]["download_action"] == "reuse"
    asus = {row["vendor"]: row for row in report["vendor_summary"]}["ASUS"]
    assert asus["record_rows"] == 2
    assert asus["duplicate_record_rows"] == 1


def _plan_record(record_id, job_id, vendor, *, action):
    return {
        "record_id": record_id,
        "vendor": vendor,
        "product": "Router",
        "model": record_id,
        "firmware_version": "1.0.0",
        "release_date": "2024-01-01",
        "download_url": f"https://downloads.example.test/{job_id}.bin",
        "expected_sha256": "",
        "expected_file_size": 100,
        "source_url": f"https://support.example.test/{record_id}",
        "plugin_name": "fixture",
        "duplicate_of_record_id": "",
        "dedup_key": f"record:{record_id}",
        "job_id": job_id,
        "batch_id": f"{vendor.casefold()}-0001",
        "download_action": action,
        "target_path": f"/blobs/{job_id}.bin",
        "temp_path": f"/blobs/{job_id}.bin.part",
        "planned_status": "PENDING",
        "validation": "compute_sha256;preserve_failure",
    }


def _result(job_id, vendor, status, *, actual_size, failure_reason=""):
    return {
        "job_id": job_id,
        "batch_id": f"{vendor.casefold()}-0001",
        "vendor": vendor,
        "status": status,
        "download_url": f"https://downloads.example.test/{job_id}.bin",
        "final_url": f"https://downloads.example.test/{job_id}.bin",
        "target_path": f"/blobs/{job_id}.bin",
        "temp_path": f"/blobs/{job_id}.bin.part",
        "preserved_path": "",
        "expected_sha256": "",
        "actual_sha256": "b" * 64 if status in {STATUS_DOWNLOADED, STATUS_SKIPPED_EXISTING} else "",
        "expected_file_size": 100,
        "actual_file_size": actual_size,
        "bytes_written": actual_size,
        "file_size_mismatch": actual_size != 100,
        "attempts": 1,
        "http_status": 200,
        "started_at": "2026-06-01T00:00:00+00:00",
        "finished_at": "2026-06-01T00:00:01+00:00",
        "elapsed_seconds": 1.0,
        "failure_reason": failure_reason,
    }


def _write_jsonl(path, rows):
    path.write_text("\n".join(json.dumps(row, sort_keys=True) for row in rows) + "\n", encoding="utf-8")


def _read_jsonl(path):
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
