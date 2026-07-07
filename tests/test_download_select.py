import json

from firmtrace.collection.download_select import select_download_jobs


def test_select_download_jobs_applies_size_and_byte_budget(tmp_path):
    jobs = tmp_path / "download_jobs.jsonl"
    rows = [
        _job("job_1", "VendorA", 50),
        _job("job_2", "VendorA", 10),
        _job("job_3", "VendorB", 20),
        _job("job_4", "VendorA", 100),
        _job("job_5", "VendorA", None),
    ]
    _write_jsonl(jobs, rows)

    summary = select_download_jobs(
        jobs_path=str(jobs),
        output_dir=str(tmp_path / "out"),
        max_jobs=3,
        max_job_bytes=60,
        byte_budget=70,
        vendor="VendorA",
    )

    assert summary["input_jobs"] == 5
    assert summary["candidate_jobs"] == 2
    assert summary["selected_jobs"] == 2
    assert summary["selected_estimated_bytes"] == 60
    selected = _read_jsonl(tmp_path / "out" / "download_jobs.jsonl")
    assert [row["job_id"] for row in selected] == ["job_2", "job_1"]


def test_select_download_jobs_can_include_unknown_sizes(tmp_path):
    jobs = tmp_path / "download_jobs.jsonl"
    _write_jsonl(jobs, [_job("job_1", "VendorA", None), _job("job_2", "VendorA", 10)])

    summary = select_download_jobs(
        jobs_path=str(jobs),
        output_dir=str(tmp_path / "out"),
        include_unknown_size=True,
    )

    assert summary["selected_jobs"] == 2
    selected = _read_jsonl(tmp_path / "out" / "download_jobs.jsonl")
    assert [row["job_id"] for row in selected] == ["job_2", "job_1"]


def test_select_download_jobs_filters_by_url_tokens(tmp_path):
    jobs = tmp_path / "download_jobs.jsonl"
    rows = [
        _job("job_1", "VendorA", 50, url="https://example.test/DSM/release/a.bin"),
        _job("job_2", "VendorA", 10, url="https://example.test/DSM/criticalupdate/b.bin"),
        _job("job_3", "VendorA", 20, url="https://example.test/DSM/release/debug/c.bin"),
    ]
    _write_jsonl(jobs, rows)

    summary = select_download_jobs(
        jobs_path=str(jobs),
        output_dir=str(tmp_path / "out"),
        url_contains=["/DSM/release/"],
        url_excludes=["debug"],
    )

    assert summary["selected_jobs"] == 1
    selected = _read_jsonl(tmp_path / "out" / "download_jobs.jsonl")
    assert selected[0]["job_id"] == "job_1"


def _job(job_id, vendor, size, url=None):
    return {
        "job_id": job_id,
        "record_id": f"fw_{job_id}",
        "vendor": vendor,
        "product": "Router",
        "model": "R1",
        "firmware_version": "1.0",
        "download_url": url or f"https://example.test/{job_id}.bin",
        "expected_sha256": "",
        "expected_file_size": size,
        "target_path": f"/tmp/{job_id}.bin",
    }


def _write_jsonl(path, rows):
    with path.open("w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, sort_keys=True) + "\n")


def _read_jsonl(path):
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
