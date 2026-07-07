import json

from firmtrace.collection.download_plan import generate_download_materialization_plan
from firmtrace.collection.records import FirmwareRecord
from firmtrace.storage import FirmwareRepository


def test_download_plan_deduplicates_known_sha_but_preserves_record_rows(tmp_path):
    db = tmp_path / "firmtrace.sqlite"
    repository = FirmwareRepository(str(db))
    repository.init_schema()
    sha = "a" * 64
    repository.ingest_records(
        "fixture",
        "Fixture",
        [
            FirmwareRecord(
                vendor="VendorA",
                product="Router X",
                model="RX1000",
                firmware_version="1.0.0",
                download_url="https://downloads.example.test/rx1000.zip",
                sha256=sha,
                file_size=100,
                collected_at="2026-06-01T12:00:00+00:00",
            ),
            FirmwareRecord(
                vendor="VendorA",
                product="Router X",
                model="RX1000",
                firmware_version="1.0.1",
                download_url="https://mirror.example.test/rx1000.zip",
                sha256=sha,
                file_size=100,
                collected_at="2026-06-01T12:00:00+00:00",
            ),
            FirmwareRecord(
                vendor="VendorB",
                product="Camera Y",
                model="CY200",
                firmware_version="2.0.0",
                download_url="https://downloads.example.test/cy200.img",
                collected_at="2026-06-01T12:00:00+00:00",
            ),
        ],
    )

    manifest = generate_download_materialization_plan(
        db_path=str(db),
        output_dir=str(tmp_path / "plan"),
        blob_root=str(tmp_path / "blobs"),
        name="test_plan",
        batch_size=1,
    )

    assert manifest["total_record_rows"] == 3
    assert manifest["total_download_jobs"] == 2
    assert manifest["reuse_record_rows"] == 1
    assert manifest["known_sha256_records"] == 2
    assert manifest["known_file_size_records"] == 2

    record_rows = [
        json.loads(line)
        for line in (tmp_path / "plan" / "download_plan_records.jsonl").read_text(encoding="utf-8").splitlines()
    ]
    sha_rows = [row for row in record_rows if row["expected_sha256"] == sha]
    assert {row["download_action"] for row in sha_rows} == {"download", "reuse"}
    assert len({row["target_path"] for row in sha_rows}) == 1
    assert sha_rows[0]["validation"].startswith("compute_sha256")

    jobs = [
        json.loads(line)
        for line in (tmp_path / "plan" / "download_jobs.jsonl").read_text(encoding="utf-8").splitlines()
    ]
    assert len(jobs) == 2
    assert jobs[0]["target_path"].endswith(f"{sha}.zip")
    assert (tmp_path / "plan" / "materialization_plan.md").exists()
