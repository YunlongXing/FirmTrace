import json
import tarfile
from io import BytesIO

from firmtrace.cli import main


def test_cli_init_import_list_and_stats(tmp_path, capsys):
    db = tmp_path / "firmtrace.sqlite"
    records = tmp_path / "records.jsonl"
    records.write_text(
        json.dumps(
            {
                "vendor": "ASUS",
                "product": "RT-AX88U",
                "model": "RT-AX88U",
                "firmware_version": "3.0.0.4",
                "release_date": "2024-04-01",
                "download_url": "https://dlcdnets.asus.com/pub/ASUS/rt-ax88u.zip",
                "sha256": "c" * 64,
                "file_size": 4096,
                "collected_at": "2026-06-01T12:00:00+00:00",
            }
        )
        + "\n",
        encoding="utf-8",
    )

    assert main(["--db", str(db), "init-db"]) == 0
    capsys.readouterr()

    assert main(["--db", str(db), "import-json", str(records), "--vendor", "ASUS"]) == 0
    output = capsys.readouterr().out
    assert '"records_inserted": 1' in output

    assert main(["--db", str(db), "list", "--limit", "5"]) == 0
    output = capsys.readouterr().out
    assert "RT-AX88U" in output

    assert main(["--db", str(db), "stats"]) == 0
    stats = json.loads(capsys.readouterr().out)
    assert stats["records"] == 1
    assert stats["vendors_observed"] == 1


def test_cli_vendors_lists_required_collectors(capsys):
    assert main(["vendors"]) == 0
    output = capsys.readouterr().out
    for name in ["tp-link", "netgear", "d-link", "asus", "zyxel", "linksys", "belkin"]:
        assert name in output


def test_cli_baseline_freeze_and_metadata_qa(tmp_path, capsys):
    db = tmp_path / "firmtrace.sqlite"
    records = tmp_path / "records.jsonl"
    records.write_text(
        "\n".join(
            [
                json.dumps(
                    {
                        "vendor": "Belkin",
                        "product": "F9K1010",
                        "model": "F9K1010",
                        "firmware_version": "unknown",
                        "download_url": "https://s3.belkin.com/support/dl/f9k1010.bin",
                        "collected_at": "2026-06-01T12:00:00+00:00",
                    }
                ),
                json.dumps(
                    {
                        "vendor": "TP-Link",
                        "product": "Archer C7",
                        "model": "Archer C7",
                        "firmware_version": "1.0.0",
                        "release_date": "2024-01-02",
                        "download_url": "https://static.tp-link.com/archer_c7_1.0.0.zip",
                        "file_size": 123,
                        "collected_at": "2026-06-01T12:00:00+00:00",
                    }
                ),
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    assert main(["--db", str(db), "import-json", str(records), "--plugin-name", "fixture", "--vendor", "Fixture"]) == 0
    capsys.readouterr()

    frozen = tmp_path / "baseline.sqlite"
    manifest = tmp_path / "baseline.manifest.json"
    assert (
        main(
            [
                "--db",
                str(db),
                "baseline-freeze",
                "--output-db",
                str(frozen),
                "--manifest",
                str(manifest),
                "--name",
                "metadata_baseline_test",
            ]
        )
        == 0
    )
    freeze_output = json.loads(capsys.readouterr().out)
    assert freeze_output["stats"]["records"] == 2
    assert frozen.exists()
    assert json.loads(manifest.read_text(encoding="utf-8"))["baseline_sha256"]

    reports = tmp_path / "reports"
    assert main(["--db", str(frozen), "metadata-qa", "--output-dir", str(reports), "--name", "metadata_baseline_test"]) == 0
    outputs = json.loads(capsys.readouterr().out)
    assert outputs["vendor_summary_csv"].endswith("vendor_summary.csv")
    qa = json.loads((reports / "metadata_qa.json").read_text(encoding="utf-8"))
    assert qa["stats"]["records"] == 2
    assert qa["qa"]["unknown_firmware_version"] == 1
    assert "Belkin" in (reports / "collection_summary.md").read_text(encoding="utf-8")

    plan_dir = tmp_path / "download-plan"
    assert (
        main(
            [
                "--db",
                str(frozen),
                "download-plan",
                "--output-dir",
                str(plan_dir),
                "--blob-root",
                str(tmp_path / "blobs"),
                "--name",
                "download_plan_test",
                "--batch-size",
                "1",
            ]
        )
        == 0
    )
    plan_outputs = json.loads(capsys.readouterr().out)
    assert plan_outputs["manifest"].endswith("download_plan_manifest.json")
    plan_manifest = json.loads((plan_dir / "download_plan_manifest.json").read_text(encoding="utf-8"))
    assert plan_manifest["total_record_rows"] == 2
    assert plan_manifest["total_download_jobs"] == 2

    materialize_dir = tmp_path / "download-run"
    assert (
        main(
            [
                "--db",
                str(frozen),
                "download-materialize",
                "--jobs",
                str(plan_dir / "download_jobs.jsonl"),
                "--output-dir",
                str(materialize_dir),
                "--max-jobs",
                "1",
                "--dry-run",
            ]
        )
        == 0
    )
    materialize_outputs = json.loads(capsys.readouterr().out)
    assert materialize_outputs["summary_json"].endswith("download_run_summary.json")
    materialize_summary = json.loads((materialize_dir / "download_run_summary.json").read_text(encoding="utf-8"))
    assert materialize_summary["selected_jobs"] == 1
    assert materialize_summary["dry_run_jobs"] == 1


def test_cli_download_qa_and_extraction_input_manifest(tmp_path, capsys):
    jobs = tmp_path / "download_jobs.jsonl"
    plan_records = tmp_path / "download_plan_records.jsonl"
    run_dir = tmp_path / "download_run"
    run_dir.mkdir()
    jobs.write_text(
        json.dumps(
            {
                "job_id": "job_1",
                "batch_id": "asus-0001",
                "vendor": "ASUS",
                "download_url": "https://downloads.example.test/job_1.bin",
                "target_path": "/blobs/job_1.bin",
                "expected_sha256": "",
                "expected_file_size": 5,
            }
        )
        + "\n",
        encoding="utf-8",
    )
    plan_records.write_text(
        json.dumps(
            {
                "record_id": "rec_1",
                "vendor": "ASUS",
                "product": "Router",
                "model": "RX",
                "firmware_version": "1.0.0",
                "release_date": "2024-01-01",
                "download_url": "https://downloads.example.test/job_1.bin",
                "expected_sha256": "",
                "expected_file_size": 5,
                "source_url": "https://support.example.test/rx",
                "plugin_name": "fixture",
                "duplicate_of_record_id": "",
                "dedup_key": "record:rec_1",
                "job_id": "job_1",
                "batch_id": "asus-0001",
                "download_action": "download",
                "target_path": "/blobs/job_1.bin",
                "temp_path": "/blobs/job_1.bin.part",
                "planned_status": "PENDING",
                "validation": "compute_sha256;preserve_failure",
            }
        )
        + "\n",
        encoding="utf-8",
    )
    (run_dir / "download_results.jsonl").write_text(
        json.dumps(
            {
                "job_id": "job_1",
                "batch_id": "asus-0001",
                "vendor": "ASUS",
                "status": "DOWNLOADED",
                "download_url": "https://downloads.example.test/job_1.bin",
                "final_url": "https://downloads.example.test/job_1.bin",
                "target_path": "/blobs/job_1.bin",
                "temp_path": "/blobs/job_1.bin.part",
                "preserved_path": "",
                "expected_sha256": "",
                "actual_sha256": "a" * 64,
                "expected_file_size": 5,
                "actual_file_size": 5,
                "bytes_written": 5,
                "file_size_mismatch": False,
                "attempts": 1,
                "http_status": 200,
                "started_at": "2026-06-01T00:00:00+00:00",
                "finished_at": "2026-06-01T00:00:01+00:00",
                "elapsed_seconds": 1.0,
                "failure_reason": "",
            }
        )
        + "\n",
        encoding="utf-8",
    )

    qa_dir = tmp_path / "qa"
    assert (
        main(
            [
                "download-qa",
                "--jobs",
                str(jobs),
                "--run-dir",
                str(run_dir),
                "--output-dir",
                str(qa_dir),
                "--name",
                "fixture_qa",
            ]
        )
        == 0
    )
    qa_outputs = json.loads(capsys.readouterr().out)
    assert qa_outputs["summary_json"].endswith("download_qa_summary.json")

    manifest_dir = tmp_path / "manifest"
    assert (
        main(
            [
                "extraction-input-manifest",
                "--plan-records",
                str(plan_records),
                "--run-dir",
                str(run_dir),
                "--output-dir",
                str(manifest_dir),
                "--name",
                "fixture_manifest",
            ]
        )
        == 0
    )
    manifest_outputs = json.loads(capsys.readouterr().out)
    assert manifest_outputs["manifest_jsonl"].endswith("extraction_input_manifest.jsonl")
    manifest_summary = json.loads((manifest_dir / "extraction_input_manifest_summary.json").read_text(encoding="utf-8"))
    assert manifest_summary["materialized_record_rows"] == 1


def test_cli_extract_and_extraction_stats(tmp_path, capsys):
    db = tmp_path / "firmtrace.sqlite"
    firmware = tmp_path / "firmware.tar"
    data = b"1.0.0"
    info = tarfile.TarInfo("etc/version")
    info.size = len(data)
    with tarfile.open(firmware, "w") as archive:
        archive.addfile(info, BytesIO(data))

    assert (
        main(
            [
                "--db",
                str(db),
                "extract",
                str(firmware),
                "--record-id",
                "fw_fixture",
                "--output-root",
                str(tmp_path / "out"),
                "--no-binwalk",
            ]
        )
        == 0
    )
    output = capsys.readouterr().out
    result = json.loads(output)
    assert result["extraction_status"] == "FULL"
    assert result["filesystem_type"] == "TAR"

    assert main(["--db", str(db), "extraction-stats", "--group-by", "filesystem_type"]) == 0
    stats = json.loads(capsys.readouterr().out)
    assert stats[0]["filesystem_type"] == "TAR"
    assert stats[0]["success_rate"] == 1.0


def test_cli_extract_manifest(tmp_path, capsys):
    firmware = tmp_path / "firmware.tar"
    data = b"1.0.0"
    info = tarfile.TarInfo("etc/version")
    info.size = len(data)
    with tarfile.open(firmware, "w") as archive:
        archive.addfile(info, BytesIO(data))

    manifest = tmp_path / "manifest.jsonl"
    manifest.write_text(
        json.dumps(
            {
                "record_id": "fw_manifest",
                "job_id": "job_fw_manifest",
                "batch_id": "ASUS-0001",
                "vendor": "ASUS",
                "product": "Router",
                "model": "RX",
                "firmware_version": "1.0.0",
                "release_date": "2024-01-01",
                "download_url": "https://downloads.example.test/fw.tar",
                "target_path": str(firmware),
                "actual_sha256": "",
                "actual_file_size": firmware.stat().st_size,
                "expected_sha256": "",
                "expected_file_size": firmware.stat().st_size,
                "file_size_mismatch": False,
                "materialization_status": "DOWNLOADED",
                "source_run_dir": "/runs/fixture",
                "download_action": "download",
                "source_url": "",
                "plugin_name": "fixture",
                "duplicate_of_record_id": "",
            }
        )
        + "\n",
        encoding="utf-8",
    )

    assert (
        main(
            [
                "extract-manifest",
                "--manifest",
                str(manifest),
                "--output-dir",
                str(tmp_path / "run"),
                "--extraction-root",
                str(tmp_path / "extracted"),
                "--limit",
                "1",
                "--no-binwalk",
            ]
        )
        == 0
    )
    outputs = json.loads(capsys.readouterr().out)
    assert outputs["summary_json"].endswith("extraction_manifest_run_summary.json")
    summary = json.loads((tmp_path / "run" / "extraction_manifest_run_summary.json").read_text(encoding="utf-8"))
    assert summary["full"] == 1
    assert summary["selected_record_rows"] == 1


def test_cli_extract_scheduled(tmp_path, capsys):
    firmware = tmp_path / "firmware.tar"
    data = b"1.0.0"
    info = tarfile.TarInfo("etc/version")
    info.size = len(data)
    with tarfile.open(firmware, "w") as archive:
        archive.addfile(info, BytesIO(data))

    manifest = tmp_path / "manifest.jsonl"
    manifest.write_text(
        json.dumps(
            {
                "record_id": "fw_scheduled",
                "job_id": "job_fw_scheduled",
                "batch_id": "Linksys-0001",
                "vendor": "Linksys",
                "product": "Router",
                "model": "RX",
                "firmware_version": "1.0.0",
                "release_date": "2024-01-01",
                "download_url": "https://downloads.example.test/fw.tar",
                "target_path": str(firmware),
                "actual_sha256": "",
                "actual_file_size": firmware.stat().st_size,
                "expected_sha256": "",
                "expected_file_size": firmware.stat().st_size,
                "file_size_mismatch": False,
                "materialization_status": "DOWNLOADED",
                "source_run_dir": "/runs/fixture",
                "download_action": "download",
                "source_url": "",
                "plugin_name": "fixture",
                "duplicate_of_record_id": "",
            }
        )
        + "\n",
        encoding="utf-8",
    )

    assert (
        main(
            [
                "extract-scheduled",
                "--manifest",
                str(manifest),
                "--output-dir",
                str(tmp_path / "scheduled"),
                "--extraction-root",
                str(tmp_path / "extracted"),
                "--limit",
                "1",
                "--escalate-vendor",
                "Linksys",
                "--binwalk-timeout",
                "30",
            ]
        )
        == 0
    )
    outputs = json.loads(capsys.readouterr().out)
    assert outputs["summary_json"].endswith("scheduled_extraction_summary.json")
    summary = json.loads((tmp_path / "scheduled" / "scheduled_extraction_summary.json").read_text(encoding="utf-8"))
    assert summary["cheap_pass"]["full"] == 1
    assert summary["escalation"]["candidate_rows"] == 1
