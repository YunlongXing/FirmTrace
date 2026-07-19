import json
import shutil
import subprocess

from firmtrace.cli import main
from firmtrace.collection.archive_sync import archive_sync, plan_archive_sync


def test_plan_archive_sync_includes_reports_firmware_and_extracted_policy(tmp_path):
    run_dir, firmware_root, extracted_root = _make_extraction_run(tmp_path)

    plan = plan_archive_sync(
        run_dir=str(run_dir),
        destination="user@archive.example.org:/path/to/firmtrace_archive/baseline",
        output_dir=str(tmp_path / "sync-plan"),
        name="fixture_archive",
        include_firmware=True,
        firmware_root=str(firmware_root),
        include_extracted_policy="failed-and-sample",
        extracted_root=str(extracted_root),
        sample_size=1,
        checksum=True,
    )

    assert plan["item_count"] == 6
    assert plan["rsync_command_count"] == 3
    assert plan["file_items"] == 3
    assert plan["directory_items"] == 3
    assert "--checksum" in plan["rsync_options"]
    kinds = [item["kind"] for item in plan["items"]]
    assert kinds.count("report_dir") == 1
    assert kinds.count("firmware_blob") == 3
    assert kinds.count("extracted_tree") == 2
    assert any(item["relative_path"] == "firmware_blobs/by-record/ASUS/fw_asus.bin" for item in plan["items"])
    assert any(item["relative_path"].startswith("extracted/fw_failed") for item in plan["items"])

    checksums = _read_jsonl(tmp_path / "sync-plan" / "archive_sync_checksums.jsonl")
    assert any(row["kind"] == "report_dir" and row["relative_path"].endswith("extraction_results.jsonl") for row in checksums)
    assert any(row["kind"] == "firmware_blob" and row["sha256_source"] == "metadata" for row in checksums)
    commands = (tmp_path / "sync-plan" / "archive_sync_commands.sh").read_text(encoding="utf-8")
    assert "rsync" in commands
    assert "--files-from" in commands
    assert "--recursive" in commands
    assert "user@archive.example.org:/path/to/firmtrace_archive/baseline" in commands
    files_from = (tmp_path / "sync-plan" / "archive_sync_firmware_files.txt").read_text(encoding="utf-8")
    assert "by-record/ASUS/fw_asus.bin" in files_from
    assert "by-record/Linksys/fw_failed.bin" in files_from
    extracted_files_from = (tmp_path / "sync-plan" / "archive_sync_extracted_files.txt").read_text(encoding="utf-8")
    assert "fw_asus/" in extracted_files_from
    assert "fw_failed/" in extracted_files_from
    extracted_command = next(command for command in plan["rsync_commands"] if command["kind"] == "extracted_trees")
    assert extracted_command["item_count"] == 2
    assert extracted_command["command"][0] == "rsync"
    assert "--files-from" in extracted_command["command"]
    assert "--recursive" in extracted_command["command"]


def test_archive_sync_execute_writes_done_marker_with_fake_runner(tmp_path):
    run_dir, _, _ = _make_extraction_run(tmp_path)
    calls = []

    def fake_runner(command):
        calls.append(command)
        return subprocess.CompletedProcess(command, 0, stdout="ok", stderr="")

    plan = archive_sync(
        run_dir=str(run_dir),
        destination=str(tmp_path / "archive"),
        output_dir=str(tmp_path / "sync-exec"),
        execute=True,
        runner=fake_runner,
    )

    assert plan["execution"]["success"] is True
    assert len(calls) == 1
    assert calls[0][0] == "rsync"
    done = json.loads((tmp_path / "sync-exec" / "ARCHIVE_SYNC_DONE.json").read_text(encoding="utf-8"))
    assert done["item_count"] == 1


def test_cli_archive_sync_plan_only(tmp_path, capsys):
    run_dir, _, _ = _make_extraction_run(tmp_path)
    output_dir = tmp_path / "cli-sync"

    assert (
        main(
            [
                "archive-sync",
                "--run-dir",
                str(run_dir),
                "--destination",
                str(tmp_path / "archive"),
                "--output-dir",
                str(output_dir),
                "--name",
                "cli_archive",
            ]
        )
        == 0
    )
    outputs = json.loads(capsys.readouterr().out)
    assert outputs["plan_json"].endswith("archive_sync_plan.json")
    plan = json.loads((output_dir / "archive_sync_plan.json").read_text(encoding="utf-8"))
    assert plan["name"] == "cli_archive"
    assert plan["execution"]["executed"] is False


def test_plan_archive_sync_uses_scheduled_best_results(tmp_path):
    run_dir, firmware_root, extracted_root = _make_extraction_run(tmp_path)
    (run_dir / "scheduled_best_results.jsonl").write_text(
        (run_dir / "extraction_results.jsonl").read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    (run_dir / "extraction_results.jsonl").unlink()

    plan = plan_archive_sync(
        run_dir=str(run_dir),
        destination="user@archive.example.org:/path/to/firmtrace_archive/baseline",
        output_dir=str(tmp_path / "sync-scheduled"),
        include_firmware=True,
        firmware_root=str(firmware_root),
        include_extracted_policy="all",
        extracted_root=str(extracted_root),
    )

    assert plan["result_source"].endswith("scheduled_best_results.jsonl")
    assert plan["item_count"] == 7
    assert {item["kind"] for item in plan["items"]} == {"report_dir", "firmware_blob", "extracted_tree"}
    assert sum(1 for item in plan["items"] if item["kind"] == "extracted_tree") == 3
    assert any(command["kind"] == "extracted_trees" and command["item_count"] == 3 for command in plan["rsync_commands"])


def test_plan_archive_sync_batches_extracted_trees_from_scheduled_summary(tmp_path):
    run_dir, firmware_root, extracted_root = _make_extraction_run(tmp_path)
    (run_dir / "scheduled_best_results.jsonl").write_text(
        (run_dir / "extraction_results.jsonl").read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    (run_dir / "extraction_results.jsonl").unlink()
    (run_dir / "scheduled_extraction_summary.json").write_text(
        json.dumps({"name": "scheduled", "extraction_root": str(extracted_root)}, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    (run_dir / "extraction_manifest_run_summary.json").unlink()

    plan = plan_archive_sync(
        run_dir=str(run_dir),
        destination="user@archive.example.org:/path/to/firmtrace_archive/baseline",
        output_dir=str(tmp_path / "sync-scheduled-summary"),
        include_firmware=True,
        firmware_root=str(firmware_root),
        include_extracted_policy="all",
    )

    assert plan["rsync_command_count"] == 3
    assert any(command["kind"] == "extracted_trees" and command["item_count"] == 3 for command in plan["rsync_commands"])
    extracted_files_from = (tmp_path / "sync-scheduled-summary" / "archive_sync_extracted_files.txt").read_text(
        encoding="utf-8"
    )
    assert "fw_asus/" in extracted_files_from
    assert "fw_failed/" in extracted_files_from


def test_plan_archive_sync_preserves_scheduled_run_prefix_for_extracted_trees(tmp_path):
    run_dir, firmware_root, extracted_root = _make_extraction_run(tmp_path)
    batch_run = (
        tmp_path
        / "reports"
        / "metadata_baseline_v2_20260602"
        / "extraction_runs"
        / "vendor_batches_20260603"
        / "asus_remaining_after500"
    )
    batch_extracted_root = (
        tmp_path
        / "extracted"
        / "metadata_baseline_v2_20260602"
        / "vendor_batches_20260603"
        / "asus_remaining_after500"
    )
    shutil.copytree(run_dir, batch_run)
    shutil.copytree(extracted_root, batch_extracted_root)
    rows = _read_jsonl(batch_run / "extraction_results.jsonl")
    for row in rows:
        row["output_dir"] = str(batch_extracted_root / row["record_id"])
    _write_jsonl(batch_run / "scheduled_best_results.jsonl", rows)
    (batch_run / "extraction_results.jsonl").unlink()
    (batch_run / "scheduled_extraction_summary.json").write_text(
        json.dumps({"name": "scheduled", "extraction_root": str(batch_extracted_root)}, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    (batch_run / "extraction_manifest_run_summary.json").unlink()

    plan = plan_archive_sync(
        run_dir=str(batch_run),
        destination="user@archive.example.org:/path/to/firmtrace_archive/metadata_baseline",
        output_dir=str(tmp_path / "sync-batch-prefix"),
        include_firmware=True,
        firmware_root=str(firmware_root),
        include_extracted_policy="all",
    )

    extracted_command = next(command for command in plan["rsync_commands"] if command["kind"] == "extracted_trees")
    assert extracted_command["destination"].endswith(
        "/extracted/vendor_batches_20260603/asus_remaining_after500/"
    )
    extracted_files_from = (tmp_path / "sync-batch-prefix" / "archive_sync_extracted_files.txt").read_text(
        encoding="utf-8"
    )
    assert "fw_asus/" in extracted_files_from
    assert "vendor_batches_20260603" not in extracted_files_from
    assert any(
        item["relative_path"] == "extracted/vendor_batches_20260603/asus_remaining_after500/fw_asus"
        for item in plan["items"]
    )


def test_archive_sync_execute_prepares_remote_destination(tmp_path):
    run_dir, _, _ = _make_extraction_run(tmp_path)
    calls = []

    def fake_runner(command):
        calls.append(command)
        return subprocess.CompletedProcess(command, 0, stdout="ok", stderr="")

    plan = archive_sync(
        run_dir=str(run_dir),
        destination="user@archive.example.org:/path/to/firmtrace_archive/baseline",
        output_dir=str(tmp_path / "sync-remote"),
        execute=True,
        runner=fake_runner,
    )

    assert plan["execution"]["success"] is True
    assert calls[0] == [
        "ssh",
        "user@archive.example.org",
        "mkdir",
        "-p",
        "/path/to/firmtrace_archive/baseline/reports/extraction_runs/pilot_3",
    ]
    assert calls[1][0] == "rsync"


def _make_extraction_run(tmp_path):
    run_dir = tmp_path / "pilot_3"
    firmware_root = tmp_path / "firmware_blobs"
    extracted_root = tmp_path / "extracted"
    run_dir.mkdir()
    firmware_root.mkdir()
    extracted_root.mkdir()

    fw_asus = firmware_root / "by-record" / "ASUS" / "fw_asus.bin"
    fw_netgear = firmware_root / "by-record" / "NETGEAR" / "fw_netgear.bin"
    fw_failed = firmware_root / "by-record" / "Linksys" / "fw_failed.bin"
    for path, payload in [
        (fw_asus, b"asus"),
        (fw_netgear, b"netgear"),
        (fw_failed, b"failed"),
    ]:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(payload)

    out_asus = extracted_root / "fw_asus"
    out_netgear = extracted_root / "fw_netgear"
    out_failed = extracted_root / "fw_failed"
    for path in [out_asus, out_netgear, out_failed]:
        path.mkdir()
        (path / "file.txt").write_text(path.name, encoding="utf-8")

    rows = [
        _result_row("fw_asus", "job_asus", "ASUS", fw_asus, out_asus, "FULL", "a" * 64),
        _result_row("fw_netgear", "job_netgear", "NETGEAR", fw_netgear, out_netgear, "PARTIAL", "b" * 64),
        _result_row("fw_failed", "job_failed", "Linksys", fw_failed, out_failed, "FAILED", "c" * 64),
    ]
    _write_jsonl(run_dir / "extraction_results.jsonl", rows)
    (run_dir / "extraction_manifest_run_summary.json").write_text(
        json.dumps({"name": "pilot_3", "extraction_root": str(extracted_root)}, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    (run_dir / "extraction_success_by_vendor.csv").write_text("vendor,total\nASUS,1\n", encoding="utf-8")
    return run_dir, firmware_root, extracted_root


def _result_row(record_id, job_id, vendor, firmware_path, output_dir, status, sha256):
    return {
        "record_id": record_id,
        "job_id": job_id,
        "vendor": vendor,
        "product": "Router",
        "model": record_id,
        "firmware_version": "1.0.0",
        "firmware_path": str(firmware_path),
        "firmware_sha256": sha256,
        "output_dir": str(output_dir),
        "extraction_status": status,
        "filesystem_type": "TAR" if status != "FAILED" else "UNKNOWN",
        "number_of_files": 1 if status != "FAILED" else 0,
        "extracted_size": 1 if status != "FAILED" else 0,
        "failure_reason": "" if status != "FAILED" else "fixture_failure",
    }


def _write_jsonl(path, rows):
    path.write_text("\n".join(json.dumps(row, sort_keys=True) for row in rows) + "\n", encoding="utf-8")


def _read_jsonl(path):
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
