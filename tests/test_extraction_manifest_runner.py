import json
import tarfile
from io import BytesIO

import pytest

from firmtrace.extraction.manifest_runner import run_extraction_manifest


def test_run_extraction_manifest_round_robin_outputs_stats(tmp_path):
    tar_a = tmp_path / "asus.tar"
    tar_b = tmp_path / "tplink.tar"
    opaque = tmp_path / "opaque.bin"
    _make_tar(tar_a, {"etc/version": "1.0.0"})
    _make_tar(tar_b, {"bin/app": "payload"})
    opaque.write_bytes(b"\x00\x01opaque")

    manifest = tmp_path / "manifest.jsonl"
    _write_jsonl(
        manifest,
        [
            _manifest_row("asus_1", "ASUS", tar_a),
            _manifest_row("asus_2", "ASUS", opaque),
            _manifest_row("tp_1", "TP-Link", tar_b),
        ],
    )

    report = run_extraction_manifest(
        manifest_path=str(manifest),
        output_dir=str(tmp_path / "run"),
        extraction_root=str(tmp_path / "extracted"),
        name="fixture_extraction",
        limit=3,
        sample_strategy="round-robin",
        run_binwalk=False,
    )

    assert report["selected_record_rows"] == 3
    assert report["full"] == 2
    assert report["failed"] == 1
    assert report["success_rate"] == pytest.approx(2 / 3)
    results = _read_jsonl(tmp_path / "run" / "extraction_results.jsonl")
    assert [row["record_id"] for row in results] == ["asus_1", "tp_1", "asus_2"]
    assert {row["filesystem_type"] for row in results} == {"TAR", "UNKNOWN"}
    failures = (tmp_path / "run" / "extraction_failures.csv").read_text(encoding="utf-8")
    assert "asus_2" in failures


def _make_tar(path, members):
    with tarfile.open(path, "w") as archive:
        for name, payload in members.items():
            data = payload.encode("utf-8")
            info = tarfile.TarInfo(name)
            info.size = len(data)
            archive.addfile(info, BytesIO(data))


def _manifest_row(record_id, vendor, firmware_path):
    return {
        "record_id": record_id,
        "job_id": f"job_{record_id}",
        "batch_id": f"{vendor}-0001",
        "vendor": vendor,
        "product": "Router",
        "model": record_id,
        "firmware_version": "1.0.0",
        "release_date": "2024-01-01",
        "download_url": f"https://downloads.example.test/{record_id}.bin",
        "target_path": str(firmware_path),
        "actual_sha256": "",
        "actual_file_size": firmware_path.stat().st_size,
        "expected_sha256": "",
        "expected_file_size": firmware_path.stat().st_size,
        "file_size_mismatch": False,
        "materialization_status": "DOWNLOADED",
        "source_run_dir": "/runs/fixture",
        "download_action": "download",
        "source_url": "",
        "plugin_name": "fixture",
        "duplicate_of_record_id": "",
    }


def _write_jsonl(path, rows):
    path.write_text("\n".join(json.dumps(row, sort_keys=True) for row in rows) + "\n", encoding="utf-8")


def _read_jsonl(path):
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
