import json
import tarfile
from io import BytesIO

from firmtrace.extraction.scheduler import run_scheduled_extraction_manifest


def test_scheduled_extraction_escalates_failed_unknown_and_merges_best(tmp_path, monkeypatch):
    tool_dir = tmp_path / "tools"
    tool_dir.mkdir()
    binwalk = tool_dir / "binwalk"
    binwalk.write_text(
        "#!/bin/sh\n"
        "if [ \"$1\" = \"--version\" ]; then echo 'binwalk fixture'; exit 0; fi\n"
        "cat <<'OUT'\n"
        "DECIMAL       HEXADECIMAL     DESCRIPTION\n"
        "--------------------------------------------------------------------------------\n"
        "128           0x80            JBOOT STAG header, image id: 1\n"
        "OUT\n"
    )
    binwalk.chmod(0o755)
    monkeypatch.setenv("PATH", f"{tool_dir}:/usr/bin:/bin")

    tar_path = tmp_path / "asus.tar"
    _make_tar(tar_path, {"etc/version": "1.0.0"})
    linksys = tmp_path / "linksys.bin"
    linksys.write_bytes(b"\x00\x01opaque")

    manifest = tmp_path / "manifest.jsonl"
    _write_jsonl(
        manifest,
        [
            _manifest_row("fw_asus", "ASUS", tar_path),
            _manifest_row("fw_linksys", "Linksys", linksys),
        ],
    )

    report = run_scheduled_extraction_manifest(
        manifest_path=str(manifest),
        output_dir=str(tmp_path / "scheduled"),
        extraction_root=str(tmp_path / "extracted"),
        name="fixture_scheduled",
        sample_strategy="first",
        escalation_sample_strategy="round-robin",
        max_depth=2,
        binwalk_timeout=30,
    )

    assert report["cheap_pass"]["attempted"] == 2
    assert report["escalation"]["candidate_rows"] == 1
    assert report["binwalk_escalation"]["attempted"] == 1
    assert report["best"]["full"] == 1
    assert report["best"]["failed"] == 1
    assert report["improved_rows"] == 1

    candidates = _read_jsonl(tmp_path / "scheduled" / "escalation_candidates.jsonl")
    assert candidates[0]["record_id"] == "fw_linksys"
    assert "failed" in candidates[0]["escalation_reasons"]
    assert "unknown_filesystem" in candidates[0]["escalation_reasons"]

    best = {row["record_id"]: row for row in _read_jsonl(tmp_path / "scheduled" / "scheduled_best_results.jsonl")}
    assert best["fw_asus"]["selected_stage"] == "cheap_pass"
    assert best["fw_asus"]["extraction_status"] == "FULL"
    assert best["fw_linksys"]["selected_stage"] == "binwalk_escalation"
    assert best["fw_linksys"]["filesystem_type"] == "JBOOT"


def test_scheduled_extraction_escalates_priority_vendor(tmp_path):
    tar_path = tmp_path / "linksys.tar"
    _make_tar(tar_path, {"etc/version": "1.0.0"})
    manifest = tmp_path / "manifest.jsonl"
    _write_jsonl(manifest, [_manifest_row("fw_linksys", "Linksys", tar_path)])

    report = run_scheduled_extraction_manifest(
        manifest_path=str(manifest),
        output_dir=str(tmp_path / "scheduled"),
        extraction_root=str(tmp_path / "extracted"),
        name="fixture_priority_vendor",
        escalation_vendors=["Linksys"],
        max_depth=2,
    )

    assert report["cheap_pass"]["full"] == 1
    assert report["escalation"]["candidate_rows"] == 1
    candidates = _read_jsonl(tmp_path / "scheduled" / "escalation_candidates.jsonl")
    assert candidates[0]["escalation_reasons"] == ["priority_vendor"]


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
