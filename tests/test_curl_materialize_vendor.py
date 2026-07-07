from __future__ import annotations

import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess


def _load_module():
    path = Path(__file__).resolve().parents[1] / "scripts" / "curl_materialize_vendor.py"
    spec = importlib.util.spec_from_file_location("curl_materialize_vendor", path)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


def test_curl_materialize_vendor_writes_compatible_artifacts(tmp_path, monkeypatch):
    module = _load_module()
    payload = b"firmware-bytes"
    target = tmp_path / "blobs" / "dlink.zip"
    jobs = tmp_path / "download_jobs.jsonl"
    row = {
        "job_id": "job_dlink",
        "batch_id": "batch_001",
        "vendor": "D-Link",
        "download_url": "https://example.invalid/fw.zip",
        "target_path": str(target),
        "temp_path": str(target) + ".part",
        "expected_sha256": hashlib.sha256(payload).hexdigest(),
        "expected_file_size": len(payload),
    }
    jobs.write_text(json.dumps(row) + "\n", encoding="utf-8")

    def fake_run(cmd, stdout, stderr, text):
        output_path = Path(cmd[cmd.index("-o") + 1])
        output_path.write_bytes(payload)
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(module.subprocess, "run", fake_run)

    summary = module.curl_materialize_vendor(
        jobs_path=jobs,
        vendor="D-Link",
        output_dir=tmp_path / "run",
    )

    assert summary["completed_jobs"] == 1
    assert summary["status_counts"] == {"DOWNLOADED": 1}
    assert target.read_bytes() == payload
    result = json.loads((tmp_path / "run" / "download_results.jsonl").read_text(encoding="utf-8"))
    assert result["status"] == "DOWNLOADED"
    assert result["actual_file_size"] == len(payload)
    assert (tmp_path / "run" / "download_run_summary.json").exists()
    assert (tmp_path / "run" / "download_results.csv").exists()
