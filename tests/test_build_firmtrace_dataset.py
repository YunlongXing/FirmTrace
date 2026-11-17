import json
import sqlite3

from scripts.build_firmtrace_dataset import build_dataset
from scripts.verify_firmtrace_freeze import verify


def write_jsonl(path, rows):
    path.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")


def test_freeze_preserves_failures_without_promoting_html_hash(tmp_path):
    paper = tmp_path / "paper.jsonl"
    expansion = tmp_path / "expansion.jsonl"
    plan = tmp_path / "plan.jsonl"
    overlay = tmp_path / "overlay.jsonl"
    usable = tmp_path / "usable.jsonl"
    runs = tmp_path / "runs/vendor_zyxel"
    runs.mkdir(parents=True)
    write_jsonl(paper, [{"record_id": "a", "vendor": "A", "product": "P", "model": "M",
                         "firmware_version": "1", "download_url": "https://a/fw",
                         "release_date": "2020-01-01", "date_source": "vendor",
                         "firmware_sha256": "a" * 64, "firmware_path": "/stored/fw",
                         "expected_sha256": "a" * 64, "expected_file_size": 1024,
                         "extraction_status": "FULL"}])
    write_jsonl(expansion, [{"record_id": "a", "vendor": "A", "product": "P", "model": "M2",
                             "firmware_version": "1", "download_url": "https://a/fw",
                             "collected_at": "2026-09-04T00:00:00Z"},
                            {"record_id": "b", "vendor": "Zyxel", "product": "P", "model": "M",
                             "firmware_version": "2", "download_url": "https://z/fw"}])
    write_jsonl(plan, [{"record_id": "b", "vendor": "Zyxel", "job_id": "job-1"}])
    write_jsonl(overlay, [])
    write_jsonl(usable, [])
    write_jsonl(runs / "download_results.jsonl", [{"job_id": "job-1", "status": "CONTENT_REJECTED",
                                                  "actual_sha256": "h" * 64, "actual_file_size": 2200,
                                                  "failure_reason": "html_login"}])
    summary = build_dataset([("paper", paper), ("expansion", expansion)], plan, tmp_path / "runs",
                            overlay, usable, tmp_path / "out")
    assert summary["firmware_records"] == 2
    records = {row["record_id"]: row for line in (tmp_path / "out/firmware_records.jsonl").read_text().splitlines()
               if (row := json.loads(line))}
    assert records["b"]["actual_sha256"] is None
    assert records["b"]["download_observed_sha256"] == "h" * 64
    assert records["b"]["materialization_status"] == "CONTENT_REJECTED"
    assert records["b"]["download_failure_reason"] == "html_login"
    assert records["a"]["release_date"] == "2020-01-01"
    assert records["a"]["actual_sha256"] == "a" * 64
    assert records["a"]["collected_at"] == "2026-09-04T00:00:00Z"
    assert records["a"]["collection_timestamps"] == [
        {"source_label": "expansion", "collected_at": "2026-09-04T00:00:00Z"}]
    assert records["a"]["advertised_sha256"] == "a" * 64
    assert records["a"]["advertised_file_size"] == 1024
    assert records["a"]["materialization_status"] == "EXTRACTION_INPUT"
    links = [json.loads(line) for line in (tmp_path / "out/firmware_product_links.jsonl").read_text().splitlines()]
    assert {link["model"] for link in links if link["record_id"] == "a"} == {"M", "M2"}
    assert summary["multi_model_records"] == 1
    with sqlite3.connect(tmp_path / "out/firmtrace_collection.sqlite") as db:
        assert db.execute("SELECT COUNT(*) FROM firmware_records").fetchone()[0] == 2
        assert db.execute("SELECT COUNT(*) FROM observations").fetchone()[0] == 3
        assert db.execute("SELECT COUNT(*) FROM firmware_product_links").fetchone()[0] == 3
    assert verify(tmp_path / "out")["ok"]


def test_freeze_verifier_detects_tampering(tmp_path):
    root = tmp_path / "freeze"
    root.mkdir()
    (root / "SHA256SUMS").write_text("0" * 64 + "  dataset_summary.json\n", encoding="utf-8")
    (root / "dataset_summary.json").write_text("{}", encoding="utf-8")
    report = verify(root)
    assert not report["ok"]
    assert any("checksum mismatch" in error for error in report["errors"])
    assert "SQLite collection database missing" in report["errors"]
