import json
import sqlite3

from scripts.select_agentic_timeline_pilot import select


def test_selects_multi_release_device_and_leaves_evidence_unreviewed(tmp_path):
    database = tmp_path / "data.sqlite"
    with sqlite3.connect(database) as db:
        db.executescript("""
            CREATE TABLE firmware_records (record_id TEXT, vendor TEXT, product TEXT, model TEXT,
                firmware_version TEXT, download_url TEXT, raw_json TEXT, actual_sha256 TEXT);
            CREATE TABLE release_date_quality (record_id TEXT, release_date TEXT, quality TEXT, date_source TEXT);
            CREATE TABLE firmware_artifact_summary (record_id TEXT, firmware_sha256 TEXT);
            CREATE TABLE component_versions (record_id TEXT, version TEXT);
        """)
        for i in range(3):
            rid = f"fw{i}"
            db.execute("INSERT INTO firmware_records VALUES (?,?,?,?,?,?,?,?)",
                       (rid, "Vendor", "Device", "M1", str(i), "https://example.test/fw",
                        json.dumps({"source_url": "https://example.test/list"}), str(i) * 64))
            db.execute("INSERT INTO release_date_quality VALUES (?,?,?,?)",
                       (rid, "", "MISSING_OR_UNCLASSIFIED", ""))
            db.execute("INSERT INTO component_versions VALUES (?,?)", (rid, "1.0"))
    result = select(database, tmp_path / "out")
    assert result["selected_histories"] == 1
    tasks = [json.loads(line) for line in (tmp_path / "out/evidence_tasks.jsonl").read_text().splitlines()]
    assert len(tasks) == 2
    assert all(task["verdict"] == "UNREVIEWED" and task["proposed_date"] is None for task in tasks)
