from datetime import date
from hashlib import sha256
import json

from scripts.backfill_avm_release_notes import build, verified_date


NOTE = b"Product: FRITZ!Box 7490\nVersion: FRITZ!OS 7.62\nRelease Date: 08/01/2026\n"
URL = "https://download.avm.de/fritzbox/fritzbox-7490/belgium/fritz.os/FRITZ.Box_7490-07.62.image"


def test_verified_date_checks_snapshot_and_filename(tmp_path):
    digest = sha256(NOTE).hexdigest()
    snapshots = tmp_path / "note_snapshots"
    snapshots.mkdir()
    (snapshots / f"{digest}.txt").write_bytes(NOTE)
    audit = {"http_status": 200, "note_sha256": digest, "snapshot_dir": snapshots,
             "note_version": "7.62", "note_release_date": "2026-08-01",
             "note_product": "FRITZ!Box 7490",
             "note_url": URL.rsplit("/", 1)[0] + "/info_en.txt"}
    row = {"model": "FRITZ!Box 7490", "firmware_version": "07.62", "download_url": URL}
    assert verified_date(row, audit, date(2026, 11, 2)) == ("2026-08-01", "VERIFIED")
    assert verified_date({**row, "firmware_version": "07.61"}, audit,
                         date(2026, 11, 2))[0] is None
    (snapshots / f"{digest}.txt").write_bytes(b"tampered")
    assert verified_date(row, audit, date(2026, 11, 2))[1] == "SNAPSHOT_HASH_MISMATCH"


def test_build_preserves_source_manifest(tmp_path):
    plan = tmp_path / "plan.jsonl"
    materialized = tmp_path / "materialized.jsonl"
    row = {"vendor": "AVM", "record_id": "a", "model": "FRITZ!Box 7490",
           "firmware_version": "07.62", "download_url": URL}
    plan.write_text(json.dumps(row) + "\n")
    materialized.write_text(json.dumps(row) + "\n")
    audit_dir = tmp_path / "audit"
    snapshots = audit_dir / "note_snapshots"
    snapshots.mkdir(parents=True)
    digest = sha256(NOTE).hexdigest()
    (snapshots / f"{digest}.txt").write_bytes(NOTE)
    audit_path = audit_dir / "audit.jsonl"
    audit_path.write_text(json.dumps({
        "record_id": "a", "http_status": 200, "note_sha256": digest,
        "note_version": "7.62", "note_release_date": "2026-08-01",
        "note_product": "FRITZ!Box 7490",
        "note_url": URL.rsplit("/", 1)[0] + "/info_en.txt",
    }) + "\n")
    summary = build(plan, materialized, [audit_path], tmp_path / "out", date(2026, 11, 2))
    assert summary["newly_dated"] == 1
    assert json.loads(materialized.read_text()) == row
    updated = json.loads((tmp_path / "out" /
                          "extraction_input_manifest.avm_release_notes.jsonl").read_text())
    assert updated["release_date"] == "2026-08-01"
    assert updated["date_source"] == "avm_official_release_note"
