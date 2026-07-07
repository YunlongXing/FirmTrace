import csv
import json

from firmtrace.evaluation.extraction_batch_report import generate_extraction_batch_report


def test_extraction_batch_report_groups_runs_and_offset_clusters(tmp_path):
    tp = tmp_path / "tp_link"
    ng = tmp_path / "netgear"
    asus = tmp_path / "asus"
    synology = tmp_path / "synology"
    tp.mkdir()
    ng.mkdir()
    asus.mkdir()
    synology.mkdir()
    _write_jsonl(
        tp / "scheduled_best_results.jsonl",
        [
            _row("fw_tp_1", "TP-Link", "FULL", "ZIP"),
            _row("fw_tp_2", "TP-Link", "PARTIAL", "SQUASHFS", "unsquashfs failed at offset 4859924 for image"),
            _row("fw_tp_3", "TP-Link", "PARTIAL", "SQUASHFS", "unsquashfs failed at offset 4859924 for image"),
        ],
    )
    _write_jsonl(
        ng / "scheduled_best_results.jsonl",
        [
            _row("fw_ng_1", "NETGEAR", "FULL", "ZIP"),
            _row("fw_ng_2", "NETGEAR", "FAILED", "JBOOT", "no extractor handled filesystem type JBOOT"),
        ],
    )
    _write_jsonl(
        asus / "scheduled_best_results.jsonl",
        [
            _row(
                "fw_asus_1",
                "ASUS",
                "PARTIAL",
                "SQUASHFS",
                "unsquashfs failed at offset 1101666 for image: stderr=Reading a different endian SQUASHFS filesystem",
            ),
        ],
    )
    _write_jsonl(
        synology / "scheduled_best_results.jsonl",
        [
            _row(
                "fw_synology_1",
                "Synology",
                "FAILED",
                "SYNOLOGY_PAT",
                "no extractor handled filesystem type SYNOLOGY_PAT",
            ),
        ],
    )

    report = generate_extraction_batch_report(
        run_dirs=[str(tp), str(ng), str(asus), str(synology)],
        output_dir=str(tmp_path / "report"),
        name="fixture",
        focus_vendor="TP-Link",
    )

    assert report["total"]["total"] == 7
    assert report["total"]["full"] == 2
    assert report["total"]["partial"] == 3
    assert report["total"]["failed"] == 2

    vendor_rows = _read_csv(tmp_path / "report" / "extraction_by_vendor.csv")
    tp_row = next(row for row in vendor_rows if row["vendor"] == "TP-Link")
    assert tp_row["total"] == "3"
    assert tp_row["partial"] == "2"

    offset_rows = _read_csv(tmp_path / "report" / "partial_offset_clusters.csv")
    assert len(offset_rows) == 1
    assert offset_rows[0]["vendor"] == "TP-Link"
    assert offset_rows[0]["offset"] == "4859924"
    assert offset_rows[0]["count"] == "2"

    reason_rows = _read_csv(tmp_path / "report" / "nonfull_failure_reasons.csv")
    asus_reason = next(row for row in reason_rows if row["vendor"] == "ASUS")
    assert asus_reason["failure_class"] == "squashfs_different_endian"

    class_rows = _read_csv(tmp_path / "report" / "nonfull_failure_classes.csv")
    classes = {(row["vendor"], row["failure_class"]): row for row in class_rows}
    assert classes[("ASUS", "squashfs_different_endian")]["count"] == "1"
    assert classes[("NETGEAR", "unsupported_jboot_container")]["count"] == "1"
    assert classes[("Synology", "unsupported_synology_pat_container")]["count"] == "1"

    markdown = (tmp_path / "report" / "fixture.md").read_text(encoding="utf-8")
    assert "Extraction Batch Report" in markdown
    assert "TP-Link" in markdown


def _row(record_id, vendor, status, filesystem, reason=""):
    return {
        "record_id": record_id,
        "vendor": vendor,
        "product": "Router",
        "model": record_id.replace("fw_", "").upper(),
        "firmware_version": "1.0.0",
        "extraction_status": status,
        "filesystem_type": filesystem,
        "failure_reason": reason,
    }


def _write_jsonl(path, rows):
    path.write_text("\n".join(json.dumps(row, sort_keys=True) for row in rows) + "\n", encoding="utf-8")


def _read_csv(path):
    with path.open(newline="", encoding="utf-8") as handle:
        return list(csv.DictReader(handle))
