import csv
import json

from firmtrace.evaluation.synology_limitations import generate_synology_extraction_limitations


def test_synology_limitations_reclassifies_packed_pat_failures(tmp_path):
    run_dir = tmp_path / "synology_run"
    run_dir.mkdir()
    packed = tmp_path / "DSM_DS116_42661.pat"
    packed.write_bytes(bytes.fromhex("6eadbeefd706000095c42069b1356356") + b"\x00" * 32)
    extracted = tmp_path / "extracted" / "fw_ok"
    extracted.mkdir(parents=True)

    rows = [
        {
            "record_id": "fw_pat",
            "vendor": "Synology",
            "model": "DS116",
            "firmware_version": "42661",
            "extraction_status": "FAILED",
            "filesystem_type": "UNKNOWN",
            "failure_reason": "no extractor handled filesystem type UNKNOWN",
            "firmware_path": str(packed),
        },
        {
            "record_id": "fw_ok",
            "vendor": "Synology",
            "model": "DS218",
            "firmware_version": "69057",
            "extraction_status": "PARTIAL",
            "filesystem_type": "SQUASHFS",
            "failure_reason": "",
            "firmware_path": str(tmp_path / "plain.bin"),
            "output_dir": str(extracted),
        },
    ]
    (run_dir / "scheduled_best_results.jsonl").write_text(
        "\n".join(json.dumps(row, sort_keys=True) for row in rows) + "\n",
        encoding="utf-8",
    )

    summary = generate_synology_extraction_limitations(
        run_dirs=[str(run_dir)],
        output_dir=str(tmp_path / "out"),
        name="fixture",
    )

    assert summary["total_attempted"] == 2
    assert summary["limitation_class_counts"]["unsupported_synology_pat_container"] == 1
    assert summary["effective_filesystem_counts"]["SYNOLOGY_PAT"] == 1

    by_class = _read_csv(tmp_path / "out" / "synology_extraction_limitation_by_class.csv")
    pat_row = next(row for row in by_class if row["limitation_class"] == "unsupported_synology_pat_container")
    assert pat_row["effective_filesystem_type"] == "SYNOLOGY_PAT"
    assert pat_row["count"] == "1"

    appendix = (tmp_path / "out" / "synology_extraction_limitation_appendix.md").read_text(encoding="utf-8")
    assert "SYNOLOGY_PAT" in appendix


def _read_csv(path):
    with path.open(newline="", encoding="utf-8") as handle:
        return list(csv.DictReader(handle))
