import json

from firmtrace.cli import main
from firmtrace.collection.archive_reindex import plan_archive_reindex


def test_plan_archive_reindex_preserves_batch_run_prefix(tmp_path):
    run_dir, extraction_root = _make_scheduled_run(tmp_path)

    plan = plan_archive_reindex(
        run_dirs=[str(run_dir)],
        archive_root="/home/dragon/firmtrace_archive/metadata_baseline_v2_20260602",
        output_dir=str(tmp_path / "reindex-plan"),
        name="fixture_reindex",
    )

    assert plan["item_count"] == 2
    rows = _read_jsonl(tmp_path / "reindex-plan" / "archive_reindex_items.jsonl")
    first = rows[0]
    assert first["destination_relative_path"] == (
        "extracted/vendor_batches_20260603/asus_remaining_after500/cheap_pass/fw_asus"
    )
    candidates = json.loads(first["legacy_candidates_json"])
    assert "extracted/fw_asus" in candidates
    assert "extracted/cheap_pass/fw_asus" in candidates
    assert str(extraction_root) in plan["runs"][0]["extraction_root"]

    script = (tmp_path / "reindex-plan" / "archive_reindex_apply.sh").read_text(encoding="utf-8")
    assert "DRY_RUN=${DRY_RUN:-1}" in script
    assert "MOVE $source_relative -> $destination_relative" in script
    assert "extracted/vendor_batches_20260603/asus_remaining_after500/cheap_pass/fw_asus" in script


def test_cli_archive_reindex_plan(tmp_path, capsys):
    run_dir, _ = _make_scheduled_run(tmp_path)
    output_dir = tmp_path / "cli-reindex"

    assert (
        main(
            [
                "archive-reindex-plan",
                "--run-dir",
                str(run_dir),
                "--archive-root",
                "/archive/root",
                "--output-dir",
                str(output_dir),
                "--legacy-root",
                "extracted",
                "--legacy-root",
                "extracted/_misplaced_before_fix",
            ]
        )
        == 0
    )

    outputs = json.loads(capsys.readouterr().out)
    assert outputs["plan_json"].endswith("archive_reindex_plan.json")
    plan = json.loads((output_dir / "archive_reindex_plan.json").read_text(encoding="utf-8"))
    assert plan["legacy_roots"] == ["extracted", "extracted/_misplaced_before_fix"]
    script = (output_dir / "archive_reindex_apply.sh").read_text(encoding="utf-8")
    assert "extracted/_misplaced_before_fix/cheap_pass/fw_asus" in script


def _make_scheduled_run(tmp_path):
    run_dir = (
        tmp_path
        / "reports"
        / "metadata_baseline_v2_20260602"
        / "extraction_runs"
        / "vendor_batches_20260603"
        / "asus_remaining_after500"
    )
    extraction_root = (
        tmp_path
        / "extracted"
        / "metadata_baseline_v2_20260602"
        / "vendor_batches_20260603"
        / "asus_remaining_after500"
    )
    run_dir.mkdir(parents=True)
    (extraction_root / "cheap_pass" / "fw_asus").mkdir(parents=True)
    (extraction_root / "binwalk_escalation" / "fw_linksys").mkdir(parents=True)
    rows = [
        {
            "record_id": "fw_asus",
            "vendor": "ASUS",
            "output_dir": str(extraction_root / "cheap_pass" / "fw_asus"),
            "extraction_status": "FULL",
            "filesystem_type": "SQUASHFS",
        },
        {
            "record_id": "fw_linksys",
            "vendor": "Linksys",
            "output_dir": str(extraction_root / "binwalk_escalation" / "fw_linksys"),
            "extraction_status": "PARTIAL",
            "filesystem_type": "SQUASHFS",
        },
    ]
    _write_jsonl(run_dir / "scheduled_best_results.jsonl", rows)
    (run_dir / "scheduled_extraction_summary.json").write_text(
        json.dumps({"name": "scheduled", "extraction_root": str(extraction_root)}, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    return run_dir, extraction_root


def _write_jsonl(path, rows):
    path.write_text("\n".join(json.dumps(row, sort_keys=True) for row in rows) + "\n", encoding="utf-8")


def _read_jsonl(path):
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
