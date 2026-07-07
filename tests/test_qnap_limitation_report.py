import importlib.util
import json
from pathlib import Path


def _load_module():
    path = Path(__file__).resolve().parents[1] / "scripts" / "generate_qnap_limitation_report.py"
    spec = importlib.util.spec_from_file_location("generate_qnap_limitation_report", path)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


def test_qnap_limitation_report_recommends_stopping_wrapper_heavy_shard(tmp_path):
    report = _load_module()
    shard = "qnap_zip_wrapper_img_mini"
    extraction = tmp_path / "extraction_runs" / shard
    component = tmp_path / "component_runs" / shard
    audit = tmp_path / "content_audits" / shard
    extraction.mkdir(parents=True)
    component.mkdir(parents=True)
    audit.mkdir(parents=True)
    (extraction / "extraction_manifest_run_summary.json").write_text(
        json.dumps({"selected_record_rows": 40, "full": 39, "partial": 1, "failed": 0, "success_rate": 1.0}),
        encoding="utf-8",
    )
    (component / "component_run_summary.json").write_text(
        json.dumps({"attempted_firmware": 40, "firmware_with_components": 0, "total_identifications": 0, "coverage_rate": 0.0}),
        encoding="utf-8",
    )
    (audit / "qnap_content_audit_summary.json").write_text(
        json.dumps({"source_exists": 40, "total_userspace_landmarks": 0, "total_elf_files": 10}),
        encoding="utf-8",
    )

    rows = report.build_rows(tmp_path)

    assert rows[0]["recommendation"] == "stop_deep_escalation_package_wrapper_heavy"


def test_qnap_limitation_report_uses_extraction_runs_as_primary_table(tmp_path):
    report = _load_module()
    shard = "qnap_zip_wrapper_img_mini"
    extraction = tmp_path / "extraction_runs" / shard
    matching_audit = tmp_path / "content_audits" / f"{shard}_existing_raw_20260624"
    orphan_audit = tmp_path / "content_audits" / "qnap_orphan_audit_only"
    extraction.mkdir(parents=True)
    matching_audit.mkdir(parents=True)
    orphan_audit.mkdir(parents=True)
    (extraction / "extraction_manifest_run_summary.json").write_text(
        json.dumps({"selected_record_rows": 40, "full": 39, "partial": 1, "failed": 0, "success_rate": 1.0}),
        encoding="utf-8",
    )
    (matching_audit / "qnap_content_audit_summary.json").write_text(
        json.dumps({"source_exists": 20, "total_userspace_landmarks": 0, "total_elf_files": 5}),
        encoding="utf-8",
    )
    (orphan_audit / "qnap_content_audit_summary.json").write_text(
        json.dumps({"source_exists": 99, "total_userspace_landmarks": 99, "total_elf_files": 99}),
        encoding="utf-8",
    )

    rows = report.build_rows(tmp_path)

    assert [row["shard"] for row in rows] == [shard]
    assert rows[0]["audit_source_exists"] == 20
