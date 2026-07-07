import csv
import importlib.util
import json
from pathlib import Path
import sys


def _load_module():
    script = Path(__file__).resolve().parents[1] / "scripts" / "generate_firmware_expansion_plan.py"
    spec = importlib.util.spec_from_file_location("generate_firmware_expansion_plan", script)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def test_generate_firmware_expansion_plan_deduplicates_and_prioritizes_underrepresented_vendors(tmp_path):
    module = _load_module()
    timeline = tmp_path / "timeline"
    timeline.mkdir()
    _write_csv(
        timeline / "timeline_releases.csv",
        [
            {"record_id": "fw_a1", "vendor": "A"},
            {"record_id": "fw_a2", "vendor": "A"},
            {"record_id": "fw_b1", "vendor": "B"},
        ],
    )
    manifest = tmp_path / "candidates.jsonl"
    _write_jsonl(
        manifest,
        [
            {"record_id": "fw_a2", "vendor": "A", "product": "Router", "download_url": "https://a/old.bin"},
            {"record_id": "fw_c1", "vendor": "C", "product": "Router", "download_url": "https://c/1.bin"},
            {"record_id": "fw_b2", "vendor": "B", "product": "Router", "download_url": "https://b/2.bin"},
            {"record_id": "fw_c1", "vendor": "C", "product": "Router", "download_url": "https://c/1-dup.bin"},
        ],
    )

    summary = module.generate_firmware_expansion_plan(
        current_timeline_dir=timeline,
        candidate_manifests=[("round3", manifest)],
        output_dir=tmp_path / "plan",
        target_firmware_count=5,
        expected_success_rate=1.0,
    )

    assert summary["current_analyzed_firmware_count"] == 3
    assert summary["additional_analyzed_needed"] == 2
    assert summary["materialization_needed"] == 2
    assert summary["new_candidate_rows"] == 2
    assert summary["already_analyzed_rows"] == 1
    assert summary["duplicate_candidate_rows"] == 1

    candidates = _read_csv(tmp_path / "plan" / "firmware_expansion_candidates.csv")
    assert candidates[0]["vendor"] == "C"
    assert candidates[0]["selected_for_target"] == "true"
    selected = _read_jsonl(tmp_path / "plan" / "firmware_expansion_selected_records.jsonl")
    assert [row["record_id"] for row in selected] == ["fw_c1", "fw_b2"]


def _write_csv(path, rows):
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


def _write_jsonl(path, rows):
    path.write_text("\n".join(json.dumps(row) for row in rows) + "\n", encoding="utf-8")


def _read_csv(path):
    with path.open(newline="", encoding="utf-8") as handle:
        return list(csv.DictReader(handle))


def _read_jsonl(path):
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
