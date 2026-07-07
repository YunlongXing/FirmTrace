import csv
import json

from firmtrace.cli import main
from firmtrace.components.merge_runs import merge_component_identification_runs


def test_merge_component_identification_runs_recomputes_summary(tmp_path):
    run_a = _build_run(tmp_path, "asus", "ASUS", "fw_1", component_count=1, identifications=[_identification("ASUS", "fw_1")])
    run_b = _build_run(tmp_path, "netgear", "NETGEAR", "fw_2", component_count=0, identifications=[])

    summary = merge_component_identification_runs(
        run_dirs=[str(run_a), str(run_b)],
        output_dir=str(tmp_path / "merged"),
        name="fixture_merged",
    )

    assert summary["attempted_firmware"] == 2
    assert summary["selected_manifest_rows"] == 2
    assert summary["firmware_with_components"] == 1
    assert summary["total_identifications"] == 1
    assert summary["unique_components"] == 1
    assert summary["coverage_rate"] == 0.5

    rows = _read_jsonl(tmp_path / "merged" / "component_identifications.jsonl")
    assert rows[0]["identification_index"] == 1
    assert (tmp_path / "merged" / "component_top_components.csv").exists()

    vendor_rows = _read_csv(tmp_path / "merged" / "component_coverage_by_vendor.csv")
    assert {row["vendor"] for row in vendor_rows} == {"ASUS", "NETGEAR"}


def test_cli_component_merge_runs(tmp_path, capsys):
    run_a = _build_run(tmp_path, "asus", "ASUS", "fw_1", component_count=1, identifications=[_identification("ASUS", "fw_1")])
    run_b = _build_run(tmp_path, "netgear", "NETGEAR", "fw_2", component_count=0, identifications=[])

    assert main(
        [
            "component-merge-runs",
            "--run-dir",
            str(run_a),
            "--run-dir",
            str(run_b),
            "--output-dir",
            str(tmp_path / "merged"),
        ]
    ) == 0
    outputs = json.loads(capsys.readouterr().out)

    assert outputs["summary_json"].endswith("component_run_summary.json")
    assert (tmp_path / "merged" / "selected_component_manifest.jsonl").exists()


def _build_run(tmp_path, name, vendor, record_id, component_count, identifications):
    run = tmp_path / name
    run.mkdir()
    _write_jsonl(run / "component_identifications.jsonl", identifications)
    _write_jsonl(run / "component_firmware_summary.jsonl", [_firmware(vendor, record_id, component_count)])
    _write_jsonl(run / "selected_component_manifest.jsonl", [_manifest(vendor, record_id)])
    (run / "component_run_summary.json").write_text(
        json.dumps(
            {
                "name": name,
                "started_at": "2026-06-04T00:00:00Z",
                "finished_at": "2026-06-04T00:01:00Z",
                "manifest_path": "/tmp/component_manifest.jsonl",
                "output_dir": str(run),
                "selected_manifest_rows": 1,
                "attempted_firmware": 1,
                "firmware_with_components": 1 if component_count else 0,
                "total_identifications": len(identifications),
                "errors": 0,
                "missing_source": 0,
            },
            sort_keys=True,
        )
        + "\n",
        encoding="utf-8",
    )
    return run


def _identification(vendor, record_id):
    return {
        "identification_index": 99,
        "identification_id": "",
        "record_id": record_id,
        "extraction_id": "",
        "vendor": vendor,
        "product": "Router",
        "model": record_id,
        "firmware_version": "1.0.0",
        "extraction_status": "FULL",
        "filesystem_type": "SQUASHFS",
        "component_name": "OpenSSL",
        "version": "1.0.2u",
        "confidence": 0.966,
        "evidence_count": 2,
        "evidence_types": "binary_string;elf_metadata",
        "source_root": f"/tmp/{record_id}",
        "source_relative_path": record_id,
        "run_name": "fixture",
        "detected_at": "2026-06-04T00:00:00Z",
        "evidence_json": "[]",
    }


def _firmware(vendor, record_id, component_count):
    evidence_count = 2 if component_count else 0
    return {
        "manifest_index": 1 if vendor == "ASUS" else 2,
        "record_id": record_id,
        "extraction_id": "",
        "vendor": vendor,
        "product": "Router",
        "model": record_id,
        "firmware_version": "1.0.0",
        "extraction_status": "FULL",
        "filesystem_type": "SQUASHFS",
        "source_root": f"/tmp/{record_id}",
        "identification_status": "OK" if component_count else "NO_COMPONENTS",
        "component_count": component_count,
        "evidence_count": evidence_count,
        "highest_confidence": 0.966 if component_count else 0.0,
        "error": "",
        "package_metadata_evidence": 0,
        "binary_string_evidence": evidence_count,
        "elf_metadata_evidence": evidence_count,
        "symbol_signature_evidence": 0,
        "file_path_evidence": 0,
    }


def _manifest(vendor, record_id):
    return {
        "manifest_index": 1 if vendor == "ASUS" else 2,
        "record_id": record_id,
        "vendor": vendor,
        "source_root": f"/tmp/{record_id}",
        "extraction_status": "FULL",
        "filesystem_type": "SQUASHFS",
    }


def _write_jsonl(path, rows):
    path.write_text("\n".join(json.dumps(row, sort_keys=True) for row in rows) + ("\n" if rows else ""), encoding="utf-8")


def _read_jsonl(path):
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def _read_csv(path):
    with path.open(newline="", encoding="utf-8") as handle:
        return list(csv.DictReader(handle))
