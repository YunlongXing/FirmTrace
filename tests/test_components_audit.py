import csv
import json

from firmtrace.cli import main
from firmtrace.components.audit import audit_component_run


def test_component_run_audit_flags_suspicious_versions_and_no_component_groups(tmp_path):
    run_dir = _build_component_run(tmp_path)

    summary = audit_component_run(run_dir=str(run_dir), output_dir=str(tmp_path / "audit"), name="fixture_audit")

    assert summary["suspicious_version_rows"] == 2
    assert summary["unknown_version_rows"] == 1
    assert summary["firmware_without_components"] == 2
    assert summary["suspicious_reason_counts"]["short_numeric_version"] == 1
    assert summary["suspicious_reason_counts"]["possible_toolchain_uclibc_string"] == 1
    assert summary["no_component_reason_counts"]["partial_extraction"] == 1
    assert summary["no_component_reason_counts"]["zip_wrapper_or_non_rootfs"] == 1

    suspicious = _read_csv(tmp_path / "audit" / "suspicious_component_versions.csv")
    assert {row["component_name"] for row in suspicious} == {"BusyBox", "uClibc"}
    no_component = _read_csv(tmp_path / "audit" / "no_component_by_vendor_filesystem.csv")
    assert {row["audit_reason"] for row in no_component} == {"partial_extraction", "zip_wrapper_or_non_rootfs"}


def test_cli_component_run_audit(tmp_path, capsys):
    run_dir = _build_component_run(tmp_path)

    assert main(["component-run-audit", "--run-dir", str(run_dir), "--output-dir", str(tmp_path / "audit")]) == 0
    outputs = json.loads(capsys.readouterr().out)

    assert outputs["summary_json"].endswith("component_run_audit_summary.json")
    assert (tmp_path / "audit" / "component_quality_by_vendor.csv").exists()


def _build_component_run(tmp_path):
    run_dir = tmp_path / "run"
    run_dir.mkdir()
    _write_jsonl(
        run_dir / "component_identifications.jsonl",
        [
            _identification("ASUS", "fw_1", "BusyBox", "50", "binary_string", "bin/app", "BusyBox v50"),
            _identification(
                "ASUS",
                "fw_1",
                "uClibc",
                "4.5.3",
                "binary_string",
                "usr/lib/libstdc++.so.6",
                "uclibc-4.5.3",
            ),
            _identification("TP-Link", "fw_2", "SQLite", "unknown", "file_path", "usr/lib/libsqlite3.so.0", "libsqlite3.so.0"),
        ],
    )
    _write_jsonl(
        run_dir / "component_firmware_summary.jsonl",
        [
            _firmware("ASUS", "fw_1", "FULL", "SQUASHFS", 2),
            _firmware("TP-Link", "fw_2", "FULL", "SQUASHFS", 1),
            _firmware("NETGEAR", "fw_3", "FULL", "ZIP", 0),
            _firmware("Linksys", "fw_4", "PARTIAL", "SQUASHFS", 0),
        ],
    )
    _write_jsonl(
        run_dir / "selected_component_manifest.jsonl",
        [
            {"record_id": "fw_1", "number_of_files": 10, "extracted_size": 1000},
            {"record_id": "fw_2", "number_of_files": 8, "extracted_size": 800},
            {"record_id": "fw_3", "number_of_files": 1, "extracted_size": 100},
            {"record_id": "fw_4", "number_of_files": 3, "extracted_size": 300},
        ],
    )
    return run_dir


def _identification(vendor, record_id, component, version, source_type, file_path, matched_text):
    return {
        "vendor": vendor,
        "product": "Router",
        "model": record_id,
        "record_id": record_id,
        "component_name": component,
        "version": version,
        "confidence": 0.9,
        "evidence_count": 1,
        "evidence_types": source_type,
        "source_root": f"/tmp/{record_id}",
        "evidence_json": json.dumps(
            [
                {
                    "source_type": source_type,
                    "file_path": file_path,
                    "matched_text": matched_text,
                    "version": version,
                }
            ],
            sort_keys=True,
        ),
    }


def _firmware(vendor, record_id, status, filesystem, component_count):
    return {
        "vendor": vendor,
        "product": "Router",
        "model": record_id,
        "record_id": record_id,
        "extraction_status": status,
        "filesystem_type": filesystem,
        "firmware_version": "1.0.0",
        "source_root": f"/tmp/{record_id}",
        "component_count": component_count,
        "evidence_count": component_count,
    }


def _write_jsonl(path, rows):
    path.write_text("\n".join(json.dumps(row, sort_keys=True) for row in rows) + "\n", encoding="utf-8")


def _read_csv(path):
    with path.open(newline="", encoding="utf-8") as handle:
        return list(csv.DictReader(handle))
