import csv
import importlib.util
from pathlib import Path
import sys


def _load_module():
    script = Path(__file__).resolve().parents[1] / "scripts" / "audit_validation_errors.py"
    spec = importlib.util.spec_from_file_location("audit_validation_errors", script)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def test_validation_error_audit_classifies_component_and_vulnerability_failures(tmp_path):
    module = _load_module()
    validation = tmp_path / "validation"
    component_dir = validation / "component_identification_ubiquiti_openai_full80"
    vulnerability_dir = validation / "vulnerability_openai_full120"
    component_dir.mkdir(parents=True)
    vulnerability_dir.mkdir(parents=True)

    _write_csv(
        component_dir / "component_identification_llm_annotations.csv",
        [
            {
                "sample_id": "c1",
                "record_id": "fw1",
                "vendor": "Ubiquiti",
                "component_name": "OpenSSL",
                "version": "1.0.1f",
                "llm_decision": "reject",
                "llm_confidence": "0.9",
                "llm_rationale": "file paths show libssl.so.1.1 and contradict this version",
            },
            {
                "sample_id": "c2",
                "record_id": "fw2",
                "vendor": "Ubiquiti",
                "component_name": "zlib",
                "version": "1.default.constants",
                "llm_decision": "reject",
                "llm_confidence": "0.9",
                "llm_rationale": "not a real version",
            },
        ],
    )
    _write_csv(
        vulnerability_dir / "vulnerability_llm_annotations.csv",
        [
            {
                "sample_id": "v1",
                "record_id": "fw3",
                "vendor": "NETGEAR",
                "canonical_component": "OpenSSL",
                "version": "1.0.1",
                "vulnerability_id": "CVE-1",
                "mapping_status": "POTENTIAL",
                "match_method": "nvd_cpe_query_potential",
                "mapping_confidence": "0.59",
                "llm_gold_decision": "uncertain",
                "llm_gold_affected": "uncertain",
                "llm_confidence": "0.6",
                "llm_rationale": "no explicit affected version ranges",
                "llm_evidence_assessment": "potential CPE only",
            },
            {
                "sample_id": "v2",
                "record_id": "fw4",
                "vendor": "TRENDnet",
                "canonical_component": "OpenSSL",
                "version": "1.1.1-pre3-dev",
                "vulnerability_id": "CVE-2",
                "mapping_status": "CONFIRMED",
                "match_method": "nvd_cpe_range",
                "mapping_confidence": "0.87",
                "llm_gold_decision": "reject_mapping",
                "llm_gold_affected": "false",
                "llm_confidence": "0.9",
                "llm_rationale": "pre-release version before affected range",
                "llm_evidence_assessment": "range boundary",
            },
        ],
    )

    summary = module.audit_validation_errors(validation_dir=validation, output_dir=tmp_path / "out")

    assert summary["component_error_counts"] == {
        "soname_version_conflict": 1,
        "version_string_noise": 1,
    }
    assert summary["vulnerability_error_counts"] == {
        "pre_release_range_boundary": 1,
        "unresolved_cpe_potential_without_ranges": 1,
    }


def _write_csv(path, rows):
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
