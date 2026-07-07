import csv
import json

from firmtrace.evaluation.component_identification_llm import (
    evaluate_component_identification_annotations,
    run_component_identification_annotation,
    sample_component_identifications,
)


def test_component_identification_sample_and_heuristic_annotation(tmp_path):
    source = tmp_path / "component_identifications.csv"
    _write_identifications(source)

    sample_summary = sample_component_identifications(
        identifications_csv=str(source),
        output_dir=str(tmp_path / "sample"),
        sample_size=3,
        per_vendor=2,
        per_component=2,
        seed=7,
    )

    assert sample_summary["sample_size"] == 3
    sample_rows = _read_jsonl(tmp_path / "sample" / "component_identification_llm_sample.jsonl")
    assert sample_rows[0]["sample_id"] == "cid-0001"
    assert sample_rows[0]["evidence"]

    annotation_summary = run_component_identification_annotation(
        sample_file=str(tmp_path / "sample" / "component_identification_llm_sample.jsonl"),
        output_dir=str(tmp_path / "annotations"),
        provider="heuristic",
    )

    assert annotation_summary["annotation_rows"] == 3
    metrics = annotation_summary["metrics"]
    assert metrics["decided_samples"] >= 1
    assert 0.0 <= metrics["component_identification_precision"] <= 1.0


def test_component_identification_eval_metrics():
    metrics = evaluate_component_identification_annotations(
        [
            {
                "llm_decision": "accept",
                "llm_component_supported": True,
                "llm_version_supported": True,
            },
            {
                "llm_decision": "reject",
                "llm_component_supported": False,
                "llm_version_supported": False,
            },
            {
                "llm_decision": "uncertain",
                "llm_component_supported": False,
                "llm_version_supported": False,
            },
        ]
    )

    assert metrics["evaluated_samples"] == 3
    assert metrics["decided_samples"] == 2
    assert metrics["component_identification_precision"] == 0.5
    assert metrics["component_name_precision"] == 0.5
    assert metrics["component_version_precision"] == 0.5


def _write_identifications(path):
    rows = [
        _row("id1", "ASUS", "OpenSSL", "1.0.2j", "binary_string;elf_metadata"),
        _row("id2", "ASUS", "zlib", "unknown", "file_path;symbol_signature"),
        _row("id3", "NETGEAR", "BusyBox", "1.22.1", "binary_string;file_path"),
        _row("id4", "TP-Link", "SQLite", "unknown", "file_path"),
    ]
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


def _row(identity, vendor, component, version, evidence_types):
    return {
        "identification_id": identity,
        "record_id": f"fw_{identity}",
        "vendor": vendor,
        "product": "router",
        "filesystem_type": "SQUASHFS",
        "component_name": component,
        "version": version,
        "confidence": "0.9",
        "evidence_count": "2",
        "evidence_types": evidence_types,
        "evidence_json": json.dumps(
            [
                {
                    "source_type": evidence_types.split(";")[0],
                    "matched_text": f"{component} {version}",
                    "file_path": f"/usr/lib/{component.lower()}",
                }
            ]
        ),
    }


def _read_jsonl(path):
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
