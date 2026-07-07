import json

from firmtrace.evaluation.llm_batch_runner import (
    run_component_annotation_batches,
    run_vulnerability_annotation_batches,
)


def test_component_annotation_batches_merge_outputs(tmp_path):
    sample = tmp_path / "component_sample.jsonl"
    _write_jsonl(
        sample,
        [
            _component_row("cid-0001", "ASUS", "OpenSSL", "1.0.2j", "binary_string"),
            _component_row("cid-0002", "NETGEAR", "zlib", "unknown", "package_metadata"),
            _component_row("cid-0003", "TP-Link", "SQLite", "3.7.17", "file_path"),
        ],
    )

    summary = run_component_annotation_batches(
        sample_file=str(sample),
        output_dir=str(tmp_path / "component_out"),
        provider="heuristic",
        batch_size=2,
    )

    assert summary["annotation_rows"] == 3
    assert summary["completed_chunks"] == 2
    assert summary["metrics"]["evaluated_samples"] == 3
    annotations = _read_jsonl(tmp_path / "component_out" / "component_identification_llm_annotations.jsonl")
    assert [row["sample_id"] for row in annotations] == ["cid-0001", "cid-0002", "cid-0003"]


def test_vulnerability_annotation_batches_merge_outputs(tmp_path):
    packet_dir = tmp_path / "packet"
    packet_dir.mkdir()
    packet = packet_dir / "vulnerability_review_packet.jsonl"
    _write_jsonl(
        packet,
        [
            _vuln_row("vuln-0001", "ASUS", "OpenSSL", "CONFIRMED"),
            _vuln_row("vuln-0002", "NETGEAR", "BusyBox", "POTENTIAL"),
            _vuln_row("vuln-0003", "TP-Link", "zlib", "CONFIRMED"),
        ],
    )

    summary = run_vulnerability_annotation_batches(
        review_packet_dir=str(packet_dir),
        output_dir=str(tmp_path / "vuln_out"),
        provider="heuristic",
        batch_size=2,
    )

    assert summary["annotation_rows"] == 3
    assert summary["completed_chunks"] == 2
    assert summary["metrics"]["decided_samples"] == 2
    assert summary["metrics"]["by_mapping_status"]["CONFIRMED"]["accept_rate"] == 1.0


def _component_row(sample_id, vendor, component, version, evidence_types):
    return {
        "sample_id": sample_id,
        "identification_id": sample_id,
        "record_id": f"fw_{sample_id}",
        "vendor": vendor,
        "product": "router",
        "filesystem_type": "SQUASHFS",
        "component_name": component,
        "version": version,
        "confidence": "0.9",
        "evidence_types": evidence_types,
        "evidence": [{"source_type": evidence_types, "matched_text": f"{component} {version}"}],
    }


def _vuln_row(sample_id, vendor, component, status):
    return {
        "sample_id": sample_id,
        "record_id": f"fw_{sample_id}",
        "vendor": vendor,
        "product": "router",
        "model": "R1",
        "firmware_version": "1.0",
        "canonical_component": component,
        "version": "1.0.0",
        "purl": f"pkg:generic/{component.lower()}@1.0.0",
        "cpe": "",
        "vulnerability_id": f"CVE-2020-{sample_id[-4:]}",
        "mapping_status": status,
        "match_method": "nvd_cpe_version_range",
        "confidence": 0.9,
        "severity": "HIGH",
        "kev": False,
        "epss_score": "",
        "epss_percentile": "",
        "published_at": "2020-01-01",
        "evidence_sources": "nvd",
        "evidence_methods": "version_range",
        "evidence_statuses": status,
        "affected_ranges": "< 1.0.1",
        "osv_ids": "",
        "source_urls": "",
        "evidence_summary": "Synthetic test row",
    }


def _write_jsonl(path, rows):
    with path.open("w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, sort_keys=True) + "\n")


def _read_jsonl(path):
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
