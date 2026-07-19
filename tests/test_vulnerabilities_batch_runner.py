import json

from firmtrace.cli import main
from firmtrace.vulnerabilities import (
    VulnerabilitySourceBundle,
    generate_vulnerability_gold_sample,
    map_vulnerability_component_vendor_batches,
)
from firmtrace.vulnerabilities.run_mapper import map_vulnerability_run


def test_map_vulnerability_run_filters_vendor(tmp_path):
    normalized_run = tmp_path / "normalized"
    normalized_run.mkdir()
    _write_jsonl(
        normalized_run / "normalized_top1_components.jsonl",
        [
            _normalized_row(1, "ASUS", "OpenSSL", "1.0.1u"),
            _normalized_row(2, "NETGEAR", "OpenSSL", "1.0.1u"),
        ],
    )

    summary = map_vulnerability_run(
        normalized_run_dir=str(normalized_run),
        output_dir=str(tmp_path / "vulns"),
        sources=_source_bundle(),
        vendors=["ASUS"],
    )

    assert summary["selected_rows"] == 1
    rows = _read_jsonl(tmp_path / "vulns" / "vulnerability_mappings.jsonl")
    assert {row["vendor"] for row in rows} == {"ASUS"}


def test_component_vendor_batch_runner_merges_batches(tmp_path):
    normalized_run = tmp_path / "normalized"
    normalized_run.mkdir()
    _write_jsonl(
        normalized_run / "normalized_top1_components.jsonl",
        [
            _normalized_row(1, "ASUS", "OpenSSL", "1.0.1u"),
            _normalized_row(2, "NETGEAR", "OpenSSL", "1.0.1u"),
            _normalized_row(3, "ASUS", "BusyBox", "1.36.1"),
            _normalized_row(4, "ASUS", "OpenSSL", "unknown"),
        ],
    )

    summary = map_vulnerability_component_vendor_batches(
        normalized_run_dir=str(normalized_run),
        output_root=str(tmp_path / "batches"),
        sources=_source_bundle(),
        components=["OpenSSL"],
        min_component_confidence=0.5,
    )

    assert summary["selected_rows"] == 3
    assert summary["versioned_rows"] == 2
    assert summary["batch_count"] == 2
    assert summary["completed_batches"] == 2
    assert summary["failed_batches"] == 0
    assert summary["mapping_status_counts"] == {"VERSION_RANGE_MATCH": 2}

    merged = _read_jsonl(tmp_path / "batches" / "merged_vulnerability_mappings.jsonl")
    assert {row["batch_vendor"] for row in merged} == {"ASUS", "NETGEAR"}
    status_summary = (tmp_path / "batches" / "confirmed_potential_summary.csv").read_text(encoding="utf-8")
    assert "overall,ALL,2,2,0,0,0,2,0,1" in status_summary


def test_component_vendor_batch_runner_excludes_components(tmp_path):
    normalized_run = tmp_path / "normalized"
    normalized_run.mkdir()
    _write_jsonl(
        normalized_run / "normalized_top1_components.jsonl",
        [
            _normalized_row(1, "ASUS", "OpenSSL", "1.0.1u"),
            _normalized_row(2, "ASUS", "Linux kernel", "2.6.36.4"),
            _normalized_row(3, "NETGEAR", "Linux kernel", "3.10.14"),
        ],
    )

    summary = map_vulnerability_component_vendor_batches(
        normalized_run_dir=str(normalized_run),
        output_root=str(tmp_path / "batches"),
        sources=_source_bundle(),
        exclude_components=["Linux kernel"],
    )

    assert summary["filters"]["exclude_components"] == ["Linux kernel"]
    assert summary["selected_rows"] == 1
    assert summary["versioned_rows"] == 1
    assert summary["batch_count"] == 1
    merged = _read_jsonl(tmp_path / "batches" / "merged_vulnerability_mappings.jsonl")
    assert {row["canonical_component"] for row in merged} == {"OpenSSL"}


def test_cli_component_vendor_batch_runner_with_fixtures(tmp_path, capsys):
    normalized_run = tmp_path / "normalized"
    normalized_run.mkdir()
    _write_jsonl(normalized_run / "normalized_top1_components.jsonl", [_normalized_row(1, "ASUS", "OpenSSL", "1.0.1u")])
    osv, nvd, epss, kev = _fixture_files(tmp_path)

    assert (
        main(
            [
                "map-vulnerability-component-batches",
                "--normalized-run-dir",
                str(normalized_run),
                "--output-root",
                str(tmp_path / "batches"),
                "--osv-fixture",
                str(osv),
                "--nvd-fixture",
                str(nvd),
                "--epss-fixture",
                str(epss),
                "--kev-fixture",
                str(kev),
            ]
        )
        == 0
    )
    outputs = json.loads(capsys.readouterr().out)
    assert outputs["merged_mappings_jsonl"].endswith("merged_vulnerability_mappings.jsonl")


def test_vulnerability_gold_sample(tmp_path):
    mapping_run = tmp_path / "mapping"
    mapping_run.mkdir()
    _write_jsonl(
        mapping_run / "merged_vulnerability_mappings.jsonl",
        [
            _mapping_row(1, "ASUS", "OpenSSL", "VERSION_RANGE_MATCH"),
            _mapping_row(2, "NETGEAR", "OpenSSL", "AMBIGUOUS"),
            _mapping_row(3, "ASUS", "BusyBox", "VERSION_RANGE_MATCH"),
        ],
    )

    summary = generate_vulnerability_gold_sample(
        mapping_run_dir=str(mapping_run),
        output_dir=str(tmp_path / "gold"),
        sample_size=2,
        per_vendor=0,
        per_component=0,
        per_status=1,
        seed=7,
    )

    assert summary["sample_rows"] == 2
    sample = _read_jsonl(tmp_path / "gold" / "vulnerability_gold_sample.jsonl")
    predictions = _read_jsonl(tmp_path / "gold" / "vulnerability_eval_predictions.jsonl")
    assert {row["sample_id"] for row in sample} == {row["sample_id"] for row in predictions}
    assert {"VERSION_RANGE_MATCH", "AMBIGUOUS"} == {row["mapping_status"] for row in sample}


def _source_bundle():
    sources = VulnerabilitySourceBundle.fixtures()
    sources.osv.fixture = {
        "vulns": [
            {
                "id": "OSV-2020-OPENSSL",
                "aliases": ["CVE-2020-1967"],
                "summary": "OpenSSL vulnerability",
            }
        ]
    }
    sources.nvd.fixture = {
        "vulnerabilities": [
            {
                "cve": {"id": "CVE-2020-1967"},
                "configurations": [
                    {
                        "nodes": [
                            {
                                "cpeMatch": [
                                    {
                                        "vulnerable": True,
                                        "criteria": "cpe:2.3:a:openssl:openssl:1.0.1u:*:*:*:*:*:*:*",
                                    }
                                ]
                            }
                        ]
                    }
                ],
            }
        ]
    }
    sources.epss.fixture = {"data": []}
    sources.kev.fixture = {"vulnerabilities": []}
    return sources


def _fixture_files(tmp_path):
    sources = _source_bundle()
    osv = tmp_path / "osv.json"
    nvd = tmp_path / "nvd.json"
    epss = tmp_path / "epss.json"
    kev = tmp_path / "kev.json"
    osv.write_text(json.dumps(sources.osv.fixture), encoding="utf-8")
    nvd.write_text(json.dumps(sources.nvd.fixture), encoding="utf-8")
    epss.write_text(json.dumps(sources.epss.fixture), encoding="utf-8")
    kev.write_text(json.dumps(sources.kev.fixture), encoding="utf-8")
    return osv, nvd, epss, kev


def _normalized_row(index, vendor, component, version):
    slug = component.casefold().replace(" ", "")
    identifier_version = "" if version == "unknown" else f"@{version}"
    cpe_version = "*" if version == "unknown" else version
    return {
        "normalization_index": index,
        "identification_index": index,
        "identification_id": f"cid_{index}",
        "record_id": f"fw_{index}",
        "extraction_id": f"ex_{index}",
        "vendor": vendor,
        "product": "router",
        "model": "router-1",
        "firmware_version": "1.0",
        "canonical_component": component,
        "canonical_id": f"component:{slug}",
        "raw_name": component,
        "raw_version": version,
        "purl": f"pkg:generic/{slug}{identifier_version}",
        "cpe": f"cpe:2.3:a:{slug}:{slug}:{cpe_version}:*:*:*:*:*:*:*",
        "confidence": 0.995,
        "source_component_confidence": 0.96,
    }


def _mapping_row(index, vendor, component, status):
    return {
        "mapping_index": index,
        "batch_id": f"batch_{index:05d}",
        "record_id": f"fw_{index}",
        "vendor": vendor,
        "product": "router",
        "model": "router-1",
        "firmware_version": "1.0",
        "canonical_component": component,
        "canonical_id": f"component:{component.casefold()}",
        "version": "1.0.1u",
        "purl": "pkg:generic/openssl@1.0.1u",
        "cpe": "cpe:2.3:a:openssl:openssl:1.0.1u:*:*:*:*:*:*:*",
        "vulnerability_id": f"CVE-2020-196{index}",
        "mapping_status": status,
        "match_method": "nvd_cpe_exact",
        "confidence": 0.9,
        "evidence_json": "[]",
    }


def _write_jsonl(path, rows):
    path.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")


def _read_jsonl(path):
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
