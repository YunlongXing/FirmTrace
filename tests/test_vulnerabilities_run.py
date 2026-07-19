import json

from firmtrace.cli import main
from firmtrace.vulnerabilities import VulnerabilitySourceBundle, map_vulnerability_run


def test_map_vulnerability_run_deduplicates_queries_and_skips_unknown_versions(tmp_path):
    normalized_run = tmp_path / "normalized"
    normalized_run.mkdir()
    _write_jsonl(
        normalized_run / "normalized_top1_components.jsonl",
        [
            _normalized_row(1, "ASUS", "1.0.1u"),
            _normalized_row(2, "NETGEAR", "1.0.1u"),
            _normalized_row(3, "TP-Link", "unknown"),
        ],
    )
    sources = _source_bundle()

    summary = map_vulnerability_run(
        normalized_run_dir=str(normalized_run),
        output_dir=str(tmp_path / "vulns"),
        sources=sources,
    )

    assert summary["selected_rows"] == 3
    assert summary["skipped_unknown_version_rows"] == 1
    assert summary["unique_query_components"] == 1
    assert summary["mapping_rows"] == 2
    assert summary["mapping_status_counts"] == {"VERSION_RANGE_MATCH": 2}

    rows = _read_jsonl(tmp_path / "vulns" / "vulnerability_mappings.jsonl")
    assert {row["record_id"] for row in rows} == {"fw_1", "fw_2"}
    assert {row["vulnerability_id"] for row in rows} == {"CVE-2020-1967"}
    assert all(row["component_confidence"] == 0.96 for row in rows)


def test_cli_map_vulnerability_run_with_fixtures(tmp_path, capsys):
    normalized_run = tmp_path / "normalized"
    normalized_run.mkdir()
    _write_jsonl(normalized_run / "normalized_top1_components.jsonl", [_normalized_row(1, "ASUS", "1.0.1u")])
    osv, nvd, epss, kev = _fixture_files(tmp_path)

    assert (
        main(
            [
                "map-vulnerability-run",
                "--normalized-run-dir",
                str(normalized_run),
                "--output-dir",
                str(tmp_path / "vulns"),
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
    assert outputs["mappings_jsonl"].endswith("vulnerability_mappings.jsonl")
    rows = _read_jsonl(tmp_path / "vulns" / "vulnerability_mappings.jsonl")
    assert rows[0]["vulnerability_id"] == "CVE-2020-1967"
    assert rows[0]["mapping_status"] == "VERSION_RANGE_MATCH"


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


def _normalized_row(index, vendor, version):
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
        "canonical_component": "OpenSSL",
        "canonical_id": "component:openssl",
        "raw_name": "OpenSSL",
        "raw_version": version,
        "purl": f"pkg:generic/openssl{identifier_version}",
        "cpe": f"cpe:2.3:a:openssl:openssl:{cpe_version}:*:*:*:*:*:*:*",
        "confidence": 0.995,
        "source_component_confidence": 0.96,
    }


def _write_jsonl(path, rows):
    path.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")


def _read_jsonl(path):
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
