import json

from firmtrace.cli import main
from firmtrace.vulnerabilities import generate_vulnerability_review_packet


def test_generate_vulnerability_review_packet_flattens_evidence(tmp_path):
    sample_dir = tmp_path / "gold"
    sample_dir.mkdir()
    _write_jsonl(
        sample_dir / "vulnerability_gold_sample.jsonl",
        [
            _sample_row(
                "vuln_sample_00001",
                "CONFIRMED",
                "nvd_cpe_exact",
                0.93,
                evidence=[
                    {
                        "source": "NVD",
                        "match_method": "nvd_cpe_exact",
                        "status": "CONFIRMED",
                        "source_url": "https://nvd.nist.gov/vuln/detail/CVE-2020-1967",
                        "affected_range": "cpe:2.3:a:openssl:openssl:1.0.1u:*:*:*:*:*:*:*",
                    },
                    {
                        "source": "OSV",
                        "match_method": "osv_version_query",
                        "status": "CONFIRMED",
                        "source_url": "https://osv.dev/vulnerability/OSV-2020-OPENSSL",
                        "metadata": {"osv_id": "OSV-2020-OPENSSL"},
                    },
                ],
            ),
            _sample_row(
                "vuln_sample_00002",
                "POTENTIAL",
                "nvd_cpe_query_potential",
                0.62,
                evidence=[
                    {
                        "source": "NVD",
                        "match_method": "nvd_cpe_query_potential",
                        "status": "POTENTIAL",
                        "source_url": "https://nvd.nist.gov/vuln/detail/CVE-2022-0001",
                    }
                ],
            ),
        ],
    )

    summary = generate_vulnerability_review_packet(
        gold_sample_dir=str(sample_dir),
        output_dir=str(tmp_path / "review"),
        name="review",
    )

    assert summary["packet_rows"] == 2
    rows = _read_jsonl(tmp_path / "review" / "vulnerability_review_packet.jsonl")
    assert rows[0]["evidence_sources"] == "NVD | OSV"
    assert rows[0]["osv_ids"] == "OSV-2020-OPENSSL"
    assert rows[0]["review_priority"] == "P2_HIGH_IMPACT"
    assert rows[1]["review_priority"] == "P0_POTENTIAL"
    assert rows[1]["review_gold_affected"] == ""


def test_cli_vulnerability_review_pack(tmp_path, capsys):
    sample_dir = tmp_path / "gold"
    sample_dir.mkdir()
    _write_jsonl(sample_dir / "vulnerability_gold_sample.jsonl", [_sample_row("vuln_sample_00001")])

    assert (
        main(
            [
                "vulnerability-review-pack",
                "--gold-sample-dir",
                str(sample_dir),
                "--output-dir",
                str(tmp_path / "review"),
            ]
        )
        == 0
    )
    outputs = json.loads(capsys.readouterr().out)
    assert outputs["packet_csv"].endswith("vulnerability_review_packet.csv")


def _sample_row(
    sample_id,
    status="CONFIRMED",
    match_method="nvd_cpe_exact",
    confidence=0.93,
    evidence=None,
):
    return {
        "sample_id": sample_id,
        "record_id": "fw_1",
        "vendor": "ASUS",
        "product": "router",
        "model": "rt-1",
        "firmware_version": "1.0",
        "canonical_component": "OpenSSL",
        "canonical_id": "component:openssl",
        "version": "1.0.1u",
        "purl": "pkg:generic/openssl@1.0.1u",
        "cpe": "cpe:2.3:a:openssl:openssl:1.0.1u:*:*:*:*:*:*:*",
        "vulnerability_id": "CVE-2020-1967",
        "mapping_status": status,
        "match_method": match_method,
        "confidence": confidence,
        "severity": "HIGH",
        "kev": False,
        "epss_score": "",
        "epss_percentile": "",
        "published_at": "2020-04-21T00:00:00.000",
        "evidence_json": json.dumps(evidence or []),
    }


def _write_jsonl(path, rows):
    path.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")


def _read_jsonl(path):
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
