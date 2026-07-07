import json

from firmtrace.cli import main
from firmtrace.vulnerabilities import run_vulnerability_llm_annotation


def test_llm_annotation_dry_run_writes_prompt_queue(tmp_path):
    packet_dir = tmp_path / "review"
    packet_dir.mkdir()
    _write_jsonl(packet_dir / "vulnerability_review_packet.jsonl", [_packet_row("sample_1")])

    summary = run_vulnerability_llm_annotation(
        review_packet_dir=str(packet_dir),
        output_dir=str(tmp_path / "out"),
        provider="dry-run",
    )

    assert summary["prompt_rows"] == 1
    assert summary["annotation_rows"] == 0
    prompts = _read_jsonl(tmp_path / "out" / "vulnerability_llm_prompts.jsonl")
    payload = json.loads(prompts[0]["prompt_json"])
    assert payload["review_packet"]["vulnerability_id"] == "CVE-2020-1967"
    assert payload["review_packet"]["component_version"] == "1.0.1u"
    assert payload["review_packet"]["device_firmware_version"] == "1.0"
    assert "firmware_version" not in payload["review_packet"]
    guidance = " ".join(payload["review_guidance"])
    assert "Use component_version, not device_firmware_version" in guidance


def test_llm_annotation_fixture_generates_decided_eval_files(tmp_path):
    packet_dir = tmp_path / "review"
    packet_dir.mkdir()
    _write_jsonl(
        packet_dir / "vulnerability_review_packet.jsonl",
        [
            _packet_row("sample_1", vulnerability_id="CVE-2020-1967"),
            _packet_row("sample_2", vulnerability_id="CVE-2022-0001", status="POTENTIAL"),
            _packet_row("sample_3", vulnerability_id="CVE-2023-0001"),
        ],
    )
    fixture = tmp_path / "fixture.jsonl"
    _write_jsonl(
        fixture,
        [
            _annotation("sample_1", "true", "accept_mapping", 0.91),
            _annotation("sample_2", "false", "reject_mapping", 0.88),
            _annotation("sample_3", "uncertain", "uncertain", 0.4),
        ],
    )

    summary = run_vulnerability_llm_annotation(
        review_packet_dir=str(packet_dir),
        output_dir=str(tmp_path / "out"),
        provider="fixture",
        model="fixture-model",
        fixture_file=str(fixture),
    )

    assert summary["annotation_rows"] == 3
    assert summary["decided_rows"] == 2
    assert summary["eval_gold_rows"] == 1
    annotations = _read_jsonl(tmp_path / "out" / "vulnerability_llm_annotations.jsonl")
    assert {row["llm_gold_affected"] for row in annotations} == {"true", "false", "uncertain"}
    gold = _read_jsonl(tmp_path / "out" / "vulnerability_llm_eval_gold.jsonl")
    predictions = _read_jsonl(tmp_path / "out" / "vulnerability_llm_eval_predictions_decided.jsonl")
    assert gold == [{"sample_id": "sample_1", "vulnerability_id": "CVE-2020-1967"}]
    assert {row["sample_id"] for row in predictions} == {"sample_1", "sample_2"}


def test_cli_llm_annotation_with_heuristic_provider(tmp_path, capsys):
    packet_dir = tmp_path / "review"
    packet_dir.mkdir()
    _write_jsonl(
        packet_dir / "vulnerability_review_packet.jsonl",
        [
            _packet_row("sample_1", status="CONFIRMED"),
            _packet_row("sample_2", status="POTENTIAL"),
        ],
    )

    assert (
        main(
            [
                "vulnerability-llm-annotate",
                "--review-packet-dir",
                str(packet_dir),
                "--output-dir",
                str(tmp_path / "out"),
                "--provider",
                "heuristic",
            ]
        )
        == 0
    )
    outputs = json.loads(capsys.readouterr().out)
    assert outputs["annotations_jsonl"].endswith("vulnerability_llm_annotations.jsonl")
    rows = _read_jsonl(tmp_path / "out" / "vulnerability_llm_annotations.jsonl")
    assert rows[0]["llm_gold_affected"] == "true"
    assert rows[1]["llm_gold_affected"] == "uncertain"


def _packet_row(sample_id, vulnerability_id="CVE-2020-1967", status="CONFIRMED"):
    return {
        "sample_id": sample_id,
        "review_priority": "P2_HIGH_IMPACT" if status == "CONFIRMED" else "P0_POTENTIAL",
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
        "vulnerability_id": vulnerability_id,
        "mapping_status": status,
        "match_method": "nvd_cpe_exact" if status == "CONFIRMED" else "nvd_cpe_query_potential",
        "confidence": 0.93 if status == "CONFIRMED" else 0.62,
        "severity": "HIGH",
        "kev": False,
        "epss_score": "",
        "epss_percentile": "",
        "published_at": "2020-04-21T00:00:00.000",
        "evidence_sources": "NVD",
        "evidence_methods": "nvd_cpe_exact",
        "evidence_statuses": status,
        "source_urls": f"https://nvd.nist.gov/vuln/detail/{vulnerability_id}",
        "affected_ranges": "cpe:2.3:a:openssl:openssl:1.0.1u:*:*:*:*:*:*:*",
        "osv_ids": "",
        "evidence_summary": f"NVD:nvd_cpe_exact:{status}",
    }


def _annotation(sample_id, affected, decision, confidence):
    return {
        "sample_id": sample_id,
        "affected": affected,
        "decision": decision,
        "confidence": confidence,
        "rationale": "fixture rationale",
        "evidence_assessment": "fixture evidence",
        "needs_followup": affected == "uncertain",
    }


def _write_jsonl(path, rows):
    path.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")


def _read_jsonl(path):
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
