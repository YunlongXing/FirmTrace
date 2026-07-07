import json

from firmtrace.cli import main
from firmtrace.normalization import run_normalization_llm_annotation


def test_normalization_llm_annotation_dry_run_writes_prompt_queue(tmp_path):
    sample_dir = tmp_path / "gold"
    sample_dir.mkdir()
    _write_jsonl(sample_dir / "normalization_gold_sample.jsonl", [_sample_row("sample_1")])

    summary = run_normalization_llm_annotation(
        gold_sample_dir=str(sample_dir),
        output_dir=str(tmp_path / "out"),
        provider="dry-run",
    )

    assert summary["prompt_rows"] == 1
    assert summary["annotation_rows"] == 0
    prompts = _read_jsonl(tmp_path / "out" / "normalization_llm_prompts.jsonl")
    payload = json.loads(prompts[0]["prompt_json"])
    assert payload["sample"]["raw_name"] == "libssl.so"
    assert payload["sample"]["predicted_canonical_id"] == "component:openssl"


def test_normalization_llm_annotation_fixture_generates_eval_files(tmp_path):
    sample_dir = tmp_path / "gold"
    sample_dir.mkdir()
    _write_jsonl(
        sample_dir / "normalization_gold_sample.jsonl",
        [
            _sample_row("sample_1", raw_name="libssl.so", canonical_id="component:openssl"),
            _sample_row("sample_2", raw_name="libssh.so", canonical_id="component:openssl"),
            _sample_row("sample_3", raw_name="vendor-daemon", canonical_id="component:unknown:vendor-daemon"),
        ],
    )
    fixture = tmp_path / "fixture.jsonl"
    _write_jsonl(
        fixture,
        [
            _annotation("sample_1", "accept_normalization", "OpenSSL", "component:openssl", 0.93),
            _annotation("sample_2", "reject_normalization", "OpenSSH", "component:openssh", 0.88),
            _annotation("sample_3", "uncertain", "", "component:unknown", 0.35),
        ],
    )

    summary = run_normalization_llm_annotation(
        gold_sample_dir=str(sample_dir),
        output_dir=str(tmp_path / "out"),
        provider="fixture",
        model="fixture-model",
        fixture_file=str(fixture),
    )

    assert summary["annotation_rows"] == 3
    assert summary["decided_rows"] == 2
    assert summary["accepted_rows"] == 1
    assert summary["estimated_top1_acceptance"] == 0.5
    gold = _read_jsonl(tmp_path / "out" / "normalization_llm_eval_gold.jsonl")
    predictions = _read_jsonl(tmp_path / "out" / "normalization_llm_eval_predictions_decided.jsonl")
    assert gold == [
        {"sample_id": "sample_1", "canonical_id": "component:openssl"},
        {"sample_id": "sample_2", "canonical_id": "component:openssh"},
    ]
    assert {row["sample_id"] for row in predictions} == {"sample_1", "sample_2"}


def test_cli_normalization_llm_annotation_with_heuristic_provider(tmp_path, capsys):
    sample_dir = tmp_path / "gold"
    sample_dir.mkdir()
    _write_jsonl(
        sample_dir / "normalization_gold_sample.jsonl",
        [
            _sample_row("sample_1", match_type="exact_alias"),
            _sample_row(
                "sample_2",
                raw_name="vendor-private-daemon",
                canonical_id="component:unknown:vendor-private-daemon",
                match_type="unknown",
            ),
        ],
    )

    assert (
        main(
            [
                "normalization-llm-annotate",
                "--gold-sample-dir",
                str(sample_dir),
                "--output-dir",
                str(tmp_path / "out"),
                "--provider",
                "heuristic",
            ]
        )
        == 0
    )
    outputs = json.loads(capsys.readouterr().out)
    assert outputs["annotations_jsonl"].endswith("normalization_llm_annotations.jsonl")
    rows = _read_jsonl(tmp_path / "out" / "normalization_llm_annotations.jsonl")
    assert rows[0]["llm_decision"] == "accept_normalization"
    assert rows[1]["llm_decision"] == "uncertain"


def _sample_row(
    sample_id,
    *,
    raw_name="libssl.so",
    canonical_id="component:openssl",
    canonical_component="OpenSSL",
    match_type="exact_alias",
):
    return {
        "sample_id": sample_id,
        "normalization_index": "1",
        "identification_index": "1",
        "record_id": "fw_1",
        "vendor": "ASUS",
        "product": "router",
        "model": "rt-1",
        "firmware_version": "1.0",
        "raw_name": raw_name,
        "raw_version": "1.0.1u",
        "predicted_canonical_component": canonical_component,
        "predicted_canonical_id": canonical_id,
        "predicted_purl": "pkg:generic/openssl@1.0.1u",
        "predicted_cpe": "cpe:2.3:a:openssl:openssl:1.0.1u:*:*:*:*:*:*:*",
        "prediction_confidence": 0.995,
        "match_type": match_type,
        "source_component_confidence": 0.97,
        "gold_canonical_component": "",
        "gold_canonical_id": "",
        "decision": "",
        "notes": "",
    }


def _annotation(sample_id, decision, component, canonical_id, confidence):
    return {
        "sample_id": sample_id,
        "decision": decision,
        "gold_canonical_component": component,
        "gold_canonical_id": canonical_id,
        "confidence": confidence,
        "rationale": "fixture rationale",
        "evidence_assessment": "fixture evidence",
        "needs_followup": decision == "uncertain",
    }


def _write_jsonl(path, rows):
    path.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")


def _read_jsonl(path):
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
