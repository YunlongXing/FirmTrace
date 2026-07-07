import csv
import json

from firmtrace.cli import main
from firmtrace.normalization.run_normalizer import normalize_component_identification_run


def test_normalize_component_identification_run_outputs_reports(tmp_path):
    run_dir = tmp_path / "component_run"
    run_dir.mkdir()
    rows = [
        _identification_row(1, "ASUS", "OpenSSL", "1.0.2u", 0.96),
        _identification_row(2, "ASUS", "OpenSSH", "unknown", 0.47),
        _identification_row(3, "TP-Link", "vendor-private-daemon", "2.0", 0.80),
    ]
    _write_jsonl(run_dir / "component_identifications.jsonl", rows)

    summary = normalize_component_identification_run(
        run_dir=str(run_dir),
        output_dir=str(tmp_path / "normalized"),
        name="test_normalization",
        top_k=2,
    )

    assert summary["input_identification_rows"] == 3
    assert summary["top1_rows"] == 2
    assert summary["unmatched_rows"] == 1
    assert summary["match_type_counts"] == {"exact_alias": 2}

    top1 = _read_jsonl(tmp_path / "normalized" / "normalized_top1_components.jsonl")
    assert {(row["raw_name"], row["canonical_id"]) for row in top1} == {
        ("OpenSSL", "component:openssl"),
        ("OpenSSH", "component:openssh"),
    }
    openssh = next(row for row in top1 if row["raw_name"] == "OpenSSH")
    assert openssh["purl"] == "pkg:generic/openssh"
    assert openssh["cpe"] == "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*"

    with (tmp_path / "normalized" / "normalization_unmatched.csv").open(newline="", encoding="utf-8") as handle:
        unmatched = list(csv.DictReader(handle))
    assert unmatched[0]["raw_name"] == "vendor-private-daemon"
    assert unmatched[0]["reason"] == "no_alias_candidate"


def test_cli_normalize_component_run(tmp_path, capsys):
    run_dir = tmp_path / "component_run"
    run_dir.mkdir()
    _write_jsonl(run_dir / "component_identifications.jsonl", [_identification_row(1, "NETGEAR", "libcurl", "7.84.0", 0.96)])

    assert (
        main(
            [
                "normalize-component-run",
                "--run-dir",
                str(run_dir),
                "--output-dir",
                str(tmp_path / "normalized"),
                "--name",
                "cli_run",
            ]
        )
        == 0
    )
    outputs = json.loads(capsys.readouterr().out)
    assert outputs["normalized_jsonl"].endswith("normalized_components.jsonl")
    top1 = _read_jsonl(tmp_path / "normalized" / "normalized_top1_components.jsonl")
    assert top1[0]["canonical_component"] == "curl"
    assert top1[0]["purl"] == "pkg:generic/curl@7.84.0"


def _identification_row(index, vendor, component_name, version, confidence):
    return {
        "identification_index": index,
        "identification_id": f"cid_{index}",
        "record_id": f"fw_{index}",
        "extraction_id": f"ex_{index}",
        "vendor": vendor,
        "product": "router",
        "model": "router-1",
        "firmware_version": "1.0",
        "extraction_status": "FULL",
        "filesystem_type": "SQUASHFS",
        "component_name": component_name,
        "version": version,
        "confidence": confidence,
    }


def _write_jsonl(path, rows):
    path.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")


def _read_jsonl(path):
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
