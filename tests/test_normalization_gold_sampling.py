import csv
import json

from firmtrace.cli import main
from firmtrace.normalization.gold_sampling import generate_normalization_gold_sample


def test_generate_normalization_gold_sample_is_stratified_and_annotatable(tmp_path):
    normalized_run = tmp_path / "normalized"
    normalized_run.mkdir()
    _write_jsonl(
        normalized_run / "normalized_top1_components.jsonl",
        [
            _normalized_row(1, "ASUS", "OpenSSL", "1.0.2u"),
            _normalized_row(2, "ASUS", "BusyBox", "1.35.0"),
            _normalized_row(3, "NETGEAR", "OpenSSL", "1.0.1u"),
            _normalized_row(4, "TP-Link", "curl", "7.84.0"),
        ],
    )

    summary = generate_normalization_gold_sample(
        normalized_run_dir=str(normalized_run),
        output_dir=str(tmp_path / "gold"),
        sample_size=3,
        per_vendor=1,
        per_component=1,
        seed=7,
    )

    assert summary["sample_rows"] == 3
    with (tmp_path / "gold" / "normalization_gold_sample.csv").open(newline="", encoding="utf-8") as handle:
        rows = list(csv.DictReader(handle))
    assert len(rows) == 3
    assert rows[0]["sample_id"].startswith("norm_sample_")
    assert "gold_canonical_id" in rows[0]
    assert "decision" in rows[0]
    assert {row["vendor"] for row in rows} >= {"ASUS", "NETGEAR"}


def test_cli_normalization_gold_sample(tmp_path, capsys):
    normalized_run = tmp_path / "normalized"
    normalized_run.mkdir()
    _write_jsonl(normalized_run / "normalized_top1_components.jsonl", [_normalized_row(1, "ASUS", "OpenSSL", "1.0.2u")])

    assert (
        main(
            [
                "normalization-gold-sample",
                "--normalized-run-dir",
                str(normalized_run),
                "--output-dir",
                str(tmp_path / "gold"),
                "--sample-size",
                "1",
            ]
        )
        == 0
    )
    outputs = json.loads(capsys.readouterr().out)
    assert outputs["sample_csv"].endswith("normalization_gold_sample.csv")


def _normalized_row(index, vendor, component, version):
    canonical = component.casefold().replace(" ", "_")
    if component == "OpenSSL":
        canonical_id = "component:openssl"
    elif component == "BusyBox":
        canonical_id = "component:busybox"
    elif component == "curl":
        canonical_id = "component:curl"
    else:
        canonical_id = f"component:{canonical}"
    return {
        "normalization_index": index,
        "identification_index": index,
        "record_id": f"fw_{index}",
        "vendor": vendor,
        "product": "router",
        "model": "router-1",
        "firmware_version": "1.0",
        "raw_name": component,
        "raw_version": version,
        "canonical_component": component,
        "canonical_id": canonical_id,
        "purl": f"pkg:generic/{canonical}@{version}",
        "cpe": f"cpe:2.3:a:{canonical}:{canonical}:{version}:*:*:*:*:*:*:*",
        "confidence": 0.995,
        "match_type": "exact_alias",
        "source_component_confidence": 0.96,
    }


def _write_jsonl(path, rows):
    path.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
