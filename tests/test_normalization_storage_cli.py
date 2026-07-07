import json

from firmtrace.cli import main
from firmtrace.components.records import ComponentEvidence, ComponentIdentification
from firmtrace.normalization import ComponentNormalizer
from firmtrace.storage import FirmwareRepository


def test_repository_stores_normalized_components(tmp_path):
    repository = FirmwareRepository(str(tmp_path / "firmtrace.sqlite"))
    repository.init_schema()
    normalized = ComponentNormalizer().normalize(
        "OpenSSL",
        raw_version="1.0.1u",
        identification_id="cid_1",
        record_id="fw_1",
        extraction_id="ex_1",
    )

    ids = repository.store_normalized_components(normalized)
    rows = repository.list_normalized_components(limit=10)

    assert len(ids) == 1
    assert rows[0]["canonical_component"] == "OpenSSL"
    assert rows[0]["canonical_id"] == "component:openssl"
    assert rows[0]["purl"] == "pkg:generic/openssl@1.0.1u"
    assert rows[0]["aliases"]
    assert repository.stats()["normalized_components"] == 1


def test_normalize_components_from_stored_identifications(tmp_path):
    repository = FirmwareRepository(str(tmp_path / "firmtrace.sqlite"))
    repository.init_schema()
    identification = ComponentIdentification(
        component_name="libcurl",
        version="7.66.0",
        confidence=0.9,
        evidence=[
            ComponentEvidence(
                source_type="binary_string",
                component_name="libcurl",
                version="7.66.0",
                confidence=0.9,
            )
        ],
        record_id="fw_1",
        extraction_id="ex_1",
    )
    identification_id = repository.store_component_identifications([identification])[0]
    rows = repository.list_component_identifications(limit=10)

    normalized = ComponentNormalizer().normalize_many(rows)

    assert normalized[0].identification_id == identification_id
    assert normalized[0].canonical_component == "curl"
    assert normalized[0].purl == "pkg:generic/curl@7.66.0"


def test_cli_normalize_component_and_eval(tmp_path, capsys):
    assert main(["normalize-component", "libcrypto", "--version", "1.0.1u"]) == 0
    output = capsys.readouterr().out.strip()
    result = json.loads(output)
    assert result["canonical_id"] == "component:openssl"
    assert result["cpe"] == "cpe:2.3:a:openssl:openssl:1.0.1u:*:*:*:*:*:*:*"

    predictions = tmp_path / "predictions.jsonl"
    gold = tmp_path / "gold.jsonl"
    predictions.write_text(
        json.dumps(
            {
                "sample_id": "one",
                "canonical_id": "component:openssl",
                "rank": 1,
                "confidence": 0.99,
            }
        )
        + "\n",
        encoding="utf-8",
    )
    gold.write_text(
        json.dumps({"sample_id": "one", "canonical_id": "component:openssl"}) + "\n",
        encoding="utf-8",
    )

    assert (
        main(
            [
                "normalization-eval",
                "--predictions",
                str(predictions),
                "--gold",
                str(gold),
            ]
        )
        == 0
    )
    metrics = json.loads(capsys.readouterr().out)
    assert metrics["normalization_precision"] == 1.0
    assert metrics["normalization_recall"] == 1.0
