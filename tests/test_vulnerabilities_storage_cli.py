import json

from firmtrace.cli import main
from firmtrace.normalization import ComponentNormalizer
from firmtrace.storage import FirmwareRepository
from firmtrace.vulnerabilities import VulnerabilityMapper, VulnerabilitySourceBundle
from firmtrace.vulnerabilities.metrics import evaluate_vulnerability_mappings


def write_json(path, data):
    path.write_text(json.dumps(data), encoding="utf-8")


def fixture_files(tmp_path):
    osv = tmp_path / "osv.json"
    nvd = tmp_path / "nvd.json"
    epss = tmp_path / "epss.json"
    kev = tmp_path / "kev.json"
    write_json(osv, {"vulns": [{"id": "OSV-1", "aliases": ["CVE-2020-1967"]}]})
    write_json(
        nvd,
        {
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
        },
    )
    write_json(epss, {"data": [{"cve": "CVE-2020-1967", "epss": "0.1", "percentile": "0.8"}]})
    write_json(kev, {"vulnerabilities": []})
    return osv, nvd, epss, kev


def test_repository_stores_vulnerability_mappings(tmp_path):
    sources = VulnerabilitySourceBundle.fixtures()
    sources.osv.fixture = {"vulns": [{"id": "OSV-1", "aliases": ["CVE-2020-1967"]}]}
    component = ComponentNormalizer().normalize("OpenSSL", "1.0.1u")[0].to_dict()
    mappings = VulnerabilityMapper(sources).map_component(component)
    repository = FirmwareRepository(str(tmp_path / "firmtrace.sqlite"))
    repository.init_schema()

    ids = repository.store_vulnerability_mappings(mappings)
    rows = repository.list_vulnerability_mappings(limit=10)

    assert len(ids) == 1
    assert rows[0]["vulnerability_id"] == "CVE-2020-1967"
    assert rows[0]["mapping_status"] == "VERSION_RANGE_MATCH"
    assert rows[0]["match_method"] == "osv_version_query"
    assert rows[0]["evidence"]
    assert repository.stats()["vulnerability_mappings"] == 1


def test_cli_maps_direct_component_with_fixtures(tmp_path, capsys):
    osv, nvd, epss, kev = fixture_files(tmp_path)

    assert (
        main(
            [
                "map-vulnerabilities",
                "--component",
                "OpenSSL",
                "--version",
                "1.0.1u",
                "--canonical-id",
                "component:openssl",
                "--purl",
                "pkg:generic/openssl@1.0.1u",
                "--cpe",
                "cpe:2.3:a:openssl:openssl:1.0.1u:*:*:*:*:*:*:*",
                "--osv-fixture",
                str(osv),
                "--nvd-fixture",
                str(nvd),
                "--epss-fixture",
                str(epss),
                "--kev-fixture",
                str(kev),
                "--no-store",
            ]
        )
        == 0
    )

    row = json.loads(capsys.readouterr().out)
    assert row["vulnerability_id"] == "CVE-2020-1967"
    assert row["mapping_status"] == "VERSION_RANGE_MATCH"
    assert row["evidence"]


def test_vulnerability_mapping_metrics_and_cli(tmp_path, capsys):
    predictions = [
        {"sample_id": "openssl", "vulnerability_id": "CVE-2020-1967", "mapping_status": "VERSION_RANGE_MATCH", "confidence": 0.9},
        {"sample_id": "openssl", "vulnerability_id": "CVE-2099-0001", "mapping_status": "AMBIGUOUS", "confidence": 0.5},
    ]
    gold = [{"sample_id": "openssl", "vulnerability_id": "CVE-2020-1967"}]

    metrics = evaluate_vulnerability_mappings(predictions, gold)
    assert metrics.mapping_precision == 0.5
    assert metrics.mapping_recall == 1.0
    assert metrics.confirmed_precision == 1.0

    predictions_path = tmp_path / "predictions.jsonl"
    gold_path = tmp_path / "gold.jsonl"
    predictions_path.write_text("\n".join(json.dumps(row) for row in predictions), encoding="utf-8")
    gold_path.write_text("\n".join(json.dumps(row) for row in gold), encoding="utf-8")

    assert main(["vulnerability-eval", "--predictions", str(predictions_path), "--gold", str(gold_path)]) == 0
    output = json.loads(capsys.readouterr().out)
    assert output["mapping_precision"] == 0.5
    assert output["mapping_recall"] == 1.0
