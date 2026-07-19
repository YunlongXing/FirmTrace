import csv

from firmtrace.cli import main
from firmtrace.collection.records import FirmwareRecord
from firmtrace.normalization.records import NormalizedComponent
from firmtrace.propagation import PropagationGraphAPI, PropagationGraphBuilder, export_neo4j_csv
from firmtrace.propagation.graph import NODE_CVE, NODE_VENDOR
from firmtrace.storage import FirmwareRepository
from firmtrace.vulnerabilities.records import (
    VULNERABILITY_CONFIRMED,
    VulnerabilityEvidence,
    VulnerabilityMapping,
)


def test_propagation_graph_answers_reuse_and_cve_queries(tmp_path):
    repository = FirmwareRepository(str(tmp_path / "firmtrace.sqlite"))
    repository.init_schema()
    records = _seed_graph_dataset(repository)

    graph = PropagationGraphAPI(repository).build_graph(
        min_component_confidence=0.7,
        mapping_status=VULNERABILITY_CONFIRMED,
    )

    stats = graph.stats()
    assert stats["node_types"][NODE_VENDOR] == 2
    assert stats["node_types"][NODE_CVE] == 1
    assert stats["edge_types"]["contains"] == 4
    assert stats["edge_types"]["matches_advisory"] == 3

    vendors = graph.vendors_using_component("OpenSSL")
    assert [row["vendor"] for row in vendors] == ["ACME", "BETA"]
    assert graph.vendor_reuse_count("OpenSSL") == 2

    firmware = graph.firmware_with_cve("CVE-2020-0001")
    assert {row["record_id"] for row in firmware} == {records[0].record_id, records[2].record_id}
    assert all(row["components"] == ["OpenSSL"] for row in firmware)

    reused = graph.most_reused_vulnerable_components(limit=5)
    assert reused[0]["canonical_component"] == "OpenSSL"
    assert reused[0]["vendor_count"] == 2
    assert reused[0]["firmware_count"] == 2
    assert reused[0]["vulnerabilities"] == ["CVE-2020-0001"]


def test_propagation_graph_builder_accepts_explicit_rows():
    graph = PropagationGraphBuilder().build_from_rows(
        firmware_rows=[
            {
                "record_id": "fw_1",
                "vendor": "ACME",
                "product": "RouterX",
                "model": "RX-1",
                "firmware_version": "1.0.0",
                "release_date": "2020-01-01",
                "collected_at": "2026-06-01T12:00:00+00:00",
                "download_url": "https://downloads.example.test/fw_1.bin",
                "sha256": "a" * 64,
            }
        ],
        component_rows=[
            {
                "normalized_id": "norm_1",
                "record_id": "fw_1",
                "raw_name": "libssl.so",
                "raw_version": "1.0.1u",
                "canonical_component": "OpenSSL",
                "canonical_id": "component:openssl",
                "aliases": ["openssl", "libssl"],
                "confidence": 0.98,
                "rank": 1,
                "purl": "pkg:generic/openssl@1.0.1u",
                "cpe": "cpe:2.3:a:openssl:openssl:1.0.1u:*:*:*:*:*:*:*",
            }
        ],
        vulnerability_rows=[],
    )

    assert graph.vendor_reuse_count("libssl") == 1
    assert graph.vendors_using_component("component:openssl")[0]["firmware_count"] == 1


def test_neo4j_export_writes_nodes_edges_and_cypher(tmp_path):
    repository = FirmwareRepository(str(tmp_path / "firmtrace.sqlite"))
    repository.init_schema()
    _seed_graph_dataset(repository)
    graph = PropagationGraphAPI(repository).build_graph(mapping_status=VULNERABILITY_CONFIRMED)

    paths = export_neo4j_csv(graph, tmp_path / "neo4j")

    assert set(paths) == {"nodes", "edges", "cypher"}
    assert paths["nodes"].exists()
    assert paths["edges"].exists()
    assert paths["cypher"].exists()

    with paths["nodes"].open(encoding="utf-8") as handle:
        node_rows = list(csv.DictReader(handle))
    with paths["edges"].open(encoding="utf-8") as handle:
        edge_rows = list(csv.DictReader(handle))

    assert any(row[":LABEL"] == "Component" and "OpenSSL" in row["properties"] for row in node_rows)
    assert any(row[":TYPE"] == "MATCHES_ADVISORY" for row in edge_rows)
    assert "component_id" in paths["cypher"].read_text(encoding="utf-8")


def test_graph_cli_queries_and_exports(tmp_path, capsys):
    db = tmp_path / "firmtrace.sqlite"
    repository = FirmwareRepository(str(db))
    repository.init_schema()
    _seed_graph_dataset(repository)

    assert main(["--db", str(db), "graph-reuse-count", "OpenSSL"]) == 0
    reuse = json_load(capsys.readouterr().out)
    assert reuse["vendor_count"] == 2

    assert main(["--db", str(db), "graph-vendors-using-component", "OpenSSL"]) == 0
    vendors = [json_load(line) for line in capsys.readouterr().out.splitlines()]
    assert [row["vendor"] for row in vendors] == ["ACME", "BETA"]

    assert main(["--db", str(db), "graph-firmware-with-cve", "CVE-2020-0001"]) == 0
    firmware = [json_load(line) for line in capsys.readouterr().out.splitlines()]
    assert len(firmware) == 2

    export_dir = tmp_path / "neo4j-cli"
    assert main(["--db", str(db), "graph-export-neo4j", "--output-dir", str(export_dir)]) == 0
    paths = json_load(capsys.readouterr().out)
    assert paths["nodes"].endswith("nodes.csv")
    assert (export_dir / "edges.csv").exists()


def json_load(text):
    import json

    return json.loads(text)


def _seed_graph_dataset(repository):
    records = [
        _firmware("ACME", "RouterX", "RX-1", "1.0.0", "2020-01-01", "a"),
        _firmware("ACME", "RouterX", "RX-1", "1.1.0", "2020-06-01", "b"),
        _firmware("BETA", "Gateway", "GW-5", "5.0.0", "2020-03-01", "c"),
    ]
    repository.ingest_records("fixture", "ACME", records[:2])
    repository.ingest_records("fixture", "BETA", records[2:])
    repository.store_normalized_components(
        [
            _normalized(records[0].record_id, "OpenSSL", "component:openssl", "1.0.1u", 0.98),
            _normalized(records[1].record_id, "zlib", "component:zlib", "1.2.11", 0.91),
            _normalized(records[2].record_id, "OpenSSL", "component:openssl", "1.0.1u", 0.97),
            _normalized(records[2].record_id, "BusyBox", "component:busybox", "1.31.1", 0.95),
        ]
    )
    repository.store_vulnerability_mappings(
        [
            _mapping(records[0].record_id, "OpenSSL", "component:openssl", "1.0.1u", "CVE-2020-0001"),
            _mapping(records[2].record_id, "OpenSSL", "component:openssl", "1.0.1u", "CVE-2020-0001"),
        ]
    )
    return records


def _firmware(vendor, product, model, version, release_date, digest_prefix):
    return FirmwareRecord(
        vendor=vendor,
        product=product,
        model=model,
        firmware_version=version,
        release_date=release_date,
        download_url=f"https://downloads.example.test/{vendor}-{model}-{version}.bin",
        sha256=digest_prefix * 64,
        file_size=2048,
        collected_at="2026-06-01T12:00:00+00:00",
        source_url="https://downloads.example.test/",
        plugin_name="fixture",
    )


def _normalized(record_id, name, canonical_id, version, confidence):
    return NormalizedComponent(
        raw_name=name,
        raw_version=version,
        canonical_component=name,
        canonical_id=canonical_id,
        purl=f"pkg:generic/{name.casefold()}@{version}",
        cpe=None,
        aliases=[name, name.casefold()],
        confidence=confidence,
        rank=1,
        match_type="exact_alias",
        match_score=1.0,
        record_id=record_id,
        normalized_at="2026-06-01T12:00:00+00:00",
    )


def _mapping(record_id, name, canonical_id, version, vulnerability_id):
    return VulnerabilityMapping(
        canonical_component=name,
        canonical_id=canonical_id,
        version=version,
        vulnerability_id=vulnerability_id,
        mapping_status=VULNERABILITY_CONFIRMED,
        match_method="nvd_cpe_exact",
        confidence=0.96,
        evidence=[
            VulnerabilityEvidence(
                source="nvd",
                vulnerability_id=vulnerability_id,
                match_method="nvd_cpe_exact",
                confidence=0.96,
                version=version,
            )
        ],
        record_id=record_id,
        purl=f"pkg:generic/{name.casefold()}@{version}",
        component_confidence=0.98,
        severity="HIGH",
        published_at="2020-02-01",
        mapped_at="2026-06-01T12:00:00+00:00",
    )
