import json

from firmtrace.cli import main
from firmtrace.components.identifier import ComponentIdentifier
from firmtrace.storage import FirmwareRepository


def build_openssl_tree(root):
    status = root / "usr/lib/opkg/status"
    status.parent.mkdir(parents=True)
    status.write_text("Package: openssl\nVersion: 1.0.1u-r0\n", encoding="utf-8")
    libssl = root / "usr/lib/libssl.so"
    libssl.write_bytes(b"\x00OpenSSL 1.0.1u\x00SSL_library_init\x00")


def test_component_identifier_outputs_confidence_aware_components(tmp_path):
    build_openssl_tree(tmp_path)

    results = ComponentIdentifier().identify(tmp_path, record_id="fw_1", extraction_id="ex_1")

    assert results[0].component_name == "OpenSSL"
    assert results[0].version == "1.0.1u"
    assert results[0].confidence >= 0.97
    assert results[0].record_id == "fw_1"
    assert results[0].extraction_id == "ex_1"
    assert len(results[0].evidence) >= 3


def test_repository_stores_component_identifications(tmp_path):
    build_openssl_tree(tmp_path / "rootfs")
    result = ComponentIdentifier().identify(tmp_path / "rootfs", record_id="fw_1")[0]
    repository = FirmwareRepository(str(tmp_path / "firmtrace.sqlite"))
    repository.init_schema()

    ids = repository.store_component_identifications([result])
    rows = repository.list_component_identifications(limit=10)

    assert len(ids) == 1
    assert rows[0]["component_name"] == "OpenSSL"
    assert rows[0]["version"] == "1.0.1u"
    assert rows[0]["confidence"] >= 0.97
    assert rows[0]["evidence"]
    assert repository.stats()["component_identifications"] == 1


def test_cli_identify_components_and_list(tmp_path, capsys):
    rootfs = tmp_path / "rootfs"
    rootfs.mkdir()
    build_openssl_tree(rootfs)
    db = tmp_path / "firmtrace.sqlite"

    assert (
        main(
            [
                "--db",
                str(db),
                "identify-components",
                str(rootfs),
                "--record-id",
                "fw_cli",
                "--min-confidence",
                "0.5",
            ]
        )
        == 0
    )
    output = capsys.readouterr().out.strip()
    row = json.loads(output)
    assert row["component_name"] == "OpenSSL"
    assert row["version"] == "1.0.1u"
    assert row["identification_id"]

    assert main(["--db", str(db), "component-list", "--limit", "5"]) == 0
    output = capsys.readouterr().out
    assert "OpenSSL" in output
