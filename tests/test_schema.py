import json

import pytest

from firmtrace import (
    ComponentOccurrence,
    ComponentVersion,
    FirmtraceDataset,
    FirmwareEvolutionEdge,
    FirmwareRelease,
    Product,
    SourceRef,
    ValidationError,
    Vendor,
    Vulnerability,
    VulnerabilityMapping,
    make_component_occurrence_id,
    make_component_version_id,
    make_evolution_edge_id,
    make_firmware_id,
    make_product_id,
    make_vendor_id,
    make_vulnerability_mapping_id,
    table_schemas,
)


def build_dataset():
    vendor_id = make_vendor_id("Example Networks")
    product_id = make_product_id(vendor_id, "EdgeCam 1000")
    fw1_id = make_firmware_id(vendor_id, product_id, "1.0.0", "0" * 64)
    fw2_id = make_firmware_id(vendor_id, product_id, "1.1.0", "1" * 64)
    component_version_id = make_component_version_id("openssl", "1.0.1u", "generic")
    occurrence_id = make_component_occurrence_id(
        fw1_id,
        component_version_id,
        "/usr/bin/openssl",
    )
    mapping_id = make_vulnerability_mapping_id(
        component_version_id,
        "CVE-2016-2107",
        "nvd",
    )
    edge_id = make_evolution_edge_id(fw1_id, fw2_id, "supersedes")

    return FirmtraceDataset(
        vendors=[
            Vendor(
                vendor_id=vendor_id,
                name="Example Networks",
                homepage="https://example.test",
                source_refs=[
                    SourceRef(
                        source_type="vendor_page",
                        locator="https://example.test/support",
                        retrieved_at="2026-06-01T12:00:00Z",
                    )
                ],
            )
        ],
        products=[
            Product(
                product_id=product_id,
                vendor_id=vendor_id,
                name="EdgeCam 1000",
                category="camera",
            )
        ],
        firmware_releases=[
            FirmwareRelease(
                firmware_id=fw1_id,
                vendor_id=vendor_id,
                product_id=product_id,
                version="1.0.0",
                release_date="2016-04-01",
                download_url="https://example.test/edgecam/1.0.0.bin",
                file_name="edgecam_1.0.0.bin",
                size_bytes=1024,
                sha256="0" * 64,
                collected_at="2026-06-01T12:30:00Z",
            ),
            FirmwareRelease(
                firmware_id=fw2_id,
                vendor_id=vendor_id,
                product_id=product_id,
                version="1.1.0",
                release_date="2016-06-01",
                sha256="1" * 64,
            ),
        ],
        component_versions=[
            ComponentVersion(
                component_version_id=component_version_id,
                name="openssl",
                version="1.0.1u",
                ecosystem="generic",
                purl="pkg:generic/openssl@1.0.1u",
            )
        ],
        component_occurrences=[
            ComponentOccurrence(
                occurrence_id=occurrence_id,
                firmware_id=fw1_id,
                component_version_id=component_version_id,
                evidence_type="binary_string",
                confidence=0.82,
                path="/usr/bin/openssl",
                extractor="strings",
                extracted_at="2026-06-01T13:00:00Z",
            )
        ],
        vulnerabilities=[
            Vulnerability(
                vulnerability_id="CVE-2016-2107",
                published_date="2016-05-05",
                cvss_score=7.5,
            )
        ],
        vulnerability_mappings=[
            VulnerabilityMapping(
                mapping_id=mapping_id,
                component_version_id=component_version_id,
                vulnerability_id="CVE-2016-2107",
                status="VERSION_RANGE_MATCH",
                source="nvd",
                confidence=0.91,
            )
        ],
        firmware_evolution_edges=[
            FirmwareEvolutionEdge(
                edge_id=edge_id,
                from_firmware_id=fw1_id,
                to_firmware_id=fw2_id,
                relation="supersedes",
            )
        ],
    )


def test_valid_dataset_passes_validation():
    build_dataset().validate()


def test_to_tables_is_json_serializable():
    tables = build_dataset().to_tables()
    json.dumps(tables)
    assert set(tables) == {
        "vendor",
        "product",
        "firmware_release",
        "component_version",
        "component_occurrence",
        "vulnerability",
        "vulnerability_mapping",
        "firmware_evolution_edge",
    }


def test_missing_foreign_key_fails_validation():
    dataset = build_dataset()
    broken_product = Product(
        product_id="prod_broken",
        vendor_id="ven_missing",
        name="Broken Product",
    )
    broken = FirmtraceDataset(
        vendors=dataset.vendors,
        products=dataset.products + [broken_product],
    )

    with pytest.raises(ValidationError) as excinfo:
        broken.validate()

    assert "products[1].vendor_id references unknown ID" in str(excinfo.value)


def test_firmware_release_vendor_must_match_product_vendor():
    dataset = build_dataset()
    other_vendor = Vendor(vendor_id=make_vendor_id("Other Vendor"), name="Other Vendor")
    bad_release = FirmwareRelease(
        firmware_id="fw_bad",
        vendor_id=other_vendor.vendor_id,
        product_id=dataset.products[0].product_id,
        version="2.0.0",
        sha256="2" * 64,
    )
    broken = FirmtraceDataset(
        vendors=dataset.vendors + [other_vendor],
        products=dataset.products,
        firmware_releases=[bad_release],
    )

    with pytest.raises(ValidationError) as excinfo:
        broken.validate()

    assert "vendor_id does not match" in str(excinfo.value)


def test_invalid_formats_fail_validation():
    dataset = FirmtraceDataset(
        vendors=[Vendor(vendor_id="ven_example", name="Example")],
        products=[
            Product(
                product_id="prod_example",
                vendor_id="ven_example",
                name="Example Product",
            )
        ],
        firmware_releases=[
            FirmwareRelease(
                firmware_id="fw_example",
                vendor_id="ven_example",
                product_id="prod_example",
                version="1.0",
                release_date="2016/04/01",
                sha256="not-a-sha",
            )
        ],
        component_versions=[
            ComponentVersion(
                component_version_id="compver_example",
                name="openssl",
                version="1.0.1u",
                ecosystem="generic",
            )
        ],
        component_occurrences=[
            ComponentOccurrence(
                occurrence_id="occ_example",
                firmware_id="fw_example",
                component_version_id="compver_example",
                evidence_type="unknown",
                confidence=1.2,
            )
        ],
        vulnerabilities=[Vulnerability(vulnerability_id="CVE-2016-abc")],
    )

    with pytest.raises(ValidationError) as excinfo:
        dataset.validate()

    message = str(excinfo.value)
    assert "release_date must use YYYY-MM-DD" in message
    assert "sha256 must be a 64-character SHA-256" in message
    assert "evidence_type must be one of" in message
    assert "confidence must be in [0.0, 1.0]" in message
    assert "vulnerability_id must match CVE-YYYY-NNNN" in message


def test_invalid_scalar_types_fail_validation_cleanly():
    dataset = FirmtraceDataset(
        vendors=[Vendor(vendor_id="ven_example", name="Example", homepage=42)],
        vulnerabilities=[Vulnerability(vulnerability_id="CVE-2016-2107", cvss_score=11.0)],
        component_occurrences=[
            ComponentOccurrence(
                occurrence_id="occ_example",
                firmware_id="fw_missing",
                component_version_id="compver_missing",
                evidence_type="manual",
                confidence="high",
            )
        ],
    )

    with pytest.raises(ValidationError) as excinfo:
        dataset.validate()

    message = str(excinfo.value)
    assert "homepage must be an absolute URL" in message
    assert "cvss_score must be in [0.0, 10.0]" in message
    assert "confidence must be in [0.0, 1.0]" in message


def test_duplicate_ids_fail_validation():
    vendor = Vendor(vendor_id="ven_example", name="Example")
    dataset = FirmtraceDataset(vendors=[vendor, vendor])

    with pytest.raises(ValidationError) as excinfo:
        dataset.validate()

    assert "vendors.vendor_id has duplicate value: ven_example" in str(excinfo.value)


def test_table_schema_exposes_expected_chain():
    schemas = table_schemas()
    assert schemas["product"]["foreign_keys"]["vendor_id"] == "vendor.vendor_id"
    assert (
        schemas["component_occurrence"]["foreign_keys"]["firmware_id"]
        == "firmware_release.firmware_id"
    )
    assert (
        schemas["vulnerability_mapping"]["foreign_keys"]["component_version_id"]
        == "component_version.component_version_id"
    )
