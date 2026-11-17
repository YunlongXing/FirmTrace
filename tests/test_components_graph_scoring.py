from firmtrace.components.graph import EvidenceGraph
from firmtrace.components.records import (
    ComponentEvidence,
    EVIDENCE_BINARY_STRING,
    EVIDENCE_FILE_PATH,
    EVIDENCE_PACKAGE_METADATA,
)


def test_evidence_graph_fuses_unversioned_path_into_versioned_hypothesis():
    graph = EvidenceGraph.from_evidence(
        [
            ComponentEvidence(
                source_type=EVIDENCE_PACKAGE_METADATA,
                component_name="openssl",
                version="1.0.1u",
                confidence=0.99,
                file_path="usr/lib/opkg/status",
            ),
            ComponentEvidence(
                source_type=EVIDENCE_BINARY_STRING,
                component_name="OpenSSL",
                version="1.0.1u",
                confidence=0.96,
                file_path="usr/lib/libssl.so",
                matched_text="OpenSSL 1.0.1u",
            ),
            ComponentEvidence(
                source_type=EVIDENCE_FILE_PATH,
                component_name="libssl",
                version=None,
                confidence=0.82,
                file_path="usr/lib/libssl.so",
                matched_text="libssl.so",
            ),
        ]
    )

    identifications = graph.identify(min_confidence=0.5)

    assert len(identifications) == 1
    openssl = identifications[0]
    assert openssl.component_name == "OpenSSL"
    assert openssl.version == "1.0.1u"
    assert round(openssl.confidence, 2) == 0.97
    assert {item.source_type for item in openssl.evidence} == {
        EVIDENCE_PACKAGE_METADATA,
        EVIDENCE_BINARY_STRING,
        EVIDENCE_FILE_PATH,
    }


def test_unversioned_symbol_only_hypothesis_has_lower_confidence():
    graph = EvidenceGraph.from_evidence(
        [
            ComponentEvidence(
                source_type="symbol_signature",
                component_name="OpenSSL",
                version=None,
                confidence=0.90,
                file_path="usr/bin/app",
                signature_id="openssl-core",
            )
        ]
    )

    identifications = graph.identify()

    assert identifications[0].version == "unknown"
    assert 0.35 < identifications[0].confidence < 0.50


def test_same_nested_package_version_conflict_is_explicit():
    scope = "recursive/openssl_1.0.2t_all.deb_nested"
    graph = EvidenceGraph.from_evidence(
        [
            ComponentEvidence(
                source_type=EVIDENCE_PACKAGE_METADATA,
                component_name="OpenSSL",
                version="1.0.2t-25556-s2",
                confidence=0.99,
                file_path=f"{scope}/control.tar.gz_nested/control",
            ),
            ComponentEvidence(
                source_type=EVIDENCE_BINARY_STRING,
                component_name="OpenSSL",
                version="1.0.2u-fips",
                confidence=0.96,
                file_path=f"{scope}/data.tar.gz_nested/usr/lib/libcrypto.so",
            ),
        ]
    )
    identifications = graph.identify()
    assert {row.version for row in identifications} == {"1.0.2t-25556-s2", "1.0.2u-fips"}
    for row in identifications:
        assert row.metadata["version_status"] == "package_binary_conflict"
        assert row.metadata["conflict_scope"] == scope


def test_package_build_suffix_does_not_create_conflict():
    scope = "recursive/openssl_1.0.2u_all.deb_nested"
    graph = EvidenceGraph.from_evidence(
        [
            ComponentEvidence(EVIDENCE_PACKAGE_METADATA, "OpenSSL", "1.0.2u-25556-s2", 0.99, f"{scope}/control"),
            ComponentEvidence(EVIDENCE_BINARY_STRING, "OpenSSL", "1.0.2u-fips", 0.96, f"{scope}/usr/lib/libcrypto.so"),
        ]
    )
    assert all("version_status" not in row.metadata for row in graph.identify())
