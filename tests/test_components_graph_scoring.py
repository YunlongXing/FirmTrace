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
