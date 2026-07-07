from firmtrace.normalization import ComponentNormalizer, evaluate_normalization
from firmtrace.normalization.aliases import builtin_alias_database


def test_exact_alias_normalization_preserves_aliases_and_identifiers():
    result = ComponentNormalizer().normalize("libssl.so", raw_version="1.0.1u")[0]

    assert result.raw_name == "libssl.so"
    assert result.canonical_component == "OpenSSL"
    assert result.canonical_id == "component:openssl"
    assert result.purl == "pkg:generic/openssl@1.0.1u"
    assert result.cpe == "cpe:2.3:a:openssl:openssl:1.0.1u:*:*:*:*:*:*:*"
    assert "libcrypto.so" in result.aliases
    assert result.match_type == "exact_alias"
    assert result.confidence == 0.995


def test_unknown_version_is_not_embedded_in_purl_or_cpe():
    result = ComponentNormalizer().normalize("OpenSSL", raw_version="unknown")[0]

    assert result.raw_version == "unknown"
    assert result.purl == "pkg:generic/openssl"
    assert result.cpe == "cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*"


def test_fuzzy_normalization_returns_multiple_candidates():
    results = ComponentNormalizer().normalize("open sh", top_k=3)

    assert len(results) >= 2
    assert results[0].confidence >= results[1].confidence
    assert {result.canonical_id for result in results} >= {
        "component:openssh",
        "component:openssl",
    }
    assert all(result.match_type == "fuzzy_alias" for result in results)


def test_unknown_component_is_preserved_when_no_candidate():
    results = ComponentNormalizer().normalize("vendor-private-daemon")

    assert results[0].canonical_id.startswith("component:unknown:")
    assert results[0].canonical_component == "vendor-private-daemon"
    assert results[0].aliases == ["vendor-private-daemon"]
    assert results[0].confidence == 0.0


def test_alias_database_can_exact_match_multiple_aliases():
    database = builtin_alias_database()

    assert database.exact("libcrypto")[0].canonical_component == "OpenSSL"
    assert database.exact("zlib1g")[0].canonical_component == "zlib"
    assert database.exact("wpa-supplicant")[0].canonical_component == "wpa_supplicant"
    assert database.exact("libxml2.so")[0].canonical_component == "libxml2"


def test_extended_iot_aliases_emit_identifiers_and_kernel_cpe_part():
    dnsmasq = ComponentNormalizer().normalize("dnsmasq", raw_version="2.86")[0]
    kernel = ComponentNormalizer().normalize("Linux kernel", raw_version="4.4.60")[0]
    wolfssl = ComponentNormalizer().normalize("libwolfssl", raw_version="5.6.3")[0]

    assert dnsmasq.canonical_id == "component:dnsmasq"
    assert dnsmasq.purl == "pkg:generic/dnsmasq@2.86"
    assert dnsmasq.cpe == "cpe:2.3:a:thekelleys:dnsmasq:2.86:*:*:*:*:*:*:*"
    assert kernel.canonical_id == "component:linux_kernel"
    assert kernel.cpe == "cpe:2.3:o:linux:linux_kernel:4.4.60:*:*:*:*:*:*:*"
    assert wolfssl.canonical_component == "wolfSSL"
    assert wolfssl.cpe == "cpe:2.3:a:wolfssl:wolfssl:5.6.3:*:*:*:*:*:*:*"


def test_normalization_metrics_precision_and_recall():
    predictions = [
        {"sample_id": "a", "canonical_id": "component:openssl", "rank": 1, "confidence": 0.99},
        {"sample_id": "b", "canonical_id": "component:openssl", "rank": 1, "confidence": 0.80},
        {"sample_id": "b", "canonical_id": "component:openssh", "rank": 2, "confidence": 0.75},
        {"sample_id": "c", "canonical_id": "component:curl", "rank": 1, "confidence": 0.40},
    ]
    gold = [
        {"sample_id": "a", "canonical_id": "component:openssl"},
        {"sample_id": "b", "canonical_id": "component:openssh"},
        {"sample_id": "c", "canonical_id": "component:curl"},
        {"sample_id": "d", "canonical_id": "component:zlib"},
    ]

    metrics = evaluate_normalization(predictions, gold, confidence_threshold=0.5)

    assert metrics.true_positives == 2
    assert metrics.false_positives == 1
    assert metrics.false_negatives == 2
    assert metrics.normalization_precision == 0.6667
    assert metrics.normalization_recall == 0.5
    assert metrics.top1_precision == 0.5
    assert metrics.topk_recall == 0.5
