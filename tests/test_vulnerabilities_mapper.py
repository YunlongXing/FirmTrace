from firmtrace.vulnerabilities import EPSSClient, NVDClient, VulnerabilityMapper, VulnerabilitySourceBundle
import firmtrace.vulnerabilities.clients as clients
from firmtrace.vulnerabilities.records import (
    MAPPING_AMBIGUOUS,
    MAPPING_CONFIGURATION_RELATED,
    MAPPING_CONTEXT_INCOMPATIBLE,
    MAPPING_CONTEXT_UNKNOWN,
    MAPPING_VERSION_RANGE_MATCH,
    VULNERABILITY_CONFIRMED,
    VULNERABILITY_POTENTIAL,
)
from firmtrace.vulnerabilities.versioning import compare_versions, version_in_range


def source_bundle():
    return VulnerabilitySourceBundle.fixtures(
        osv_path=None,
        nvd_path=None,
        epss_path=None,
        kev_path=None,
    )


def test_unknown_version_is_not_mapped():
    component = {
        "canonical_component": "OpenSSL",
        "canonical_id": "component:openssl",
        "raw_version": "unknown",
        "purl": "pkg:generic/openssl",
        "cpe": "cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*",
        "confidence": 0.99,
    }

    assert VulnerabilityMapper(source_bundle()).map_component(component) == []


def test_version_comparison_handles_revision_epoch_and_prerelease_edges():
    assert compare_versions("1.0.1u-r0", "1.0.1u") == 0
    assert compare_versions("1:2.0.0", "2.0.0") > 0
    assert compare_versions("1.0rc1", "1.0") < 0
    assert compare_versions("1.0beta1", "1.0rc1") < 0
    assert compare_versions("1.0.1u", "1.0.1") > 0


def test_version_range_handles_open_and_closed_boundaries():
    assert version_in_range("7.83.0-r1", start_including="7.80.0", end_excluding="7.84.0")
    assert not version_in_range("7.84.0", start_including="7.80.0", end_excluding="7.84.0")
    assert version_in_range("1.2.3", start_excluding="1.2.2", end_including="1.2.3")


def test_nvd_client_retries_rate_limit(monkeypatch):
    calls = []
    sleeps = []

    class Response:
        def __init__(self, status_code, payload=None, headers=None):
            self.status_code = status_code
            self._payload = payload or {}
            self.headers = headers or {}

        def json(self):
            return self._payload

        def raise_for_status(self):
            if self.status_code >= 400:
                raise AssertionError(f"unexpected status {self.status_code}")

    class Requests:
        @staticmethod
        def get(url, headers=None, timeout=None):
            calls.append((url, headers, timeout))
            if len(calls) == 1:
                return Response(429, headers={"Retry-After": "7"})
            return Response(200, {"vulnerabilities": [{"cve": {"id": "CVE-2020-1967"}}]})

    monkeypatch.setattr(clients, "_requests", lambda: Requests)
    monkeypatch.setattr(clients, "sleep", lambda seconds: sleeps.append(seconds))

    rows = NVDClient(retry_limit=1, retry_backoff_seconds=30).query_cpe(
        "cpe:2.3:a:openssl:openssl:1.0.1u:*:*:*:*:*:*:*"
    )

    assert len(calls) == 2
    assert sleeps == [30]
    assert rows == [{"cve": {"id": "CVE-2020-1967"}}]

    cached_rows = NVDClient(retry_limit=1, retry_backoff_seconds=30)
    monkeypatch.setattr(clients, "sleep", lambda seconds: sleeps.append(seconds))
    calls.clear()
    first = cached_rows.query_cpe("cpe:2.3:a:openssl:openssl:1.0.1u:*:*:*:*:*:*:*")
    second = cached_rows.query_cpe("cpe:2.3:a:openssl:openssl:1.0.1u:*:*:*:*:*:*:*")
    assert first == second
    assert len(calls) == 2


def test_epss_client_chunks_large_cve_lists(monkeypatch):
    calls = []

    class Response:
        def __init__(self, payload):
            self._payload = payload

        def json(self):
            return self._payload

        def raise_for_status(self):
            return None

    class Requests:
        @staticmethod
        def get(url, params=None, timeout=None):
            cves = (params or {}).get("cve", "").split(",")
            calls.append((url, tuple(cves), timeout))
            return Response({"data": [{"cve": cve, "epss": "0.1", "percentile": "0.2"} for cve in cves if cve]})

    monkeypatch.setattr(clients, "_requests", lambda: Requests)

    cves = [f"CVE-2024-{index:04d}" for index in range(250)]
    rows = EPSSClient(batch_size=100, timeout=5.0).lookup(cves)

    assert len(calls) == 3
    assert [len(call[1]) for call in calls] == [100, 100, 50]
    assert set(rows) == set(cves)
    assert all(call[2] == 5.0 for call in calls)


def test_osv_nvd_epss_kev_merge_into_confirmed_mapping():
    sources = VulnerabilitySourceBundle.fixtures()
    sources.osv.fixture = {
        "vulns": [
            {
                "id": "OSV-2020-OPENSSL",
                "aliases": ["CVE-2020-1967"],
                "summary": "OpenSSL vulnerability",
            }
        ]
    }
    sources.nvd.fixture = {
        "vulnerabilities": [
            {
                "cve": {
                    "id": "CVE-2020-1967",
                    "published": "2020-04-21T00:00:00.000",
                    "metrics": {"cvssMetricV31": [{"cvssData": {"baseSeverity": "HIGH"}}]},
                },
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
    }
    sources.epss.fixture = {
        "data": [{"cve": "CVE-2020-1967", "epss": "0.75", "percentile": "0.95"}]
    }
    sources.kev.fixture = {
        "vulnerabilities": [
            {"cveID": "CVE-2020-1967", "vendorProject": "OpenSSL", "product": "OpenSSL"}
        ]
    }
    component = {
        "normalized_id": "norm_1",
        "canonical_component": "OpenSSL",
        "canonical_id": "component:openssl",
        "raw_version": "1.0.1u",
        "purl": "pkg:generic/openssl@1.0.1u",
        "cpe": "cpe:2.3:a:openssl:openssl:1.0.1u:*:*:*:*:*:*:*",
        "confidence": 0.97,
    }

    mappings = VulnerabilityMapper(sources).map_component(component)

    assert len(mappings) == 1
    mapping = mappings[0]
    assert mapping.vulnerability_id == "CVE-2020-1967"
    assert mapping.mapping_status == MAPPING_VERSION_RANGE_MATCH
    assert mapping.match_method == "nvd_cpe_exact+osv_version_query"
    assert mapping.confidence == 0.995
    assert mapping.epss_score == 0.75
    assert mapping.epss_percentile == 0.95
    assert mapping.kev is True
    assert mapping.severity == "HIGH"
    assert {item.source for item in mapping.evidence} == {"OSV", "NVD", "EPSS", "KEV"}


def test_nvd_unresolved_match_is_potential_not_confirmed():
    sources = VulnerabilitySourceBundle.fixtures()
    sources.nvd.fixture = {
        "vulnerabilities": [
            {
                "cve": {"id": "CVE-2022-0001"},
                "configurations": [
                    {
                        "nodes": [
                            {
                                "cpeMatch": [
                                    {
                                        "vulnerable": True,
                                        "criteria": "cpe:2.3:a:openssl:openssl:3.0.0:*:*:*:*:*:*:*",
                                    }
                                ]
                            }
                        ]
                    }
                ],
            }
        ]
    }
    component = {
        "canonical_component": "OpenSSL",
        "canonical_id": "component:openssl",
        "raw_version": "1.0.1u",
        "cpe": "cpe:2.3:a:openssl:openssl:1.0.1u:*:*:*:*:*:*:*",
        "confidence": 0.97,
    }

    mapping = VulnerabilityMapper(sources).map_component(component)[0]

    assert mapping.mapping_status == MAPPING_AMBIGUOUS
    assert mapping.match_method == "nvd_cpe_query_ambiguous"
    assert mapping.confidence < 0.72


def test_malformed_cpe_is_not_queried_for_nvd_mapping():
    sources = VulnerabilitySourceBundle.fixtures()
    sources.nvd.fixture = {
        "vulnerabilities": [
            {
                "cve": {"id": "CVE-2022-0001"},
                "configurations": [],
            }
        ]
    }
    component = {
        "canonical_component": "OpenSSL",
        "canonical_id": "component:openssl",
        "raw_version": "1.0.2s:openssl-1.0.2s",
        "purl": "",
        "cpe": "cpe:2.3:a:openssl:openssl:1.0.2s:openssl-1.0.2s:*:*:*:*:*:*:*",
        "confidence": 0.99,
    }

    assert VulnerabilityMapper(sources).map_component(component) == []


def test_version_range_helper_handles_inclusive_and_exclusive_bounds():
    assert version_in_range("1.0.1u", start_including="1.0.1", end_including="1.0.2")
    assert not version_in_range("1.0.1u", start_excluding="1.0.1u")
    assert not version_in_range("3.0.0", end_excluding="3.0.0")


def test_nvd_and_configuration_keeps_unresolved_condition():
    sources = VulnerabilitySourceBundle.fixtures()
    sources.nvd.fixture = {
        "vulnerabilities": [
            {
                "cve": {"id": "CVE-2024-0001"},
                "configurations": [
                    {
                        "nodes": [
                            {
                                "operator": "AND",
                                "cpeMatch": [
                                    {
                                        "vulnerable": True,
                                        "criteria": "cpe:2.3:a:curl:curl:*:*:*:*:*:*:*:*",
                                        "versionEndExcluding": "8.6.0",
                                    },
                                    {
                                        "vulnerable": True,
                                        "criteria": "cpe:2.3:a:zlib:zlib:*:*:*:*:*:*:*:*",
                                        "versionEndIncluding": "1.2.0.3",
                                    },
                                ],
                            }
                        ]
                    }
                ],
            }
        ]
    }
    component = {
        "canonical_component": "curl",
        "canonical_id": "component:curl",
        "raw_version": "8.5.0",
        "cpe": "cpe:2.3:a:curl:curl:8.5.0:*:*:*:*:*:*:*",
        "confidence": 0.97,
    }

    mapping = VulnerabilityMapper(sources).map_component(component)[0]

    assert mapping.mapping_status == MAPPING_CONTEXT_UNKNOWN
    assert "nvd_conjunctive_configuration" in mapping.unresolved_conditions


def test_nvd_or_configuration_version_range_match():
    sources = VulnerabilitySourceBundle.fixtures()
    sources.nvd.fixture = {
        "vulnerabilities": [
            {
                "cve": {"id": "CVE-2024-0002"},
                "configurations": [
                    {
                        "nodes": [
                            {
                                "operator": "OR",
                                "cpeMatch": [
                                    {
                                        "vulnerable": True,
                                        "criteria": "cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*",
                                        "versionEndIncluding": "1.0.2",
                                    }
                                ],
                            }
                        ]
                    }
                ],
            }
        ]
    }
    component = {
        "canonical_component": "OpenSSL",
        "canonical_id": "component:openssl",
        "raw_version": "1.0.1u",
        "cpe": "cpe:2.3:a:openssl:openssl:1.0.1u:*:*:*:*:*:*:*",
        "confidence": 0.97,
    }

    mapping = VulnerabilityMapper(sources).map_component(component)[0]

    assert mapping.mapping_status == MAPPING_VERSION_RANGE_MATCH
    assert mapping.unresolved_conditions == []


def test_nvd_open_start_range_is_ambiguous():
    sources = VulnerabilitySourceBundle.fixtures()
    sources.nvd.fixture = {
        "vulnerabilities": [
            {
                "cve": {"id": "CVE-2024-0003"},
                "configurations": [
                    {
                        "nodes": [
                            {
                                "cpeMatch": [
                                    {
                                        "vulnerable": True,
                                        "criteria": "cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*",
                                        "versionStartIncluding": "1.0.0",
                                    }
                                ]
                            }
                        ]
                    }
                ],
            }
        ]
    }
    component = {
        "canonical_component": "OpenSSL",
        "canonical_id": "component:openssl",
        "raw_version": "1.0.1u",
        "cpe": "cpe:2.3:a:openssl:openssl:1.0.1u:*:*:*:*:*:*:*",
        "confidence": 0.97,
    }

    mapping = VulnerabilityMapper(sources).map_component(component)[0]

    assert mapping.mapping_status == MAPPING_AMBIGUOUS
    assert "open_ended_start_range" in mapping.unresolved_conditions


def test_vendor_suffix_range_match_is_ambiguous():
    sources = VulnerabilitySourceBundle.fixtures()
    sources.nvd.fixture = {
        "vulnerabilities": [
            {
                "cve": {"id": "CVE-2024-0004"},
                "configurations": [
                    {
                        "nodes": [
                            {
                                "cpeMatch": [
                                    {
                                        "vulnerable": True,
                                        "criteria": "cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*",
                                        "versionEndIncluding": "1.0.2",
                                    }
                                ]
                            }
                        ]
                    }
                ],
            }
        ]
    }
    component = {
        "canonical_component": "OpenSSL",
        "canonical_id": "component:openssl",
        "raw_version": "1.0.1u-vendor1",
        "cpe": "cpe:2.3:a:openssl:openssl:1.0.1u-vendor1:*:*:*:*:*:*:*",
        "confidence": 0.97,
    }

    mapping = VulnerabilityMapper(sources).map_component(component)[0]

    assert mapping.mapping_status == MAPPING_AMBIGUOUS
    assert "vendor_suffix_or_backport" in mapping.unresolved_conditions


def test_configuration_related_cve_is_not_component_version_exposure():
    sources = VulnerabilitySourceBundle.fixtures()
    sources.nvd.fixture = {
        "vulnerabilities": [
            {
                "cve": {"id": "CVE-1999-0656"},
                "configurations": [
                    {
                        "nodes": [
                            {
                                "cpeMatch": [
                                    {
                                        "vulnerable": True,
                                        "criteria": "cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*",
                                        "versionEndIncluding": "2.6.0",
                                    }
                                ]
                            }
                        ]
                    }
                ],
            }
        ]
    }
    component = {
        "canonical_component": "Linux kernel",
        "canonical_id": "component:linux_kernel",
        "raw_version": "2.4.0",
        "cpe": "cpe:2.3:o:linux:linux_kernel:2.4.0:*:*:*:*:*:*:*",
        "confidence": 0.97,
    }

    mapping = VulnerabilityMapper(sources).map_component(component)[0]

    assert mapping.mapping_status == MAPPING_CONFIGURATION_RELATED
    assert "configuration-related CVE excluded" in mapping.mapping_reason


def test_curl_2025_0725_zlib_condition_failure_is_not_context_compatible():
    sources = VulnerabilitySourceBundle.fixtures()
    sources.nvd.fixture = {
        "vulnerabilities": [
            {
                "cve": {"id": "CVE-2025-0725"},
                "configurations": [
                    {
                        "nodes": [
                            {
                                "cpeMatch": [
                                    {
                                        "vulnerable": True,
                                        "criteria": "cpe:2.3:a:haxx:curl:*:*:*:*:*:*:*:*",
                                        "versionEndIncluding": "8.11.0",
                                    }
                                ]
                            }
                        ]
                    }
                ],
            }
        ]
    }
    components = [
        {
            "record_id": "fw_1",
            "canonical_component": "curl",
            "canonical_id": "component:curl",
            "raw_version": "8.10.0",
            "cpe": "cpe:2.3:a:haxx:curl:8.10.0:*:*:*:*:*:*:*",
            "confidence": 0.97,
        },
        {
            "record_id": "fw_1",
            "canonical_component": "zlib",
            "canonical_id": "component:zlib",
            "raw_version": "1.2.11",
            "cpe": "cpe:2.3:a:zlib:zlib:1.2.11:*:*:*:*:*:*:*",
            "confidence": 0.97,
        },
    ]

    mapping = next(item for item in VulnerabilityMapper(sources).map_components(components) if item.vulnerability_id == "CVE-2025-0725")

    assert mapping.mapping_status == MAPPING_CONTEXT_INCOMPATIBLE
    assert mapping.dependency_conditions["zlib"]["status"] == "FALSE"
    assert mapping.runtime_conditions["automatic_gzip_decompression_path"]["status"] == "UNKNOWN"
