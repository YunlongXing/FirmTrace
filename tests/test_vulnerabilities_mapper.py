from firmtrace.vulnerabilities import EPSSClient, NVDClient, VulnerabilityMapper, VulnerabilitySourceBundle
import firmtrace.vulnerabilities.clients as clients
from firmtrace.vulnerabilities.records import VULNERABILITY_CONFIRMED, VULNERABILITY_POTENTIAL
from firmtrace.vulnerabilities.versioning import version_in_range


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
    assert mapping.mapping_status == VULNERABILITY_CONFIRMED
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

    assert mapping.mapping_status == VULNERABILITY_POTENTIAL
    assert mapping.match_method == "nvd_cpe_query_potential"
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
