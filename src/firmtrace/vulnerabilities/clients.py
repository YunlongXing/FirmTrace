"""Advisory source clients for NVD, OSV, EPSS, and CISA KEV."""

from __future__ import annotations

from dataclasses import dataclass
import json
from pathlib import Path
from time import sleep
from typing import Any, Dict, Iterable, List, Optional
from urllib.parse import urlencode


class OSVClient:
    endpoint = "https://api.osv.dev/v1/query"

    def __init__(self, fixture: Optional[Dict[str, Any]] = None, timeout: float = 30.0) -> None:
        self.fixture = fixture
        self.timeout = timeout
        self._query_cache: Dict[tuple[str, str, str], List[Dict[str, Any]]] = {}

    def query(self, package_name: str, version: str, ecosystem: str = "OSS-Fuzz") -> List[Dict[str, Any]]:
        if self.fixture is not None:
            return list(self.fixture.get("vulns", self.fixture if isinstance(self.fixture, list) else []))
        cache_key = (package_name, version, ecosystem)
        if cache_key in self._query_cache:
            return list(self._query_cache[cache_key])
        payload = {"version": version, "package": {"name": package_name, "ecosystem": ecosystem}}
        response = _requests().post(self.endpoint, json=payload, timeout=self.timeout)
        response.raise_for_status()
        vulns = response.json().get("vulns", [])
        self._query_cache[cache_key] = list(vulns)
        return list(vulns)


class NVDClient:
    endpoint = "https://services.nvd.nist.gov/rest/json/cves/2.0"

    def __init__(
        self,
        fixture: Optional[Dict[str, Any]] = None,
        timeout: float = 30.0,
        api_key: Optional[str] = None,
        retry_limit: int = 3,
        retry_backoff_seconds: float = 60.0,
    ) -> None:
        self.fixture = fixture
        self.timeout = timeout
        self.api_key = api_key
        self.retry_limit = retry_limit
        self.retry_backoff_seconds = retry_backoff_seconds
        self._cpe_cache: Dict[str, List[Dict[str, Any]]] = {}

    def query_cpe(self, cpe: str) -> List[Dict[str, Any]]:
        if self.fixture is not None:
            return list(self.fixture.get("vulnerabilities", self.fixture if isinstance(self.fixture, list) else []))
        if cpe in self._cpe_cache:
            return list(self._cpe_cache[cpe])
        headers = {"apiKey": self.api_key} if self.api_key else {}
        url = f"{self.endpoint}?{urlencode({'cpeName': cpe})}"
        for attempt in range(self.retry_limit + 1):
            response = _requests().get(url, headers=headers, timeout=self.timeout)
            if response.status_code == 429 and attempt < self.retry_limit:
                sleep(_retry_after_seconds(response, self.retry_backoff_seconds * (attempt + 1)))
                continue
            response.raise_for_status()
            vulnerabilities = response.json().get("vulnerabilities", [])
            self._cpe_cache[cpe] = list(vulnerabilities)
            return list(vulnerabilities)
        return []


class EPSSClient:
    endpoint = "https://api.first.org/data/v1/epss"

    def __init__(
        self,
        fixture: Optional[Dict[str, Any]] = None,
        timeout: float = 30.0,
        batch_size: int = 100,
    ) -> None:
        if batch_size <= 0:
            raise ValueError("batch_size must be positive")
        self.fixture = fixture
        self.timeout = timeout
        self.batch_size = batch_size

    def lookup(self, cve_ids: Iterable[str]) -> Dict[str, Dict[str, Any]]:
        cves = sorted({cve for cve in cve_ids if cve.startswith("CVE-")})
        if not cves:
            return {}
        if self.fixture is not None:
            rows = self.fixture.get("data", self.fixture if isinstance(self.fixture, list) else [])
            return {row["cve"]: row for row in rows if row.get("cve") in cves}
        output: Dict[str, Dict[str, Any]] = {}
        for batch in _chunks(cves, self.batch_size):
            response = _requests().get(self.endpoint, params={"cve": ",".join(batch)}, timeout=self.timeout)
            response.raise_for_status()
            for row in response.json().get("data", []):
                if row.get("cve"):
                    output[row["cve"]] = row
        return output


class KEVClient:
    endpoint = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

    def __init__(self, fixture: Optional[Dict[str, Any]] = None, timeout: float = 30.0) -> None:
        self.fixture = fixture
        self.timeout = timeout

    def lookup(self, cve_ids: Iterable[str]) -> Dict[str, Dict[str, Any]]:
        cves = sorted({cve for cve in cve_ids if cve.startswith("CVE-")})
        if not cves:
            return {}
        catalog = self.fixture if self.fixture is not None else self._download()
        rows = catalog.get("vulnerabilities", catalog if isinstance(catalog, list) else [])
        return {row["cveID"]: row for row in rows if row.get("cveID") in cves}

    def _download(self) -> Dict[str, Any]:
        response = _requests().get(self.endpoint, timeout=self.timeout)
        response.raise_for_status()
        return response.json()


@dataclass(frozen=True)
class VulnerabilitySourceBundle:
    osv: OSVClient
    nvd: NVDClient
    epss: EPSSClient
    kev: KEVClient

    @classmethod
    def live(
        cls,
        nvd_api_key: Optional[str] = None,
        nvd_retry_limit: int = 3,
        nvd_retry_backoff_seconds: float = 60.0,
    ) -> "VulnerabilitySourceBundle":
        return cls(
            osv=OSVClient(),
            nvd=NVDClient(
                api_key=nvd_api_key,
                retry_limit=nvd_retry_limit,
                retry_backoff_seconds=nvd_retry_backoff_seconds,
            ),
            epss=EPSSClient(),
            kev=KEVClient(),
        )

    @classmethod
    def fixtures(
        cls,
        osv_path: Optional[Path] = None,
        nvd_path: Optional[Path] = None,
        epss_path: Optional[Path] = None,
        kev_path: Optional[Path] = None,
    ) -> "VulnerabilitySourceBundle":
        return cls(
            osv=OSVClient(_load_json(osv_path) if osv_path else {"vulns": []}),
            nvd=NVDClient(_load_json(nvd_path) if nvd_path else {"vulnerabilities": []}),
            epss=EPSSClient(_load_json(epss_path) if epss_path else {"data": []}),
            kev=KEVClient(_load_json(kev_path) if kev_path else {"vulnerabilities": []}),
        )


def _load_json(path: Path) -> Any:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def _retry_after_seconds(response: Any, fallback: float) -> float:
    value = response.headers.get("Retry-After") if hasattr(response, "headers") else None
    if not value:
        return fallback
    try:
        return max(fallback, float(value))
    except (TypeError, ValueError):
        return fallback


def _requests():
    import requests

    return requests


def _chunks(values: List[str], size: int) -> Iterable[List[str]]:
    for index in range(0, len(values), size):
        yield values[index : index + size]
