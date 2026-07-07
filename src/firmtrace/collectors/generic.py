"""Generic HTML firmware-link extraction used by vendor plugins."""

from __future__ import annotations

from datetime import datetime
import hashlib
import re
from typing import Dict, Iterable, List, Optional, Tuple
from urllib.parse import unquote, urljoin, urlparse

from bs4 import BeautifulSoup, Tag

from firmtrace.collection.http import HttpClient
from firmtrace.collection.records import (
    CollectionBatch,
    CollectionSource,
    FirmwareRecord,
    unique_records,
    utc_now_iso,
)
from firmtrace.collectors.base import FirmwareCollectorPlugin
from firmtrace.collectors.discovery import (
    discover_product_seeds,
    ProductSeed,
    SeedDiscoveryConfig,
)

FIRMWARE_EXTENSIONS = (
    ".zip",
    ".bin",
    ".img",
    ".chk",
    ".trx",
    ".rar",
    ".7z",
    ".tar",
    ".tar.gz",
    ".tgz",
    ".bix",
    ".rmt",
    ".w",
    ".up",
    ".npk",
    ".pat",
    ".image",
    ".fw",
    ".all",
    ".rst",
)

FIRMWARE_IMAGE_EXTENSIONS = (
    ".bin",
    ".img",
    ".chk",
    ".trx",
    ".bix",
    ".rmt",
    ".w",
    ".up",
    ".npk",
    ".pat",
    ".image",
    ".fw",
    ".all",
    ".rst",
)

FIRMWARE_ARCHIVE_EXTENSIONS = (
    ".zip",
    ".rar",
    ".7z",
    ".tar",
    ".tar.gz",
    ".tgz",
)

_FIRMWARE_CONTEXT_RE = re.compile(
    r"(?<![a-z0-9])("
    r"firmware|firmwares|fw|f/w|sysupgrade|factory|bootloader|u-boot|uboot|"
    r"routeros|upgrade"
    r")(?![a-z0-9])",
    re.I,
)
_NON_FIRMWARE_CONTEXT_RE = re.compile(
    r"(?<![a-z0-9])("
    r"iconography|logo|banner|marketing|brochure|datasheet|manual|guide|qig|"
    r"release[ _-]?notes?|utility|driver|emulator|source[ _-]?code|gpl|license|"
    r"declaration|catalog"
    r")(?![a-z0-9])",
    re.I,
)

_SHA256_RE = re.compile(r"\b[A-Fa-f0-9]{64}\b")
_SIZE_RE = re.compile(r"(\d+(?:\.\d+)?)\s*(bytes?|KB|MB|GB|KiB|MiB|GiB)\b", re.I)
_ISO_DATE_RE = re.compile(r"\b(20\d{2}|19\d{2})[-/](\d{1,2})[-/](\d{1,2})\b")
_US_DATE_RE = re.compile(r"\b(\d{1,2})/(\d{1,2})/(\d{2}|20\d{2}|19\d{2})\b")
_VERSION_RE = re.compile(
    r"(?:firmware\s*)?(?:version|ver\.?|v)\s*[:_\-]?\s*([A-Za-z0-9][A-Za-z0-9._()\- ]{0,48})",
    re.I,
)
_FILENAME_VERSION_RE = re.compile(
    r"(?:^|[_\-\s])v?(\d+(?:\.\d+){1,5}[A-Za-z0-9._()\-]*)",
    re.I,
)


class GenericFirmwareCollector(FirmwareCollectorPlugin):
    """Vendor collector that extracts firmware links from support HTML pages."""

    name = "generic"
    vendor = "Generic"
    homepage = "https://example.invalid"
    default_seed_urls: List[str] = []
    default_discovery_urls: List[str] = []
    seed_url_patterns: List[str] = []
    discovery_sitemap_patterns: List[str] = [r"\.xml(?:\.gz)?(?:$|\?)", r"sitemap"]
    discovery_positive_terms: List[str] = ["firmware", "download", "support"]
    discovery_negative_terms: List[str] = [
        "manual",
        "guide",
        "brochure",
        "datasheet",
        "privacy",
        "warranty",
        "license",
        "contact",
    ]
    max_discovery_sources = 40

    def collect(
        self,
        http_client: HttpClient,
        seed_urls: Optional[List[str]] = None,
        limit: Optional[int] = None,
    ) -> CollectionBatch:
        collected_at = utc_now_iso()
        records: List[FirmwareRecord] = []
        sources: List[CollectionSource] = []

        for seed_url in seed_urls or self.default_seed_urls:
            response = http_client.get(seed_url)
            content = response.content or response.text.encode("utf-8", errors="ignore")
            source = CollectionSource(
                plugin_name=self.name,
                vendor=self.vendor,
                source_url=response.url,
                retrieved_at=collected_at,
                http_status=response.status_code,
                content_type=response.headers.get("content-type"),
                content_sha256=hashlib.sha256(content).hexdigest() if content else None,
                raw_excerpt=(response.text or "")[:5000],
            )
            sources.append(source)
            if response.status_code >= 400 or not response.text:
                continue
            extracted = extract_firmware_records_from_html(
                vendor=self.vendor,
                plugin_name=self.name,
                source_url=response.url,
                html=response.text,
                collected_at=collected_at,
            )
            records.extend(extracted)
            if limit is not None and len(records) >= limit:
                break

        return CollectionBatch(records=unique_records(records), sources=sources).limited(limit)

    def discover_seed_urls(
        self,
        http_client: HttpClient,
        discovery_urls: Optional[List[str]] = None,
        query: Optional[str] = None,
        limit: Optional[int] = None,
    ) -> List[ProductSeed]:
        config = SeedDiscoveryConfig(
            discovery_urls=discovery_urls or self.default_discovery_urls or self.default_seed_urls,
            seed_url_patterns=self.seed_url_patterns,
            sitemap_url_patterns=self.discovery_sitemap_patterns,
            positive_terms=self.discovery_positive_terms,
            negative_terms=self.discovery_negative_terms,
            max_sources=self.max_discovery_sources,
        )
        if not config.discovery_urls or not config.seed_url_patterns:
            return []
        return discover_product_seeds(
            vendor=self.vendor,
            plugin_name=self.name,
            http_client=http_client,
            config=config,
            query=query,
            limit=limit,
        )


def extract_firmware_records_from_html(
    vendor: str,
    plugin_name: str,
    source_url: str,
    html: str,
    collected_at: str,
) -> List[FirmwareRecord]:
    soup = BeautifulSoup(html, "html.parser")
    records: List[FirmwareRecord] = []
    seen_urls = set()

    for node in soup.select("[data-firmware-record]"):
        record = _record_from_data_node(
            vendor,
            plugin_name,
            source_url,
            node,
            collected_at,
        )
        if record and record.download_url not in seen_urls:
            records.append(record)
            seen_urls.add(record.download_url)

    for record in _records_from_tables(vendor, plugin_name, source_url, soup, collected_at):
        if record.download_url not in seen_urls:
            records.append(record)
            seen_urls.add(record.download_url)

    page_product = _infer_product_from_page(soup, source_url)
    for link in soup.find_all("a", href=True):
        download_url = urljoin(source_url, link.get("href", ""))
        context = _context_text(link)
        candidate_text = f"{link.get_text(' ')} {context}"
        if download_url in seen_urls or not is_firmware_download_url(download_url, candidate_text):
            continue
        record = _record_from_text(
            vendor=vendor,
            plugin_name=plugin_name,
            source_url=source_url,
            download_url=download_url,
            text=candidate_text,
            collected_at=collected_at,
            fallback_product=page_product,
        )
        records.append(record)
        seen_urls.add(download_url)

    return records


def is_firmware_download_url(url: str, link_text: str = "") -> bool:
    parsed = urlparse(url)
    path = unquote(parsed.path).casefold()
    if not any(path.endswith(ext) for ext in FIRMWARE_EXTENSIONS):
        return False

    context = _url_context(path, link_text)
    if _NON_FIRMWARE_CONTEXT_RE.search(context):
        return False

    if any(path.endswith(ext) for ext in FIRMWARE_IMAGE_EXTENSIONS):
        return True

    return bool(_FIRMWARE_CONTEXT_RE.search(context))


def _record_from_data_node(
    vendor: str,
    plugin_name: str,
    source_url: str,
    node: Tag,
    collected_at: str,
) -> Optional[FirmwareRecord]:
    attrs = node.attrs
    download_url = attrs.get("data-download-url")
    if not download_url:
        link = node.find("a", href=True)
        download_url = link.get("href") if link else None
    if not download_url:
        return None
    text = node.get_text(" ", strip=True)
    product = _first_attr(attrs, "data-product", "data-product-name") or _infer_product(text)
    model = _first_attr(attrs, "data-model", "data-hardware-version") or product
    version = _first_attr(attrs, "data-version", "data-firmware-version") or _infer_version(
        text,
        download_url,
    )
    release_date = _normalize_date(_first_attr(attrs, "data-release-date", "data-date") or text)
    sha256 = _extract_sha256(_first_attr(attrs, "data-sha256") or text)
    file_size = _parse_file_size(_first_attr(attrs, "data-file-size", "data-size") or text)
    product = product or _infer_product_from_url(source_url)
    version = version or _infer_version("", download_url) or "unknown"
    return FirmwareRecord(
        vendor=vendor,
        product=product,
        model=model or product,
        firmware_version=version,
        release_date=release_date,
        download_url=urljoin(source_url, download_url),
        sha256=sha256,
        file_size=file_size,
        collected_at=collected_at,
        source_url=source_url,
        plugin_name=plugin_name,
        provenance={"extractor": "data-firmware-record"},
        raw_metadata={"text": text},
    )


def _records_from_tables(
    vendor: str,
    plugin_name: str,
    source_url: str,
    soup: BeautifulSoup,
    collected_at: str,
) -> Iterable[FirmwareRecord]:
    for table in soup.find_all("table"):
        headers = [_clean_text(cell.get_text(" ")) for cell in table.find_all("th")]
        if not headers:
            continue
        for row in table.find_all("tr"):
            cells = row.find_all("td")
            if not cells or len(cells) > len(headers):
                continue
            values = {headers[index].casefold(): cells[index] for index in range(len(cells))}
            row_text = row.get_text(" ", strip=True)
            download_url = _download_url_from_cells(source_url, cells, row_text)
            if not download_url:
                continue
            product = _value_for(values, "product", "product name", "device") or _infer_product(row_text)
            model = _value_for(values, "model", "hardware version", "hw version") or product
            version = _value_for(values, "firmware version", "version", "firmware") or _infer_version(
                row_text,
                download_url,
            )
            release_date = _normalize_date(
                _value_for(values, "release date", "date", "published") or row_text
            )
            file_size = _parse_file_size(_value_for(values, "size", "file size") or row_text)
            sha256 = _extract_sha256(_value_for(values, "sha256", "checksum", "hash") or row_text)
            product = product or _infer_product_from_url(source_url)
            yield FirmwareRecord(
                vendor=vendor,
                product=product,
                model=model or product,
                firmware_version=version or "unknown",
                release_date=release_date,
                download_url=download_url,
                sha256=sha256,
                file_size=file_size,
                collected_at=collected_at,
                source_url=source_url,
                plugin_name=plugin_name,
                provenance={"extractor": "html-table"},
                raw_metadata={"row_text": row_text},
            )


def _record_from_text(
    vendor: str,
    plugin_name: str,
    source_url: str,
    download_url: str,
    text: str,
    collected_at: str,
    fallback_product: str,
) -> FirmwareRecord:
    product = _infer_product(text) or fallback_product
    version = _infer_version(text, download_url) or "unknown"
    release_date = _normalize_date(text)
    file_size = _parse_file_size(text)
    sha256 = _extract_sha256(text)
    return FirmwareRecord(
        vendor=vendor,
        product=product,
        model=product,
        firmware_version=version,
        release_date=release_date,
        download_url=download_url,
        sha256=sha256,
        file_size=file_size,
        collected_at=collected_at,
        source_url=source_url,
        plugin_name=plugin_name,
        provenance={"extractor": "firmware-link"},
        raw_metadata={"context_text": _clean_text(text)[:1000]},
    )


def _download_url_from_cells(
    source_url: str,
    cells: Iterable[Tag],
    context_text: str = "",
) -> Optional[str]:
    for cell in cells:
        link = cell.find("a", href=True)
        if link and is_firmware_download_url(
            link.get("href", ""),
            f"{link.get_text(' ')} {context_text}",
        ):
            return urljoin(source_url, link.get("href", ""))
    return None


def _url_context(path: str, link_text: str) -> str:
    decoded = unquote(path)
    text = f"{decoded} {link_text}"
    return re.sub(r"[^a-z0-9/]+", " ", text.casefold())


def _value_for(values: Dict[str, Tag], *names: str) -> Optional[str]:
    for name in names:
        for key, value in values.items():
            if name in key:
                return _clean_text(value.get_text(" "))
    return None


def _context_text(link: Tag) -> str:
    parent = link
    for _ in range(4):
        if parent.parent is None or not isinstance(parent.parent, Tag):
            break
        parent = parent.parent
        if parent.name in {"tr", "li", "article", "section", "div"}:
            text = parent.get_text(" ", strip=True)
            if len(text) > 20:
                return text
    return link.get_text(" ", strip=True)


def _infer_product_from_page(soup: BeautifulSoup, source_url: str) -> str:
    title = soup.find("title")
    heading = soup.find(["h1", "h2"])
    text = ""
    if heading:
        text = heading.get_text(" ", strip=True)
    elif title:
        text = title.get_text(" ", strip=True)
    return _infer_product(text) or _infer_product_from_url(source_url)


def _infer_product(text: str) -> Optional[str]:
    cleaned = _clean_text(text)
    patterns = [
        r"\b([A-Z]{1,6}[- ]?[A-Z0-9]{2,16}(?:\s+v?\d+(?:\.\d+)?)?)\b",
        r"\b(Archer\s+[A-Z0-9]+)\b",
        r"\b(Nighthawk\s+[A-Z0-9]+)\b",
    ]
    for index, pattern in enumerate(patterns):
        for match in re.finditer(pattern, cleaned, re.I):
            candidate = match.group(1).strip()
            if index == 0 and not any(char.isdigit() for char in candidate):
                continue
            return candidate
    return None


def _infer_product_from_url(url: str) -> str:
    parts = [part for part in urlparse(url).path.split("/") if part]
    for part in reversed(parts):
        lowered = part.casefold()
        if lowered in {"support", "download", "downloads", "firmware"}:
            continue
        if re.fullmatch(r"v\d+(?:\.\d+)?", lowered):
            continue
        if lowered:
            return unquote(part).replace("-", " ").strip() or "unknown"
    return "unknown"


def _infer_version(text: str, download_url: str) -> Optional[str]:
    cleaned = _clean_text(text)
    match = _VERSION_RE.search(cleaned)
    if match:
        return _trim_version(match.group(1))
    filename = unquote(urlparse(download_url).path.rsplit("/", 1)[-1])
    match = _FILENAME_VERSION_RE.search(filename)
    if match:
        return _trim_version(match.group(1))
    return None


def _trim_version(value: str) -> str:
    value = re.split(
        r"\b(download|release|date|size|published|firmware|notes?)\b",
        value,
        maxsplit=1,
        flags=re.I,
    )[0]
    return value.strip(" .,:;|[]")


def _normalize_date(text: Optional[str]) -> Optional[str]:
    if not text:
        return None
    match = _ISO_DATE_RE.search(text)
    if match:
        year, month, day = match.groups()
        return f"{int(year):04d}-{int(month):02d}-{int(day):02d}"
    match = _US_DATE_RE.search(text)
    if match:
        month, day, year = match.groups()
        if len(year) == 2:
            year = f"{'19' if int(year) >= 80 else '20'}{year}"
        return f"{int(year):04d}-{int(month):02d}-{int(day):02d}"
    for fmt in ("%B %d, %Y", "%b %d, %Y", "%d %B %Y", "%d %b %Y"):
        try:
            parsed = datetime.strptime(text.strip(), fmt)
            return parsed.strftime("%Y-%m-%d")
        except ValueError:
            continue
    return None


def _parse_file_size(text: Optional[str]) -> Optional[int]:
    if not text:
        return None
    if isinstance(text, int):
        return text
    text = str(text).replace(",", "")
    if text.isdigit():
        return int(text)
    match = _SIZE_RE.search(text)
    if not match:
        return None
    value = float(match.group(1))
    unit = match.group(2).casefold()
    multipliers: Dict[str, int] = {
        "byte": 1,
        "bytes": 1,
        "kb": 1000,
        "mb": 1000**2,
        "gb": 1000**3,
        "kib": 1024,
        "mib": 1024**2,
        "gib": 1024**3,
    }
    return int(value * multipliers[unit])


def _extract_sha256(text: Optional[str]) -> Optional[str]:
    if not text:
        return None
    match = _SHA256_RE.search(str(text))
    return match.group(0).lower() if match else None


def _first_attr(attrs: Dict[str, object], *names: str) -> Optional[str]:
    for name in names:
        value = attrs.get(name)
        if value not in (None, ""):
            return str(value)
    return None


def _clean_text(text: str) -> str:
    return re.sub(r"\s+", " ", text or "").strip()
