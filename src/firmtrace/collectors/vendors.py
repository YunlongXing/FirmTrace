"""Built-in vendor collector plugins."""

from __future__ import annotations

from dataclasses import replace
import hashlib
import json
import re
from typing import Any, Dict, Iterable, List, Optional
from urllib.parse import parse_qs, quote, unquote, urljoin, urlparse

from bs4 import BeautifulSoup

from firmtrace.collection.records import CollectionBatch, CollectionSource, FirmwareRecord, unique_records, utc_now_iso
from firmtrace.collectors.discovery import ProductSeed
from firmtrace.collectors.generic import (
    FIRMWARE_EXTENSIONS,
    GenericFirmwareCollector,
    _clean_text,
    _extract_sha256,
    _normalize_date,
    _parse_file_size,
    extract_firmware_records_from_html,
    is_firmware_download_url,
)


ASUS_DOWNLOAD_BASE_URL = "https://dlcdnets.asus.com"
NETGEAR_APEX_ENDPOINT = (
    "https://www.netgear.com/support/webruntime/api/apex/execute"
    "?language=en-US&asGuest=true&htmlEncode=false"
)
NETGEAR_DOWNLOAD_BASE_URL = "https://www.downloads.netgear.com/"
TRENDNET_BASE_URL = "https://www.trendnet.com/"
TENDA_BASE_URL = "https://www.tendacn.com/"
TOTOLINK_BASE_URL = "https://www.totolink.net/"
GLINET_API_BASE_URL = "https://firmware-api.gl-inet.com"


def _merge_seeds(*seed_groups: Iterable[ProductSeed], limit: Optional[int] = None) -> List[ProductSeed]:
    merged: Dict[str, ProductSeed] = {}
    for seeds in seed_groups:
        for seed in seeds:
            previous = merged.get(seed.seed_url)
            if previous is None or seed.confidence > previous.confidence:
                merged[seed.seed_url] = seed
    result = sorted(merged.values(), key=lambda seed: (-seed.confidence, seed.vendor, seed.seed_url))
    return result[:limit] if limit is not None else result


def _json_response(response) -> Any:
    try:
        return json.loads(response.text or response.content.decode("utf-8", errors="ignore"))
    except (json.JSONDecodeError, UnicodeDecodeError):
        return None


def _clean_html_label(value: str) -> Optional[str]:
    text = _safe_soup(value or "").get_text(" ", strip=True)
    text = re.sub(r"\s+", " ", text).strip()
    return text or None


def _safe_soup(html: str) -> BeautifulSoup:
    try:
        return BeautifulSoup(html or "", "html.parser")
    except ValueError:
        return BeautifulSoup(_repair_malformed_charrefs(html or ""), "html.parser")


def _repair_malformed_charrefs(html: str) -> str:
    repaired = re.sub(r"&#(\d{2,7})(?=[A-Za-z])", r"&#\1;", html)
    return re.sub(r"&#x([0-9A-Fa-f]{2,6})(?=[A-Za-z])", r"&#x\1;", repaired)


def _model_slug(value: str) -> str:
    cleaned = re.sub(r"\s+", "-", value.strip())
    return quote(cleaned, safe="-_.~")


def _model_token(value: str) -> str:
    patterns = [
        r"\b([A-Z]{1,8}[-_ ][A-Z0-9]{2,16}(?:[-_ ][A-Z0-9]{1,8})?)\b",
        r"\b(RT[-_ ][A-Z0-9]+)\b",
        r"\b(GT[-_ ][A-Z0-9]+)\b",
        r"\b(USG[-_ ][A-Z0-9]+(?:[-_ ][A-Z0-9]+)?)\b",
        r"\b(NWA[-_ ]?[A-Z0-9]+(?:[-_ ][A-Z0-9]+)?)\b",
    ]
    for pattern in patterns:
        match = re.search(pattern, value, re.I)
        if match and any(char.isdigit() for char in match.group(1)):
            return match.group(1).replace("_", "-").strip(" -")
    return value.strip()


def _model_label_from_slug(value: str) -> str:
    label = unquote(value or "").strip().strip("/")
    label = re.sub(r"[-_]+", " ", label)
    return re.sub(r"\s+", " ", label).strip().upper()


def _source_from_response(
    plugin_name: str,
    vendor: str,
    response,
    collected_at: str,
    source_url: Optional[str] = None,
    **metadata,
) -> CollectionSource:
    content = response.content or response.text.encode("utf-8", errors="ignore")
    return CollectionSource(
        plugin_name=plugin_name,
        vendor=vendor,
        source_url=source_url or response.url,
        retrieved_at=collected_at,
        http_status=response.status_code,
        content_type=response.headers.get("content-type"),
        content_sha256=hashlib.sha256(content).hexdigest() if content else None,
        raw_excerpt=(response.text or "")[:5000],
        metadata=metadata,
    )


def _js_string(value: str) -> str:
    try:
        return json.loads(f'"{value}"')
    except json.JSONDecodeError:
        return value.replace("\\/", "/").replace("\\u002F", "/").replace("\\u002f", "/")


def _version_from_title(title: str) -> Optional[str]:
    match = re.search(r"(?:firmware\s+)?version\s+([A-Za-z0-9._()\-]+)", title or "", re.I)
    if match:
        return match.group(1)
    match = re.search(r"\bv?(\d+(?:\.\d+){1,5}[A-Za-z0-9._()\-]*)\b", title or "", re.I)
    return match.group(1) if match else None


def _model_from_seed_url(seed_url: str) -> str:
    parsed = urlparse(seed_url)
    params = parse_qs(parsed.query)
    for key in ("model", "m", "sku", "model2Name", "model2name"):
        if params.get(key):
            return unquote(params[key][0]).strip()
    parts = [part for part in parsed.path.split("/") if part]
    ignored = {"support", "supportonly", "helpdesk_bios", "product", "download", "downloads"}
    for part in reversed(parts):
        lowered = part.casefold()
        if lowered not in ignored:
            return unquote(part).strip()
    return "unknown"


def _absolute_url(value: str, base_url: str) -> Optional[str]:
    url = (value or "").strip()
    if not url:
        return None
    if url.startswith("//"):
        return f"https:{url}"
    parsed = urlparse(url)
    if parsed.scheme and parsed.netloc:
        return url
    if not parsed.scheme and re.match(r"^[A-Za-z0-9.-]+\.[A-Za-z]{2,}(?:/|$)", url):
        return f"https://{url}"
    return urljoin(base_url, url)


def _parse_vendor_file_size(value: str) -> Optional[int]:
    normalized = re.sub(r"\b([KMG])\b", lambda m: f"{m.group(1)}B", value or "", flags=re.I)
    parsed = _parse_file_size(normalized)
    if parsed is not None:
        return parsed
    match = re.search(r"\b(\d+(?:\.\d+)?)([KMGTP])\b", value or "", re.I)
    if not match:
        return None
    multipliers = {
        "k": 1000,
        "m": 1000**2,
        "g": 1000**3,
        "t": 1000**4,
        "p": 1000**5,
    }
    return int(float(match.group(1)) * multipliers[match.group(2).casefold()])


class TPLinkCollector(GenericFirmwareCollector):
    name = "tp-link"
    vendor = "TP-Link"
    homepage = "https://www.tp-link.com/us/support/download/"
    default_seed_urls = ["https://www.tp-link.com/us/support/download/"]
    default_discovery_urls = [
        "https://www.tp-link.com/us/sitemap.xml",
        "https://www.tp-link.com/us/support/download/",
    ]
    seed_url_patterns = [
        r"tp-link\.com/.*/support/download/[^/?#]+/?(?:\?|$)",
    ]


class NetgearCollector(GenericFirmwareCollector):
    name = "netgear"
    vendor = "NETGEAR"
    homepage = "https://www.netgear.com/support/download/"
    default_seed_urls = ["https://www.netgear.com/support/download/"]
    default_discovery_urls = [
        "https://www.netgear.com/sitemap.xml",
        "https://kb.netgear.com/sitemap.xml",
        "https://www.netgear.com/support/download/",
    ]
    seed_url_patterns = [
        r"kb\.netgear\.com/\d+/.+firmware-version",
        r"netgear\.com/support/product/[^/?#]+",
    ]
    api_search_terms = [
        "router",
        "orbi",
        "nighthawk",
        "rax",
        "rbr",
        "rbs",
        "r7000",
        "switch",
        "wifi",
        "wax",
        "wac",
        "m4300",
    ]

    def collect(
        self,
        http_client,
        seed_urls: Optional[List[str]] = None,
        limit: Optional[int] = None,
    ) -> CollectionBatch:
        collected_at = utc_now_iso()
        records: List[FirmwareRecord] = []
        sources: List[CollectionSource] = []

        for seed_url in seed_urls or self.default_seed_urls:
            product_name = _model_from_seed_url(seed_url).casefold()
            if not product_name or product_name == "download":
                continue
            batch_records, source = self._collect_product_downloads(
                http_client,
                product_name=product_name,
                seed_url=seed_url,
                collected_at=collected_at,
            )
            if source:
                sources.append(source)
            records.extend(batch_records)
            if limit is not None and len(records) >= limit:
                break

        return CollectionBatch(records=unique_records(records), sources=sources).limited(limit)

    def discover_seed_urls(
        self,
        http_client,
        discovery_urls: Optional[List[str]] = None,
        query: Optional[str] = None,
        limit: Optional[int] = None,
    ) -> List[ProductSeed]:
        api_seeds = self._discover_api_seed_urls(http_client, query=query, limit=limit)
        if not discovery_urls and api_seeds:
            return _merge_seeds(api_seeds, limit=limit)
        sitemap_seeds = super().discover_seed_urls(
            http_client,
            discovery_urls=discovery_urls,
            query=query,
            limit=limit,
        )
        return _merge_seeds(api_seeds, sitemap_seeds, limit=limit)

    def _discover_api_seed_urls(self, http_client, query: Optional[str], limit: Optional[int]) -> List[ProductSeed]:
        if not hasattr(http_client, "post_json"):
            return []
        collected_at = utc_now_iso()
        terms = [query] if query else self.api_search_terms
        seeds: Dict[str, ProductSeed] = {}
        for term in terms:
            payload = {
                "namespace": "",
                "classname": "sw_esp_BannerWithSearch",
                "method": "searchFunctionality",
                "isContinuation": False,
                "params": {"searchKeyword": term, "selectedLanguage": "en_US"},
                "cacheable": False,
            }
            try:
                response = http_client.post_json(
                    NETGEAR_APEX_ENDPOINT,
                    payload,
                    headers={
                        "Accept": "application/json",
                        "Referer": self.homepage,
                        "Origin": "https://www.netgear.com",
                    },
                )
            except Exception:
                continue
            data = _json_response(response)
            rows = []
            if isinstance(data, dict):
                try:
                    rows = json.loads(data.get("returnValue") or "[]")
                except json.JSONDecodeError:
                    rows = []
            for row in rows:
                if not isinstance(row, dict):
                    continue
                friendly = (row.get("friendlyName") or row.get("product") or "").strip("/")
                model = (row.get("model") or friendly).strip()
                if not friendly or not model:
                    continue
                seed_url = f"https://www.netgear.com/support/product/{quote(friendly.casefold(), safe='-_.~')}"
                context = f"{friendly} {model} {row.get('description', '')}"
                if query and query.casefold() not in context.casefold():
                    continue
                seeds[seed_url] = ProductSeed(
                    vendor=self.vendor,
                    plugin_name=self.name,
                    seed_url=seed_url,
                    source_url=NETGEAR_APEX_ENDPOINT,
                    collected_at=collected_at,
                    product=row.get("description") or model,
                    model=model,
                    confidence=0.92,
                    discovery_method="api",
                    provenance={
                        "api": "sw_esp_BannerWithSearch.searchFunctionality",
                        "search_term": term,
                    },
                    raw_metadata=row,
                )
                if limit is not None and len(seeds) >= limit:
                    return list(seeds.values())[:limit]
        return list(seeds.values())

    def _collect_product_downloads(
        self,
        http_client,
        product_name: str,
        seed_url: str,
        collected_at: str,
    ) -> tuple[List[FirmwareRecord], Optional[CollectionSource]]:
        if not hasattr(http_client, "post_json"):
            return [], None
        payload = {
            "namespace": "",
            "classname": "sw_nfb_downloadCenterController",
            "method": "getProductDetailSection",
            "isContinuation": False,
            "params": {"productName": product_name, "selectedLanguage": "en_US"},
            "cacheable": False,
        }
        try:
            response = http_client.post_json(
                NETGEAR_APEX_ENDPOINT,
                payload,
                headers={
                    "Accept": "application/json",
                    "Referer": seed_url,
                    "Origin": "https://www.netgear.com",
                },
            )
        except Exception:
            return [], None
        source_url = f"{response.url}#product={quote(product_name, safe='-_.~')}"
        source = _source_from_response(
            self.name,
            self.vendor,
            response,
            collected_at,
            source_url=source_url,
            seed_url=seed_url,
            api="sw_nfb_downloadCenterController.getProductDetailSection",
            product_name=product_name,
        )
        if response.status_code >= 400:
            return [], source
        data = _json_response(response)
        if not isinstance(data, dict):
            return [], source
        try:
            payload_data = json.loads(data.get("returnValue") or "{}")
        except json.JSONDecodeError:
            return [], source

        asset = payload_data.get("productAsset") if isinstance(payload_data, dict) else {}
        product = asset.get("product") or product_name.upper()
        description = asset.get("productDescription") or product
        records: List[FirmwareRecord] = []
        for row in payload_data.get("Downloads", []):
            if not isinstance(row, dict):
                continue
            if (row.get("DownloadType") or "").casefold() != "firmware":
                continue
            download_url = _absolute_url(row.get("DownloadURL") or "", NETGEAR_DOWNLOAD_BASE_URL)
            if not download_url:
                continue
            title = row.get("Title") or ""
            records.append(
                FirmwareRecord(
                    vendor=self.vendor,
                    product=description,
                    model=product,
                    firmware_version=_version_from_title(title) or title or "unknown",
                    release_date=_normalize_date(row.get("ReleaseDate") or ""),
                    download_url=download_url,
                    file_size=_parse_file_size(row.get("DownloadSize") or ""),
                    collected_at=collected_at,
                    source_url=source_url,
                    source_type="vendor_api",
                    plugin_name=self.name,
                    provenance={
                        "extractor": "netgear-product-detail-api",
                        "seed_url": seed_url,
                        "api": "sw_nfb_downloadCenterController.getProductDetailSection",
                        "latest_version": bool(row.get("LatestVersion")),
                        "release_notes_url": row.get("ReleaseNotesKB"),
                    },
                    raw_metadata=row,
                )
            )
        return records, source


class DLinkCollector(GenericFirmwareCollector):
    name = "d-link"
    vendor = "D-Link"
    homepage = "https://support.dlink.com/"
    default_seed_urls = ["https://support.dlink.com/"]
    default_discovery_urls = [
        "https://support.dlink.com/sitemap.xml",
        "https://support.dlink.com/dlink/support/Consumer",
        "https://support.dlink.com/dlink/support/Business",
        "https://support.dlink.com/",
    ]
    seed_url_patterns = [
        r"support\.dlink\.com/ProductInfo\.aspx\?m=[^&#]+",
        r"support\.dlink\.com/ProductInfo\.aspx\?.*[\?&]m=[^&#]+",
    ]

    def collect(
        self,
        http_client,
        seed_urls: Optional[List[str]] = None,
        limit: Optional[int] = None,
    ) -> CollectionBatch:
        collected_at = utc_now_iso()
        records: List[FirmwareRecord] = []
        sources: List[CollectionSource] = []

        for seed_url in seed_urls or self.default_seed_urls:
            try:
                response = http_client.get(seed_url)
            except Exception:
                continue
            sources.append(_source_from_response(self.name, self.vendor, response, collected_at))
            if response.status_code >= 400 or not response.text:
                continue

            model = _model_from_seed_url(response.url)
            hardware_options = _dlink_hardware_options(response.text)
            for hardware_id, hardware_label in hardware_options:
                ajax_request_url = (
                    "https://support.dlink.com/ajax/ajax.ashx"
                    f"?action=productfile&lang=en-US&ver={quote(hardware_id)}&ac_id=1"
                )
                logical_source_url = (
                    "https://support.dlink.com/ajax/ajax.ashx"
                    f"?action=productfile&m={quote(model, safe='-_.~')}"
                    f"&lang=en-US&ver={quote(hardware_id, safe='-_.~')}&ac_id=1"
                )
                try:
                    ajax_response = http_client.get(ajax_request_url)
                except Exception:
                    continue
                sources.append(
                    _source_from_response(
                        self.name,
                        self.vendor,
                        ajax_response,
                        collected_at,
                        source_url=logical_source_url,
                        seed_url=seed_url,
                        model=model,
                        hardware_version=hardware_label,
                        api="ajax/ajax.ashx?action=productfile",
                    )
                )
                if ajax_response.status_code >= 400:
                    continue
                records.extend(
                    _dlink_records_from_productfile_json(
                        vendor=self.vendor,
                        plugin_name=self.name,
                        model=model,
                        product=model,
                        hardware_version=hardware_label,
                        source_url=logical_source_url,
                        text=ajax_response.text,
                        collected_at=collected_at,
                    )
                )
                if limit is not None and len(records) >= limit:
                    break
            if limit is not None and len(records) >= limit:
                break

        return CollectionBatch(records=unique_records(records), sources=sources).limited(limit)


def _dlink_hardware_options(html: str) -> List[tuple[str, str]]:
    soup = _safe_soup(html)
    select = soup.find("select", id="ddlHardWare")
    if select is None:
        return []
    options: List[tuple[str, str]] = []
    for option in select.find_all("option"):
        value = (option.get("value") or "").strip()
        label = _clean_text(option.get_text(" "))
        if not value:
            continue
        options.append((value, label or value))
    return options


def _dlink_records_from_productfile_json(
    *,
    vendor: str,
    plugin_name: str,
    model: str,
    product: str,
    hardware_version: str,
    source_url: str,
    text: str,
    collected_at: str,
) -> List[FirmwareRecord]:
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return []
    records: List[FirmwareRecord] = []
    for group in data.get("item", []):
        if not isinstance(group, dict):
            continue
        for item in group.get("file", []):
            if not isinstance(item, dict):
                continue
            name = item.get("name") or ""
            file_type = item.get("filetypename") or ""
            raw_url = item.get("url") or ""
            context = f"{name} {file_type} {raw_url}"
            if not is_firmware_download_url(raw_url, context):
                continue
            download_url = _dlink_download_url(raw_url, item.get("id"), source_url)
            if not download_url:
                continue
            records.append(
                FirmwareRecord(
                    vendor=vendor,
                    product=product,
                    model=model,
                    firmware_version=_version_from_title(name) or _version_from_title(raw_url) or name or "unknown",
                    release_date=_normalize_date(item.get("date") or ""),
                    download_url=download_url,
                    file_size=_parse_file_size(f"{item.get('size', '')}"),
                    collected_at=collected_at,
                    source_url=source_url,
                    source_type="vendor_api",
                    plugin_name=plugin_name,
                    provenance={
                        "extractor": "dlink-productfile-api",
                        "hardware_version": hardware_version,
                        "release_notes_url": item.get("Note"),
                    },
                    raw_metadata=item,
                )
            )
    return records


def _dlink_download_url(raw_url: str, file_id: object, source_url: str) -> Optional[str]:
    if raw_url:
        if raw_url.casefold().startswith("ftp://ftp2.dlink.com/"):
            return "https://support.dlink.com/resource/" + raw_url[len("ftp://ftp2.dlink.com/") :]
        return _absolute_url(raw_url, source_url)
    if file_id:
        return urljoin("https://support.dlink.com/", f"download.ashx?file={file_id}")
    return None


class AsusCollector(GenericFirmwareCollector):
    name = "asus"
    vendor = "ASUS"
    homepage = "https://www.asus.com/support/download-center/"
    default_seed_urls = ["https://www.asus.com/support/download-center/"]
    default_discovery_urls = [
        "https://www.asus.com/sitemap.xml",
        "https://www.asus.com/support/download-center/",
    ]
    seed_url_patterns = [
        r"asus\.com/supportonly/[^/?#]+/helpdesk_bios",
        r"asus\.com/.*/helpdesk_bios",
    ]
    api_product_line_ids = ["1849", "7406", "7157"]

    def collect(
        self,
        http_client,
        seed_urls: Optional[List[str]] = None,
        limit: Optional[int] = None,
    ) -> CollectionBatch:
        collected_at = utc_now_iso()
        records: List[FirmwareRecord] = []
        sources: List[CollectionSource] = []

        for seed_url in seed_urls or self.default_seed_urls:
            try:
                response = http_client.get(seed_url)
            except Exception:
                continue
            sources.append(_source_from_response(self.name, self.vendor, response, collected_at))
            if response.status_code >= 400 or not response.text:
                continue
            records.extend(self._records_from_supportonly_page(response.url, response.text, collected_at))
            if limit is not None and len(records) >= limit:
                break

        return CollectionBatch(records=unique_records(records), sources=sources).limited(limit)

    def discover_seed_urls(
        self,
        http_client,
        discovery_urls: Optional[List[str]] = None,
        query: Optional[str] = None,
        limit: Optional[int] = None,
    ) -> List[ProductSeed]:
        api_seeds = self._discover_api_seed_urls(http_client, query=query, limit=limit)
        if not discovery_urls and api_seeds:
            return _merge_seeds(api_seeds, limit=limit)
        sitemap_seeds = super().discover_seed_urls(
            http_client,
            discovery_urls=discovery_urls,
            query=query,
            limit=limit,
        )
        return _merge_seeds(api_seeds, sitemap_seeds, limit=limit)

    def _discover_api_seed_urls(self, http_client, query: Optional[str], limit: Optional[int]) -> List[ProductSeed]:
        collected_at = utc_now_iso()
        base = "https://www.asus.com/support/api/product.asmx/GetPDLevel?website=global"
        seeds: Dict[str, ProductSeed] = {}
        for product_line_id in self.api_product_line_ids:
            series_url = f"{base}&type=1&typeid={product_line_id}&productflag=0"
            series_rows = self._asus_items(http_client, series_url)
            for series in series_rows:
                series_id = series.get("Id")
                if not series_id:
                    continue
                model_url = f"{base}&type=2&typeid={series_id}&productflag=1"
                model_rows = self._asus_products(http_client, model_url)
                for row in model_rows:
                    name = (row.get("PDName") or "").strip()
                    if not name:
                        continue
                    model = _model_token(name)
                    context = f"{name} {model} {series.get('Name', '')}"
                    if query and query.casefold() not in context.casefold():
                        continue
                    seed_url = f"https://www.asus.com/supportonly/{_model_slug(model)}/helpdesk_bios/"
                    seeds[seed_url] = ProductSeed(
                        vendor=self.vendor,
                        plugin_name=self.name,
                        seed_url=seed_url,
                        source_url=model_url,
                        collected_at=collected_at,
                        product=name,
                        model=model,
                        confidence=0.9,
                        discovery_method="api",
                        provenance={
                            "api": "GetPDLevel",
                            "product_line_id": product_line_id,
                            "series_id": series_id,
                            "series_name": series.get("Name"),
                        },
                        raw_metadata=row,
                    )
                    if limit is not None and len(seeds) >= limit:
                        return list(seeds.values())[:limit]
        return list(seeds.values())

    def _asus_items(self, http_client, url: str) -> List[Dict[str, Any]]:
        try:
            data = _json_response(http_client.get(url))
        except Exception:
            return []
        if not isinstance(data, dict):
            return []
        products = data.get("Result", {}).get("ProductLevel", {}).get("Products", {})
        items = products.get("Items", [])
        return items if isinstance(items, list) else []

    def _asus_products(self, http_client, url: str) -> List[Dict[str, Any]]:
        try:
            data = _json_response(http_client.get(url))
        except Exception:
            return []
        if not isinstance(data, dict):
            return []
        rows = data.get("Result", {}).get("Product", [])
        return rows if isinstance(rows, list) else []

    def _records_from_supportonly_page(
        self,
        source_url: str,
        html: str,
        collected_at: str,
    ) -> List[FirmwareRecord]:
        model = _model_from_seed_url(source_url)
        title_match = re.search(r"<title>([^<]+)</title>", html, re.I)
        product = _clean_text(title_match.group(1)).split(" - ", 1)[0] if title_match else model
        records: List[FirmwareRecord] = []

        for item in _asus_firmware_file_entries(html):
            raw_url = item.get("download_url")
            if not raw_url:
                continue
            download_url = urljoin(ASUS_DOWNLOAD_BASE_URL, raw_url)
            records.append(
                FirmwareRecord(
                    vendor=self.vendor,
                    product=product or model,
                    model=model or product,
                    firmware_version=item.get("version") or _version_from_title(item.get("title") or "") or "unknown",
                    release_date=_normalize_date(item.get("release_date") or ""),
                    download_url=download_url,
                    sha256=_extract_sha256(item.get("sha256") or ""),
                    file_size=_parse_file_size(item.get("file_size") or ""),
                    collected_at=collected_at,
                    source_url=source_url,
                    plugin_name=self.name,
                    provenance={"extractor": "asus-supportonly-embedded-data"},
                    raw_metadata=item,
                )
            )
        return records


def _asus_firmware_file_entries(html: str) -> List[Dict[str, Any]]:
    entries: List[Dict[str, Any]] = []
    seen_downloads = set()
    for match in re.finditer(r'DownloadUrl:\{Global:"([^"]+)"', html):
        start = html.rfind("{Id:", 0, match.start())
        if start < 0:
            continue
        end_candidates = [
            value
            for value in (
                html.find("},{Id:", match.end()),
                html.find("}],", match.end()),
                html.find("}],product", match.end()),
            )
            if value >= 0
        ]
        end = min(end_candidates) if end_candidates else match.end() + 2000
        block = html[start:end]
        download_url = _js_string(match.group(1))
        if not download_url or download_url in seen_downloads:
            continue
        seen_downloads.add(download_url)
        entries.append(
            {
                "id": _regex_js_field(block, "Id"),
                "version": _regex_js_field(block, "Version"),
                "title": _regex_js_field(block, "Title"),
                "description": _regex_js_field(block, "Description"),
                "file_size": _regex_js_field(block, "FileSize"),
                "release_date": _regex_js_field(block, "ReleaseDate"),
                "download_url": download_url,
                "sha256": _regex_js_field(block, "sha256"),
            }
        )
    return entries


def _regex_js_field(block: str, field: str) -> Optional[str]:
    match = re.search(rf'{re.escape(field)}:"([^"]*)"', block)
    return _js_string(match.group(1)) if match else None


class ZyxelCollector(GenericFirmwareCollector):
    name = "zyxel"
    vendor = "Zyxel"
    homepage = "https://www.zyxel.com/us/en-us/support"
    default_seed_urls = ["https://www.zyxel.com/us/en-us/support"]
    default_discovery_urls = [
        "https://www.zyxel.com/sitemap.xml",
        "https://www.zyxel.com/us/en-us/support/download",
    ]
    seed_url_patterns = [
        r"zyxel\.com/.*/support/download\?model=[^&#]+",
        r"zyxel\.com/.*/support/download/[^/?#]+",
    ]
    autocomplete_terms = [
        "usg",
        "atp",
        "vpn",
        "nwa",
        "wax",
        "wac",
        "nebula",
        "nr",
        "lte",
        "fwa",
        "gs",
        "xgs",
        "xs",
        "vmg",
        "emg",
        "pla",
    ]

    def collect(
        self,
        http_client,
        seed_urls: Optional[List[str]] = None,
        limit: Optional[int] = None,
    ) -> CollectionBatch:
        collected_at = utc_now_iso()
        records: List[FirmwareRecord] = []
        sources: List[CollectionSource] = []

        for seed_url in seed_urls or self.default_seed_urls:
            try:
                response = http_client.get(seed_url)
            except Exception:
                continue
            sources.append(_source_from_response(self.name, self.vendor, response, collected_at))
            if response.status_code >= 400 or not response.text:
                continue
            records.extend(self._records_from_download_library(response.url, response.text, collected_at))
            if limit is not None and len(records) >= limit:
                break

        return CollectionBatch(records=unique_records(records), sources=sources).limited(limit)

    def discover_seed_urls(
        self,
        http_client,
        discovery_urls: Optional[List[str]] = None,
        query: Optional[str] = None,
        limit: Optional[int] = None,
    ) -> List[ProductSeed]:
        api_seeds = self._discover_autocomplete_seed_urls(http_client, query=query, limit=limit)
        if not discovery_urls and api_seeds:
            return _merge_seeds(api_seeds, limit=limit)
        sitemap_seeds = super().discover_seed_urls(
            http_client,
            discovery_urls=discovery_urls,
            query=query,
            limit=limit,
        )
        return _merge_seeds(api_seeds, sitemap_seeds, limit=limit)

    def _discover_autocomplete_seed_urls(
        self,
        http_client,
        query: Optional[str],
        limit: Optional[int],
    ) -> List[ProductSeed]:
        collected_at = utc_now_iso()
        terms = [query] if query else self.autocomplete_terms
        endpoint = "https://www.zyxel.com/us/en-us/search_api_autocomplete/product_list_by_model"
        seeds: Dict[str, ProductSeed] = {}
        for term in terms:
            url = f"{endpoint}?display=block_1&&field=model_machine_name&filter=model&q={quote(term)}"
            try:
                data = _json_response(http_client.get(url))
            except Exception:
                continue
            if not isinstance(data, list):
                continue
            for row in data:
                if not isinstance(row, dict):
                    continue
                value = (row.get("value") or "").strip()
                if not value:
                    continue
                label = _clean_html_label(row.get("label") or "") or value
                context = f"{value} {label}"
                if query and query.casefold() not in context.casefold():
                    continue
                seed_url = f"https://www.zyxel.com/us/en-us/support/download?model={quote(value, safe='-_.~')}"
                seeds[seed_url] = ProductSeed(
                    vendor=self.vendor,
                    plugin_name=self.name,
                    seed_url=seed_url,
                    source_url=url,
                    collected_at=collected_at,
                    product=label,
                    model=value,
                    confidence=0.91,
                    discovery_method="api",
                    provenance={
                        "api": "search_api_autocomplete/product_list_by_model",
                        "search_term": term,
                    },
                    raw_metadata=row,
                )
                if limit is not None and len(seeds) >= limit:
                    return list(seeds.values())[:limit]
        return list(seeds.values())

    def _records_from_download_library(
        self,
        source_url: str,
        html: str,
        collected_at: str,
    ) -> List[FirmwareRecord]:
        soup = _safe_soup(html)
        records: List[FirmwareRecord] = []
        for row in soup.find_all("tr"):
            row_text = _clean_text(row.get_text(" "))
            if not re.search(r"\bfirmware\b", row_text, re.I):
                continue
            download_url = _zyxel_firmware_url(row)
            if not download_url:
                continue
            model = _zyxel_model(row_text, source_url)
            version = _zyxel_version(row_text) or _version_from_title(download_url) or "unknown"
            records.append(
                FirmwareRecord(
                    vendor=self.vendor,
                    product=model,
                    model=model,
                    firmware_version=version,
                    release_date=_normalize_date(row_text),
                    download_url=download_url,
                    sha256=_extract_sha256(row_text),
                    collected_at=collected_at,
                    source_url=source_url,
                    plugin_name=self.name,
                    provenance={"extractor": "zyxel-download-library-table"},
                    raw_metadata={"row_text": row_text},
                )
            )
        return records


def _zyxel_firmware_url(row) -> Optional[str]:
    links = [link.get("href", "") for link in row.find_all("a", href=True)]
    for href in links:
        lowered = href.casefold()
        if "/firmware/" in lowered and not lowered.endswith(".pdf"):
            return href
    for href in links:
        if "portal.myzyxel.com/my/firmwares" in href.casefold():
            return href
    return None


def _zyxel_model(row_text: str, source_url: str) -> str:
    match = re.match(r"(.+?)\s+Firmware\b", row_text, re.I)
    if match:
        return match.group(1).strip()
    model = _model_from_seed_url(source_url)
    return model.replace("-", " ").upper() if model != "unknown" else "unknown"


def _zyxel_version(row_text: str) -> Optional[str]:
    match = re.search(r"\bFirmware\s+(.+?)\s+(?:English|Chinese|German|French|Spanish|Italian|Dutch|Polish|Multi)[,\w\s-]*\s+\d{1,2}/\d{1,2}/\d{4}", row_text, re.I)
    if match:
        return match.group(1).strip()
    match = re.search(r"\bFirmware\s+([A-Za-z0-9._()\-]+)", row_text, re.I)
    return match.group(1).strip() if match else None


class LinksysCollector(GenericFirmwareCollector):
    name = "linksys"
    vendor = "Linksys"
    homepage = "https://support.linksys.com/kb/section/57/"
    default_seed_urls = ["https://support.linksys.com/kb/section/57/"]
    default_discovery_urls = [
        "https://support.linksys.com/sitemap.xml",
        "https://support.linksys.com/kb/section/57/",
    ]
    seed_url_patterns = [
        r"support\.linksys\.com/kb/article/[^/?#]+",
    ]
    discovery_negative_terms = [
        "contact",
        "contatti",
        "contáctenos",
        "kontaktieren",
        "お問い合わせ",
        "联系",
        "聯絡",
        "문의",
        "ticket",
        "warranty",
        "license",
        "gpl",
        "report",
        "phone support",
    ]

    def collect(
        self,
        http_client,
        seed_urls: Optional[List[str]] = None,
        limit: Optional[int] = None,
    ) -> CollectionBatch:
        collected_at = utc_now_iso()
        records: List[FirmwareRecord] = []
        sources: List[CollectionSource] = []

        for seed_url in seed_urls or self.default_seed_urls:
            try:
                response = http_client.get(seed_url)
            except Exception:
                continue
            sources.append(_source_from_response(self.name, self.vendor, response, collected_at))
            if response.status_code >= 400 or not response.text:
                continue
            records.extend(
                _records_from_firmware_article(
                    vendor=self.vendor,
                    plugin_name=self.name,
                    source_url=response.url,
                    html=response.text,
                    collected_at=collected_at,
                    extractor="linksys-firmware-article",
                )
            )
            if limit is not None and len(records) >= limit:
                break

        return CollectionBatch(records=unique_records(records), sources=sources).limited(limit)


class BelkinCollector(GenericFirmwareCollector):
    name = "belkin"
    vendor = "Belkin"
    homepage = "https://www.belkin.com/support/"
    default_seed_urls = ["https://www.belkin.com/support-center/"]
    default_discovery_urls = [
        "https://www.belkin.com/support-center/",
        "https://www.belkin.com/sitemap_index.xml",
    ]
    seed_url_patterns = [
        r"belkin\.com/support-product/\?sku=[^&#]+",
        r"belkin\.com/.*/support-product/\?sku=[^&#]+",
    ]
    product_sitemap_terms = [
        "wemo",
        "wifi",
        "wi-fi",
        "wireless",
        "router",
        "network",
        "kvm",
        "switch",
    ]
    support_search_terms = [
        "router",
        "network",
        "wifi",
        "wireless",
        "wemo",
        "kvm",
        "switch",
        "firmware",
        "downloads",
        "F5D",
        "F6D",
        "F7D",
        "F9K",
        "F9J",
        "F1D",
    ]

    def collect(
        self,
        http_client,
        seed_urls: Optional[List[str]] = None,
        limit: Optional[int] = None,
    ) -> CollectionBatch:
        collected_at = utc_now_iso()
        records: List[FirmwareRecord] = []
        sources: List[CollectionSource] = []

        for seed_url in seed_urls or self.default_seed_urls:
            try:
                response = http_client.get(seed_url)
            except Exception:
                continue
            sources.append(_source_from_response(self.name, self.vendor, response, collected_at))
            if response.status_code >= 400 or not response.text:
                continue
            article_urls = _belkin_download_article_urls(response.url, response.text)
            if not article_urls and "support-article" in response.url:
                article_urls = [response.url]
            for article_url in article_urls:
                try:
                    article_response = response if article_url == response.url else http_client.get(article_url)
                except Exception:
                    continue
                if article_response is not response:
                    sources.append(
                        _source_from_response(
                            self.name,
                            self.vendor,
                            article_response,
                            collected_at,
                            seed_url=seed_url,
                            extractor_parent="belkin-support-product",
                        )
                    )
                if article_response.status_code >= 400 or not article_response.text:
                    continue
                records.extend(
                    _records_from_firmware_article(
                        vendor=self.vendor,
                        plugin_name=self.name,
                        source_url=article_response.url,
                        html=article_response.text,
                        collected_at=collected_at,
                        extractor="belkin-firmware-article",
                        parent_seed_url=seed_url,
                    )
                )
                if limit is not None and len(records) >= limit:
                    break
            if limit is not None and len(records) >= limit:
                break

        return CollectionBatch(records=unique_records(records), sources=sources).limited(limit)

    def discover_seed_urls(
        self,
        http_client,
        discovery_urls: Optional[List[str]] = None,
        query: Optional[str] = None,
        limit: Optional[int] = None,
    ) -> List[ProductSeed]:
        html_seeds = super().discover_seed_urls(
            http_client,
            discovery_urls=discovery_urls,
            query=query,
            limit=limit,
        )
        sitemap_seeds = self._discover_product_sitemap_seed_urls(http_client, query=query, limit=limit)
        search_seeds = self._discover_support_search_seed_urls(http_client, query=query, limit=limit)
        return _merge_seeds(search_seeds, html_seeds, sitemap_seeds, limit=limit)

    def _discover_support_search_seed_urls(
        self,
        http_client,
        query: Optional[str],
        limit: Optional[int],
    ) -> List[ProductSeed]:
        collected_at = utc_now_iso()
        terms = [query] if query else self.support_search_terms
        seeds: Dict[str, ProductSeed] = {}
        for term in terms:
            if not term:
                continue
            search_urls = [
                f"https://www.belkin.com/support-search/?search={quote(term, safe='')}",
                (
                    "https://www.belkin.com/on/demandware.store/"
                    f"Sites-BELKUS-Site/en_US/Search?text={quote(term, safe='')}&type=Download"
                ),
            ]
            for search_url in search_urls:
                try:
                    response = http_client.get(search_url)
                except Exception:
                    continue
                if response.status_code >= 400 or not response.text:
                    continue
                for seed in _belkin_support_search_seeds(
                    vendor=self.vendor,
                    plugin_name=self.name,
                    source_url=response.url,
                    html=response.text,
                    search_term=term,
                    collected_at=collected_at,
                ):
                    previous = seeds.get(seed.seed_url)
                    if previous is None or seed.confidence > previous.confidence:
                        seeds[seed.seed_url] = seed
                    if limit is not None and len(seeds) >= limit:
                        return list(seeds.values())[:limit]
        return list(seeds.values())

    def _discover_product_sitemap_seed_urls(
        self,
        http_client,
        query: Optional[str],
        limit: Optional[int],
    ) -> List[ProductSeed]:
        collected_at = utc_now_iso()
        sitemap_urls = ["https://www.belkin.com/sitemap-variant_products_us_001.xml"]
        seeds: Dict[str, ProductSeed] = {}
        for sitemap_url in sitemap_urls:
            try:
                response = http_client.get(sitemap_url)
            except Exception:
                continue
            if response.status_code >= 400:
                continue
            for product_url in re.findall(r"<loc>(.*?)</loc>", response.text or ""):
                decoded_url = unquote(product_url)
                context = decoded_url.casefold()
                if query and query.casefold() not in context:
                    continue
                if not any(term in context for term in self.product_sitemap_terms):
                    continue
                sku = _belkin_sku_from_product_url(product_url)
                if not sku:
                    continue
                seed_url = f"https://www.belkin.com/support-product/?sku={quote(sku, safe='-_.~')}"
                seeds[seed_url] = ProductSeed(
                    vendor=self.vendor,
                    plugin_name=self.name,
                    seed_url=seed_url,
                    source_url=response.url,
                    collected_at=collected_at,
                    product=_belkin_product_from_url(product_url) or sku,
                    model=sku,
                    confidence=0.82,
                    discovery_method="sitemap-product",
                    provenance={
                        "sitemap": response.url,
                        "product_url": product_url,
                        "terms": self.product_sitemap_terms,
                    },
                    raw_metadata={"product_url": product_url},
                )
                if limit is not None and len(seeds) >= limit:
                    return list(seeds.values())[:limit]
        return list(seeds.values())


def _records_from_firmware_article(
    *,
    vendor: str,
    plugin_name: str,
    source_url: str,
    html: str,
    collected_at: str,
    extractor: str,
    parent_seed_url: Optional[str] = None,
) -> List[FirmwareRecord]:
    soup = _safe_soup(html)
    page_product = _article_product(soup, source_url)
    records: List[FirmwareRecord] = []
    seen_downloads = set()
    for link in soup.find_all("a", href=True):
        download_url = urljoin(source_url, link.get("href", ""))
        if download_url in seen_downloads or not _firmware_article_link_candidate(download_url):
            continue
        context = _firmware_article_context(link)
        if not _is_vendor_firmware_asset(download_url, context):
            continue
        seen_downloads.add(download_url)
        product = _infer_article_product(page_product, context, download_url)
        records.append(
            FirmwareRecord(
                vendor=vendor,
                product=product,
                model=_model_token(product),
                firmware_version=_firmware_version_from_article(context, download_url) or "unknown",
                release_date=_normalize_date(context),
                download_url=download_url,
                file_size=_parse_file_size(context),
                collected_at=collected_at,
                source_url=source_url,
                plugin_name=plugin_name,
                provenance={
                    "extractor": extractor,
                    "parent_seed_url": parent_seed_url,
                },
                raw_metadata={
                    "context_text": _clean_text(context)[:1000],
                    "link_text": _clean_text(link.get_text(" ")),
                },
            )
        )
    return records


def _firmware_article_link_candidate(url: str) -> bool:
    path = unquote(urlparse(url).path).casefold()
    filename = path.rsplit("/", 1)[-1]
    if any(path.endswith(ext) for ext in FIRMWARE_EXTENSIONS):
        return True
    return "/firmware/" in path or "/support/dl/" in path or filename.startswith("fw_")


def _article_product(soup: BeautifulSoup, source_url: str) -> str:
    heading = soup.find("h1")
    title = soup.find("title")
    text = heading.get_text(" ", strip=True) if heading else title.get_text(" ", strip=True) if title else ""
    text = re.sub(r"\s*-\s*(?:Linksys|Belkin).*?$", "", text, flags=re.I)
    text = re.sub(r"\s+\bDownloads?\b.*$", "", text, flags=re.I)
    text = re.sub(r"\s+\b(?:Documents?|User Guides?|Official Support)\b.*$", "", text, flags=re.I)
    text = re.sub(r"\s+(?:and|,)\s*$", "", text, flags=re.I)
    return _clean_text(text) or _model_from_seed_url(source_url)


def _infer_article_product(page_product: str, context: str, download_url: str) -> str:
    page_model = _model_token(page_product)
    if page_model and page_model != "unknown" and any(char.isdigit() for char in page_model):
        return page_model
    model = _model_token(f"{context} {download_url}")
    if model and model != "unknown":
        return model
    return page_product or _model_from_seed_url(download_url)


def _firmware_article_context(link) -> str:
    parts = [link.get_text(" ", strip=True)]
    parent = link
    for _ in range(5):
        if parent.parent is None:
            break
        parent = parent.parent
        if getattr(parent, "name", None) in {"p", "li", "div", "section"}:
            text = parent.get_text(" ", strip=True)
            if text:
                parts.append(text)
            previous = parent.find_previous(["h1", "h2", "h3", "h4"])
            if previous:
                parts.append(previous.get_text(" ", strip=True))
            if len(" ".join(parts)) > 160:
                break
    return _clean_text(" ".join(parts))


def _is_vendor_firmware_asset(url: str, context: str) -> bool:
    lowered = f"{url} {context}".casefold()
    path = urlparse(url).path.casefold()
    if path.endswith((".pdf", ".txt")) or any(
        term in path for term in ("releasenote", "release_note", "release-notes", "license", "manual", "userguide")
    ):
        return False
    if "/firmware/" in path or path.rsplit("/", 1)[-1].startswith("fw_"):
        return True
    if path.endswith((".bin", ".img", ".chk", ".trx", ".bix", ".rmt", ".w", ".up")) and any(
        term in lowered for term in ("firmware", "download", "software")
    ):
        return True
    if is_firmware_download_url(url, context):
        return True
    return path.endswith(".up") and any(term in lowered for term in ("firmware", "download", "software"))


def _firmware_version_from_article(context: str, download_url: str) -> Optional[str]:
    for pattern in (
        r"\bVer\.?\s*[:\-]?\s*([A-Za-z0-9][A-Za-z0-9._()\-]{1,48})",
        r"\bFirmware\s*\(([^)]+)\)",
    ):
        match = re.search(pattern, context, re.I)
        if match:
            return match.group(1).strip(" .,:;")
    return _version_from_title(download_url) or _version_from_title(context)


def _belkin_download_article_urls(source_url: str, html: str) -> List[str]:
    soup = _safe_soup(html)
    urls: List[str] = []
    seen = set()
    for link in soup.find_all("a", href=True):
        text = _clean_text(f"{link.get('title', '')} {link.get_text(' ')}")
        href = urljoin(source_url, link.get("href", ""))
        if "support-article" not in href:
            continue
        if not re.search(r"\b(downloads?|firmware|software)\b", text, re.I):
            continue
        if href in seen:
            continue
        urls.append(href)
        seen.add(href)
    return urls


def _belkin_support_search_seeds(
    *,
    vendor: str,
    plugin_name: str,
    source_url: str,
    html: str,
    search_term: str,
    collected_at: str,
) -> List[ProductSeed]:
    soup = _safe_soup(html)
    seeds: Dict[str, ProductSeed] = {}

    for link in soup.select("a[href*='support-product/?sku=']"):
        href = urljoin(source_url, link.get("href", ""))
        model = _model_from_seed_url(href)
        if not model or model == "unknown":
            continue
        text = _clean_text(link.get_text(" "))
        seeds[href] = ProductSeed(
            vendor=vendor,
            plugin_name=plugin_name,
            seed_url=href,
            source_url=source_url,
            collected_at=collected_at,
            product=text or model,
            model=model,
            confidence=0.86,
            discovery_method="support-search-product",
            provenance={"search_term": search_term},
            raw_metadata={"link_text": text},
        )

    for block in soup.select(".support-articles__block, .search-result-block"):
        heading = block.select_one(".support-articles__block-heading, .support-articles__block-subheading")
        heading_text = _clean_text(heading.get_text(" ")) if heading else ""
        if not re.search(r"\b(downloads?|firmware|software)\b", heading_text, re.I):
            continue
        for link in block.select("a[href*='support-article']"):
            href = urljoin(source_url, link.get("href", ""))
            text = _clean_text(link.get_text(" "))
            if not text or href in seeds:
                continue
            product = _belkin_product_from_article_text(text) or _model_from_seed_url(href)
            seeds[href] = ProductSeed(
                vendor=vendor,
                plugin_name=plugin_name,
                seed_url=href,
                source_url=source_url,
                collected_at=collected_at,
                product=product,
                model=_model_token(product),
                confidence=0.95,
                discovery_method="support-search-download",
                provenance={"search_term": search_term, "result_heading": heading_text},
                raw_metadata={"link_text": text},
            )

    return sorted(seeds.values(), key=lambda seed: (-seed.confidence, seed.seed_url))


def _belkin_product_from_article_text(text: str) -> Optional[str]:
    product = re.sub(r"\s+\b(?:downloads?|firmware|software|documents?)\b.*$", "", text or "", flags=re.I)
    product = _clean_text(product)
    return product or None


def _belkin_sku_from_product_url(product_url: str) -> Optional[str]:
    match = re.search(r"/([^/?#]+)\.html(?:$|[?#])", product_url)
    return unquote(match.group(1)).strip() if match else None


def _belkin_product_from_url(product_url: str) -> Optional[str]:
    parts = [part for part in urlparse(product_url).path.split("/") if part]
    if len(parts) >= 2:
        return unquote(parts[-2]).replace("-", " ").strip()
    return None


def _buffalo_download_form(html: str) -> Dict[str, str]:
    soup = _safe_soup(html)
    form = soup.find("form", id="prod_vars_search")
    if form is None:
        return {}
    fields: Dict[str, str] = {}
    for node in form.find_all("input"):
        name = node.get("name")
        if not name:
            continue
        fields[name] = node.get("value") or ""
    params = fields.get("params", "")
    if "download" not in params.casefold() and "downloads-results" not in unquote(params).casefold():
        for value in re.findall(r'name=["\']params["\']\s+value=["\']([^"\']+)["\']', str(form), re.I):
            fields["params"] = value
            break
    return fields


def _buffalo_download_result_seeds(
    *,
    vendor: str,
    plugin_name: str,
    source_url: str,
    html: str,
    search_term: str,
    collected_at: str,
) -> List[ProductSeed]:
    soup = _safe_soup(html)
    seeds: Dict[str, ProductSeed] = {}
    for link in soup.find_all("a", href=True):
        href = urljoin(source_url, link.get("href", ""))
        if not re.search(r"buffaloamericas\.com/support/downloads/[^/?#]+", href, re.I):
            continue
        text = _clean_text(link.get_text(" "))
        slug = _model_from_seed_url(href)
        product = text or slug.replace("-", " ")
        seeds[href] = ProductSeed(
            vendor=vendor,
            plugin_name=plugin_name,
            seed_url=href,
            source_url=source_url,
            collected_at=collected_at,
            product=product,
            model=_specific_model_token(product) or product,
            confidence=0.9,
            discovery_method="support-search-download",
            provenance={"search_term": search_term},
            raw_metadata={"link_text": text},
        )
    return list(seeds.values())


def _edimax_search_result_seeds(
    *,
    vendor: str,
    plugin_name: str,
    source_url: str,
    html: str,
    search_term: str,
    collected_at: str,
) -> List[ProductSeed]:
    soup = _safe_soup(html)
    seeds: Dict[str, ProductSeed] = {}
    for link in soup.find_all("a", href=True):
        href = urljoin(source_url, link.get("href", ""))
        if not re.search(r"edimax\.com/.*/download/product/.+/$", href, re.I):
            continue
        text = _clean_text(link.get_text(" "))
        model = _model_from_seed_url(href)
        product = text or model.replace("-", " ").upper()
        seeds[href] = ProductSeed(
            vendor=vendor,
            plugin_name=plugin_name,
            seed_url=href,
            source_url=source_url,
            collected_at=collected_at,
            product=product,
            model=_specific_model_token(product) or model,
            confidence=0.88,
            discovery_method="support-search-product",
            provenance={"search_term": search_term},
            raw_metadata={"link_text": text},
        )
    return list(seeds.values())


def _edimax_download_ajax_url(html: str) -> Optional[str]:
    base = _regex_js_var(html, "action_download_list_url")
    level4 = _regex_js_var(html, "level4")
    if not base or not level4:
        return None
    return f"{unquote(base)}{quote(level4, safe='-_.~')}/{quote(level4, safe='-_.~')}/3/"


def _regex_js_var(html: str, name: str) -> Optional[str]:
    match = re.search(rf"var\s+{re.escape(name)}\s*=\s*['\"]([^'\"]*)['\"]", html or "", re.I)
    return _js_string(match.group(1)) if match else None


def _normalize_edimax_records(seed_url: str, records: List[FirmwareRecord]) -> List[FirmwareRecord]:
    model = _model_from_seed_url(seed_url).replace("_", "-").upper()
    normalized = []
    for record in records:
        if record.download_url.casefold().endswith(".pdf"):
            continue
        product = model if model and model != "UNKNOWN" else record.product
        version = _edimax_version_from_url(record.download_url) or record.firmware_version
        normalized.append(replace(record, product=product, model=product, firmware_version=version))
    return normalized


def _edimax_version_from_url(download_url: str) -> Optional[str]:
    filename = unquote(urlparse(download_url).path.rsplit("/", 1)[-1])
    matches = re.findall(r"[_-]v?(\d+(?:[._]\d+)+)", filename, re.I)
    return matches[-1].replace("_", ".") if matches else None


class TrendnetCollector(GenericFirmwareCollector):
    name = "trendnet"
    vendor = "TRENDnet"
    homepage = "https://www.trendnet.com/support"
    default_seed_urls = ["https://www.trendnet.com/support"]
    default_discovery_urls = [
        "https://www.trendnet.com/products",
        "https://www.trendnet.com/support",
    ]
    seed_url_patterns = [
        r"trendnet\.com/support/support-detail\.asp\?prod=[^&#]+",
    ]
    max_category_sources = 40

    def collect(
        self,
        http_client,
        seed_urls: Optional[List[str]] = None,
        limit: Optional[int] = None,
    ) -> CollectionBatch:
        collected_at = utc_now_iso()
        records: List[FirmwareRecord] = []
        sources: List[CollectionSource] = []

        for seed_url in seed_urls or self.default_seed_urls:
            try:
                response = http_client.get(seed_url)
            except Exception:
                continue
            sources.append(_source_from_response(self.name, self.vendor, response, collected_at))
            if response.status_code >= 400 or not response.text:
                continue
            page_records, manager_urls = self._records_from_support_page(
                source_url=response.url,
                html=response.text,
                collected_at=collected_at,
            )
            resolved_records: List[FirmwareRecord] = []
            for record, manager_url in zip(page_records, manager_urls):
                resolved_url, manager_source = self._resolve_download_manager_url(
                    http_client=http_client,
                    manager_url=manager_url,
                    collected_at=collected_at,
                    seed_url=seed_url,
                )
                if manager_source:
                    sources.append(manager_source)
                if resolved_url:
                    record = FirmwareRecord(
                        vendor=record.vendor,
                        product=record.product,
                        model=record.model,
                        firmware_version=record.firmware_version,
                        release_date=record.release_date,
                        download_url=resolved_url,
                        sha256=record.sha256,
                        file_size=record.file_size,
                        collected_at=record.collected_at,
                        source_url=record.source_url,
                        source_type=record.source_type,
                        plugin_name=record.plugin_name,
                        provenance={**record.provenance, "download_manager_url": manager_url},
                        raw_metadata=record.raw_metadata,
                    )
                resolved_records.append(record)
            records.extend(resolved_records)
            if limit is not None and len(records) >= limit:
                break

        return CollectionBatch(records=unique_records(records), sources=sources).limited(limit)

    def discover_seed_urls(
        self,
        http_client,
        discovery_urls: Optional[List[str]] = None,
        query: Optional[str] = None,
        limit: Optional[int] = None,
    ) -> List[ProductSeed]:
        collected_at = utc_now_iso()
        seeds: Dict[str, ProductSeed] = {}
        category_urls: List[str] = []
        seen_categories = set()

        for discovery_url in discovery_urls or self.default_discovery_urls:
            try:
                response = http_client.get(discovery_url)
            except Exception:
                continue
            if response.status_code >= 400 or not response.text:
                continue
            for category_url in _trendnet_category_urls(response.url, response.text):
                if category_url not in seen_categories:
                    category_urls.append(category_url)
                    seen_categories.add(category_url)
            for seed in _trendnet_support_seeds(
                vendor=self.vendor,
                plugin_name=self.name,
                source_url=response.url,
                html=response.text,
                collected_at=collected_at,
                query=query,
            ):
                seeds[seed.seed_url] = seed
                if limit is not None and len(seeds) >= limit:
                    return list(seeds.values())[:limit]

        if seeds and limit is not None:
            return sorted(seeds.values(), key=lambda seed: (-seed.confidence, seed.seed_url))[:limit]

        for category_url in category_urls[: self.max_category_sources]:
            try:
                response = http_client.get(category_url)
            except Exception:
                continue
            if response.status_code >= 400 or not response.text:
                continue
            for seed in _trendnet_support_seeds(
                vendor=self.vendor,
                plugin_name=self.name,
                source_url=response.url,
                html=response.text,
                collected_at=collected_at,
                query=query,
            ):
                seeds[seed.seed_url] = seed
                if limit is not None and len(seeds) >= limit:
                    return list(seeds.values())[:limit]

        return sorted(seeds.values(), key=lambda seed: (-seed.confidence, seed.seed_url))

    def _records_from_support_page(
        self,
        source_url: str,
        html: str,
        collected_at: str,
    ) -> tuple[List[FirmwareRecord], List[str]]:
        soup = _safe_soup(html)
        model = _trendnet_model_from_url(source_url)
        records: List[FirmwareRecord] = []
        manager_urls: List[str] = []
        for card in soup.select(".card"):
            heading = card.find(["h2", "h3"])
            heading_text = _clean_text(heading.get_text(" ")) if heading else ""
            card_text = _clean_text(card.get_text(" "))
            if not re.search(r"\bfirmware\b", f"{heading_text} {card_text}", re.I):
                continue
            manager_url = _trendnet_download_manager_url(source_url, card)
            if not manager_url:
                continue
            filename = _trendnet_filename(card_text)
            version = _trendnet_version(card_text, filename) or "unknown"
            release_date = _normalize_date(_trendnet_release_date_text(card_text) or card_text)
            records.append(
                FirmwareRecord(
                    vendor=self.vendor,
                    product=model,
                    model=model,
                    firmware_version=version,
                    release_date=release_date,
                    download_url=manager_url,
                    file_size=_parse_file_size(card_text),
                    collected_at=collected_at,
                    source_url=source_url,
                    plugin_name=self.name,
                    provenance={
                        "extractor": "trendnet-support-firmware-card",
                        "filename": filename,
                    },
                    raw_metadata={"card_text": card_text[:2000]},
                )
            )
            manager_urls.append(manager_url)
        return records, manager_urls

    def _resolve_download_manager_url(
        self,
        *,
        http_client,
        manager_url: str,
        collected_at: str,
        seed_url: str,
    ) -> tuple[Optional[str], Optional[CollectionSource]]:
        parsed = urlparse(manager_url)
        params = parse_qs(parsed.query)
        if params.get("Continue", [""])[0].casefold() != "yes":
            separator = "&" if parsed.query else "?"
            manager_url = f"{manager_url}{separator}Continue=yes"
        try:
            response = http_client.get(manager_url)
        except Exception:
            return None, None
        source = _source_from_response(
            self.name,
            self.vendor,
            response,
            collected_at,
            source_url=response.url,
            seed_url=seed_url,
            api="download_manager/inc_downloading.asp",
        )
        if response.status_code >= 400 or not response.text:
            return None, source
        direct_url = _trendnet_direct_download_url(response.url, response.text)
        return direct_url, source


def _trendnet_category_urls(source_url: str, html: str) -> List[str]:
    soup = _safe_soup(html)
    urls: List[str] = []
    seen = set()
    for link in soup.find_all("a", href=True):
        href = urljoin(source_url, link.get("href", ""))
        if "trendnet.com/products/category?cat=" not in href:
            continue
        if href in seen:
            continue
        urls.append(href)
        seen.add(href)
    return urls


def _trendnet_support_seeds(
    *,
    vendor: str,
    plugin_name: str,
    source_url: str,
    html: str,
    collected_at: str,
    query: Optional[str],
) -> List[ProductSeed]:
    soup = _safe_soup(html)
    seeds: Dict[str, ProductSeed] = {}
    for link in soup.find_all("a", href=True):
        href = urljoin(source_url, link.get("href", ""))
        parsed = urlparse(href)
        params = parse_qs(parsed.query)
        product_code = params.get("prod", [""])[0]
        if "trendnet.com/products/product-detail.asp" in href:
            seed_url = f"https://www.trendnet.com/support/support-detail.asp?prod={quote(product_code, safe='-_')}"
        elif "trendnet.com/support/support-detail.asp" in href:
            seed_url = href
        else:
            continue
        model = _trendnet_model_from_url(seed_url)
        text = _clean_text(link.get_text(" "))
        context = f"{model} {text} {seed_url}"
        if query and query.casefold() not in context.casefold():
            continue
        seeds[seed_url] = ProductSeed(
            vendor=vendor,
            plugin_name=plugin_name,
            seed_url=seed_url,
            source_url=source_url,
            collected_at=collected_at,
            product=text or model,
            model=model,
            confidence=0.84,
            discovery_method="product-category",
            provenance={"product_code": product_code},
            raw_metadata={"link_text": text, "href": href},
        )
    return sorted(seeds.values(), key=lambda seed: (-seed.confidence, seed.seed_url))


def _trendnet_model_from_url(source_url: str) -> str:
    params = parse_qs(urlparse(source_url).query)
    product_code = params.get("prod", [""])[0]
    if product_code:
        token = product_code.split("_", 1)[-1]
        return unquote(token).strip() or product_code
    return _model_from_seed_url(source_url)


def _trendnet_download_manager_url(source_url: str, card) -> Optional[str]:
    for link in card.find_all("a"):
        data_src = link.get("data-src")
        onclick = link.get("onclick") or link.get("onClick") or ""
        href = link.get("href") or ""
        for value in (data_src, href):
            if value and "inc_downloading.asp" in value:
                return urljoin(source_url, value)
        match = re.search(r"MM_openBrWindow2\('([^']*inc_downloading\.asp\?iFile=\d+)'", onclick)
        if match:
            return urljoin(source_url, match.group(1))
    return None


def _trendnet_direct_download_url(source_url: str, html: str) -> Optional[str]:
    match = re.search(r'URL=([^"\'>\s]+)', html, re.I)
    if match:
        return urljoin(source_url, match.group(1))
    soup = _safe_soup(html)
    for link in soup.find_all("a", href=True):
        href = urljoin(source_url, link.get("href", ""))
        if is_firmware_download_url(href, link.get_text(" ")):
            return href
    return None


def _trendnet_filename(card_text: str) -> Optional[str]:
    match = re.search(r"\bFilename:\s*([^\s]+)", card_text, re.I)
    return match.group(1).strip() if match else None


def _trendnet_version(card_text: str, filename: Optional[str]) -> Optional[str]:
    match = re.search(r"\bFirmware\s+Version:\s*([A-Za-z0-9._()\-]+)", card_text, re.I)
    if match:
        return match.group(1).strip()
    return _version_from_title(filename or card_text)


def _trendnet_release_date_text(card_text: str) -> Optional[str]:
    match = re.search(r"\bDate:\s*(\d{1,2}/\d{1,2}/\d{2,4})", card_text, re.I)
    if match:
        return match.group(1)
    match = re.search(r"\bRelease Date:\s*([0-9/ -]+)", card_text, re.I)
    return match.group(1).strip() if match else None


class TendaCollector(GenericFirmwareCollector):
    name = "tenda"
    vendor = "Tenda"
    homepage = "https://www.tendacn.com/products"
    default_seed_urls = ["https://www.tendacn.com/products"]
    default_discovery_urls = ["https://www.tendacn.com/products"]
    seed_url_patterns = [
        r"tendacn\.com/product/help/[^/?#]+",
    ]

    def collect(
        self,
        http_client,
        seed_urls: Optional[List[str]] = None,
        limit: Optional[int] = None,
    ) -> CollectionBatch:
        collected_at = utc_now_iso()
        records: List[FirmwareRecord] = []
        sources: List[CollectionSource] = []

        for seed_url in seed_urls or self.default_seed_urls:
            try:
                response = http_client.get(seed_url)
            except Exception:
                continue
            sources.append(_source_from_response(self.name, self.vendor, response, collected_at))
            if response.status_code >= 400 or not response.text:
                continue
            material_rows = _tenda_material_rows(response.url, response.text)
            for row in material_rows:
                material_url = row["material_url"]
                try:
                    material_response = http_client.get(material_url)
                except Exception:
                    continue
                sources.append(
                    _source_from_response(
                        self.name,
                        self.vendor,
                        material_response,
                        collected_at,
                        seed_url=seed_url,
                        extractor_parent="tenda-product-help",
                    )
                )
                if material_response.status_code >= 400 or not material_response.text:
                    continue
                direct_url = _tenda_direct_download_url(material_response.url, material_response.text)
                if not direct_url:
                    continue
                model = row.get("model") or _model_from_seed_url(response.url)
                title = row.get("title") or _tenda_title(material_response.text) or model
                records.append(
                    FirmwareRecord(
                        vendor=self.vendor,
                        product=_tenda_product_from_title(title, model),
                        model=model,
                        firmware_version=_tenda_version(title, direct_url) or "unknown",
                        release_date=_normalize_date(row.get("release_date") or material_response.text),
                        download_url=direct_url,
                        file_size=_parse_vendor_file_size(row.get("file_size") or ""),
                        collected_at=collected_at,
                        source_url=material_response.url,
                        plugin_name=self.name,
                        provenance={
                            "extractor": "tenda-product-help-material",
                            "product_help_url": response.url,
                            "material_url": material_url,
                        },
                        raw_metadata=row,
                    )
                )
                if limit is not None and len(records) >= limit:
                    break
            if limit is not None and len(records) >= limit:
                break

        return CollectionBatch(records=unique_records(records), sources=sources).limited(limit)

    def discover_seed_urls(
        self,
        http_client,
        discovery_urls: Optional[List[str]] = None,
        query: Optional[str] = None,
        limit: Optional[int] = None,
    ) -> List[ProductSeed]:
        collected_at = utc_now_iso()
        seeds: Dict[str, ProductSeed] = {}
        for discovery_url in discovery_urls or self.default_discovery_urls:
            try:
                response = http_client.get(discovery_url)
            except Exception:
                continue
            if response.status_code >= 400 or not response.text:
                continue
            for seed in _tenda_help_seeds(
                vendor=self.vendor,
                plugin_name=self.name,
                source_url=response.url,
                html=response.text,
                collected_at=collected_at,
                query=query,
            ):
                seeds[seed.seed_url] = seed
                if limit is not None and len(seeds) >= limit:
                    return list(seeds.values())[:limit]
        return sorted(seeds.values(), key=lambda seed: (-seed.confidence, seed.seed_url))


def _tenda_help_seeds(
    *,
    vendor: str,
    plugin_name: str,
    source_url: str,
    html: str,
    collected_at: str,
    query: Optional[str],
) -> List[ProductSeed]:
    soup = _safe_soup(html)
    seeds: Dict[str, ProductSeed] = {}
    for link in soup.find_all("a", href=True):
        href = urljoin(source_url, link.get("href", ""))
        parsed = urlparse(href)
        if parsed.netloc and "tendacn.com" not in parsed.netloc:
            continue
        seed_url = href if "/product/help/" in parsed.path else ""
        if not seed_url and re.fullmatch(r"/product/[^/]+", parsed.path):
            seed_url = urljoin(TENDA_BASE_URL, parsed.path.replace("/product/", "/product/help/", 1))
        if not seed_url:
            continue
        model = _model_from_seed_url(seed_url)
        text = _clean_text(link.get_text(" "))
        context = f"{model} {text} {seed_url}"
        if query and query.casefold() not in context.casefold():
            continue
        seeds[seed_url] = ProductSeed(
            vendor=vendor,
            plugin_name=plugin_name,
            seed_url=seed_url,
            source_url=source_url,
            collected_at=collected_at,
            product=text or model,
            model=model,
            confidence=0.88,
            discovery_method="product-help-link",
            provenance={"href": href},
            raw_metadata={"link_text": text},
        )
    return sorted(seeds.values(), key=lambda seed: (-seed.confidence, seed.seed_url))


def _tenda_material_rows(source_url: str, html: str) -> List[Dict[str, str]]:
    soup = _safe_soup(html)
    rows: List[Dict[str, str]] = []
    model = _model_from_seed_url(source_url)
    for row in soup.find_all("tr"):
        cells = row.find_all("td")
        if len(cells) < 4:
            continue
        title = _clean_text(cells[0].get_text(" "))
        if not re.search(r"\bfirmware\b", title, re.I):
            continue
        link = cells[0].find("a", href=True)
        if not link:
            continue
        material_url = urljoin(source_url, link.get("href", ""))
        rows.append(
            {
                "title": title,
                "file_size": _clean_text(cells[1].get_text(" ")),
                "release_date": _clean_text(cells[2].get_text(" ")),
                "material_url": material_url,
                "model": model,
            }
        )
    return rows


def _tenda_direct_download_url(source_url: str, html: str) -> Optional[str]:
    urls = re.findall(r"https://static\.tenda\.com\.cn/document/[^\"'<>\\\s]+", html)
    for url in urls:
        decoded = _js_string(url)
        if is_firmware_download_url(decoded, decoded) or decoded.casefold().endswith(FIRMWARE_EXTENSIONS):
            return decoded
    soup = _safe_soup(html)
    for link in soup.find_all("a", href=True):
        href = urljoin(source_url, link.get("href", ""))
        if is_firmware_download_url(href, link.get_text(" ")):
            return href
    return None


def _tenda_title(html: str) -> Optional[str]:
    soup = _safe_soup(html)
    title = soup.find("title")
    if not title:
        return None
    text = _clean_text(title.get_text(" "))
    return re.sub(r"\s*-\s*Tenda.*$", "", text, flags=re.I) or None


def _tenda_product_from_title(title: str, model: str) -> str:
    product = re.sub(r"\s+\bFirmware\b.*$", "", title or "", flags=re.I)
    return _clean_text(product) or model


def _tenda_version(title: str, download_url: str) -> Optional[str]:
    for value in (title, download_url):
        matches = re.findall(r"\bV(\d+(?:\.\d+){1,5}[A-Za-z0-9._-]*)", value or "", re.I)
        if matches:
            return matches[-1]
    return _version_from_title(title) or _version_from_title(download_url)


class TotolinkCollector(GenericFirmwareCollector):
    name = "totolink"
    vendor = "TOTOLINK"
    homepage = "https://www.totolink.net/home/index/menu_listtpl/listtpl/prod/id/26.html"
    default_seed_urls = ["https://www.totolink.net/home/index/menu_listtpl/listtpl/prod/id/26.html"]
    default_discovery_urls = ["https://www.totolink.net/home/index/menu_listtpl/listtpl/prod/id/26.html"]
    seed_url_patterns = [
        r"totolink\.net/home/menu/detail/menu_listtpl/download/id/\d+/ids/\d+\.html",
    ]
    max_category_sources = 60

    def collect(
        self,
        http_client,
        seed_urls: Optional[List[str]] = None,
        limit: Optional[int] = None,
    ) -> CollectionBatch:
        collected_at = utc_now_iso()
        records: List[FirmwareRecord] = []
        sources: List[CollectionSource] = []

        for seed_url in seed_urls or self.default_seed_urls:
            try:
                response = http_client.get(seed_url)
            except Exception:
                continue
            sources.append(_source_from_response(self.name, self.vendor, response, collected_at))
            if response.status_code >= 400 or not response.text:
                continue
            records.extend(
                _totolink_records_from_download_page(
                    vendor=self.vendor,
                    plugin_name=self.name,
                    source_url=response.url,
                    html=response.text,
                    collected_at=collected_at,
                )
            )
            if limit is not None and len(records) >= limit:
                break

        return CollectionBatch(records=unique_records(records), sources=sources).limited(limit)

    def discover_seed_urls(
        self,
        http_client,
        discovery_urls: Optional[List[str]] = None,
        query: Optional[str] = None,
        limit: Optional[int] = None,
    ) -> List[ProductSeed]:
        collected_at = utc_now_iso()
        seeds: Dict[str, ProductSeed] = {}
        category_urls: List[str] = []
        seen_categories = set()

        for discovery_url in discovery_urls or self.default_discovery_urls:
            try:
                response = http_client.get(discovery_url)
            except Exception:
                continue
            if response.status_code >= 400 or not response.text:
                continue
            for category_url in _totolink_category_urls(response.url, response.text):
                if category_url not in seen_categories:
                    category_urls.append(category_url)
                    seen_categories.add(category_url)
            for seed in _totolink_download_seeds(
                vendor=self.vendor,
                plugin_name=self.name,
                source_url=response.url,
                html=response.text,
                collected_at=collected_at,
                query=query,
            ):
                seeds[seed.seed_url] = seed
                if limit is not None and len(seeds) >= limit:
                    return list(seeds.values())[:limit]

        for category_url in category_urls[: self.max_category_sources]:
            try:
                response = http_client.get(category_url)
            except Exception:
                continue
            if response.status_code >= 400 or not response.text:
                continue
            for seed in _totolink_download_seeds(
                vendor=self.vendor,
                plugin_name=self.name,
                source_url=response.url,
                html=response.text,
                collected_at=collected_at,
                query=query,
            ):
                seeds[seed.seed_url] = seed
                if limit is not None and len(seeds) >= limit:
                    return list(seeds.values())[:limit]

        return sorted(seeds.values(), key=lambda seed: (-seed.confidence, seed.seed_url))


def _totolink_records_from_download_page(
    *,
    vendor: str,
    plugin_name: str,
    source_url: str,
    html: str,
    collected_at: str,
) -> List[FirmwareRecord]:
    soup = _safe_soup(html)
    page_product = _totolink_page_product(soup, source_url)
    records: List[FirmwareRecord] = []
    for row in soup.find_all("tr"):
        cells = row.find_all("td")
        if len(cells) < 5:
            continue
        name = _clean_text(cells[1].get_text(" "))
        if not re.search(r"(?<![A-Za-z0-9])firmware(?![A-Za-z0-9])", name, re.I):
            continue
        link = cells[-1].find("a", href=True)
        if not link:
            continue
        download_url = urljoin(source_url, link.get("href", ""))
        filename = link.get("download") or download_url.rsplit("/", 1)[-1]
        context = f"{name} {filename} {download_url}"
        if not is_firmware_download_url(download_url, context):
            continue
        version = _clean_text(cells[2].get_text(" ")) or _version_from_title(filename) or "unknown"
        release_date = _normalize_date(_clean_text(cells[3].get_text(" ")))
        product = _totolink_product_from_name(name) or page_product
        records.append(
            FirmwareRecord(
                vendor=vendor,
                product=product,
                model=product,
                firmware_version=version,
                release_date=release_date,
                download_url=download_url,
                collected_at=collected_at,
                source_url=source_url,
                plugin_name=plugin_name,
                provenance={
                    "extractor": "totolink-download-table",
                    "filename": filename,
                },
                raw_metadata={"row_text": _clean_text(row.get_text(" "))[:1000]},
            )
        )
    return records


def _totolink_category_urls(source_url: str, html: str) -> List[str]:
    soup = _safe_soup(html)
    urls: List[str] = []
    seen = set()
    for link in soup.find_all("a", href=True):
        href = urljoin(source_url, link.get("href", ""))
        if "totolink.net/home/menu/menu/menu_listtpl/prod/id/" not in href:
            continue
        if href in seen:
            continue
        urls.append(href)
        seen.add(href)
    return urls


def _totolink_download_seeds(
    *,
    vendor: str,
    plugin_name: str,
    source_url: str,
    html: str,
    collected_at: str,
    query: Optional[str],
) -> List[ProductSeed]:
    soup = _safe_soup(html)
    seeds: Dict[str, ProductSeed] = {}
    for link in soup.find_all("a", href=True):
        href = urljoin(source_url, link.get("href", ""))
        seed_url = _totolink_download_seed_url(href)
        if not seed_url:
            continue
        text = _clean_text(link.get_text(" "))
        product = text or _model_from_seed_url(seed_url)
        context = f"{product} {seed_url}"
        if query and query.casefold() not in context.casefold():
            continue
        seeds[seed_url] = ProductSeed(
            vendor=vendor,
            plugin_name=plugin_name,
            seed_url=seed_url,
            source_url=source_url,
            collected_at=collected_at,
            product=product,
            model=_model_token(product),
            confidence=0.83,
            discovery_method="product-download-tab",
            provenance={"href": href},
            raw_metadata={"link_text": text},
        )
    return sorted(seeds.values(), key=lambda seed: (-seed.confidence, seed.seed_url))


def _totolink_download_seed_url(href: str) -> Optional[str]:
    parsed = urlparse(href)
    if parsed.netloc and "totolink.net" not in parsed.netloc:
        return None
    if re.search(r"/home/menu/detail/menu_listtpl/download/id/\d+/ids/\d+\.html", parsed.path):
        return href
    match = re.search(r"/home/menu/detail/menu_listtpl/products/id/(\d+)/ids/\d+\.html", parsed.path)
    if match:
        return urljoin(TOTOLINK_BASE_URL, f"/home/menu/detail/menu_listtpl/download/id/{match.group(1)}/ids/36.html")
    match = re.search(r"/home/menu/newstpl/menu_newstpl/products/id/(\d+)\.html", parsed.path)
    if match:
        return urljoin(TOTOLINK_BASE_URL, f"/home/menu/detail/menu_listtpl/download/id/{match.group(1)}/ids/36.html")
    return None


def _totolink_page_product(soup: BeautifulSoup, source_url: str) -> str:
    for selector in ("h3", "h1", "title"):
        node = soup.find(selector)
        if node:
            text = _clean_text(node.get_text(" "))
            if text:
                text = re.sub(r"\s*[-|].*$", "", text).strip()
                return text
    return _model_from_seed_url(source_url)


def _totolink_product_from_name(name: str) -> Optional[str]:
    product = re.sub(r"[_\s-]*Firmware\b.*$", "", name or "", flags=re.I)
    product = _clean_text(product)
    return product or None


class GlinetCollector(GenericFirmwareCollector):
    name = "gl-inet"
    vendor = "GL.iNet"
    homepage = "https://dl.gl-inet.com/router"
    product_types = ["router", "IOT", "KVM"]
    default_seed_urls = [f"{GLINET_API_BASE_URL}/cloud-api/products?modelType=router"]
    default_discovery_urls = default_seed_urls
    seed_url_patterns = [
        r"firmware-api\.gl-inet\.com/cloud-api/model/info\?model=",
    ]

    def collect(
        self,
        http_client,
        seed_urls: Optional[List[str]] = None,
        limit: Optional[int] = None,
    ) -> CollectionBatch:
        collected_at = utc_now_iso()
        catalog, sources = _glinet_product_catalog(self, http_client, collected_at)
        if seed_urls is None or seed_urls == self.default_seed_urls:
            seed_urls = [_glinet_model_info_url(model) for model in sorted(catalog)]
        records: List[FirmwareRecord] = []
        for seed_url in seed_urls:
            try:
                response = http_client.get(seed_url)
            except Exception:
                continue
            sources.append(
                _source_from_response(
                    self.name,
                    self.vendor,
                    response,
                    collected_at,
                    extractor="glinet-model-info-api",
                )
            )
            payload = _json_response(response)
            if response.status_code >= 400 or not isinstance(payload, dict):
                continue
            records.extend(_glinet_records_from_model_info(self, response.url, payload, collected_at, catalog))
            if limit is not None and len(records) >= limit:
                break
        return CollectionBatch(records=unique_records(records), sources=sources).limited(limit)

    def discover_seed_urls(
        self,
        http_client,
        discovery_urls: Optional[List[str]] = None,
        query: Optional[str] = None,
        limit: Optional[int] = None,
    ) -> List[ProductSeed]:
        del discovery_urls
        collected_at = utc_now_iso()
        catalog, _sources = _glinet_product_catalog(self, http_client, collected_at)
        seeds: List[ProductSeed] = []
        for model, metadata in sorted(catalog.items()):
            product = metadata.get("name") or model.upper()
            context = f"{model} {product} {metadata.get('model_type', '')}"
            if query and query.casefold() not in context.casefold():
                continue
            seeds.append(
                ProductSeed(
                    vendor=self.vendor,
                    plugin_name=self.name,
                    seed_url=_glinet_model_info_url(model),
                    source_url=f"{GLINET_API_BASE_URL}/cloud-api/products?modelType={metadata.get('model_type', 'router')}",
                    collected_at=collected_at,
                    product=product,
                    model=model,
                    confidence=0.96,
                    discovery_method="glinet-products-api",
                    provenance={"model_type": metadata.get("model_type")},
                    raw_metadata=metadata,
                )
            )
        return seeds[:limit] if limit is not None else seeds


def _glinet_product_catalog(collector: GlinetCollector, http_client, collected_at: str) -> tuple[Dict[str, Dict[str, Any]], List[CollectionSource]]:
    catalog: Dict[str, Dict[str, Any]] = {}
    sources: List[CollectionSource] = []
    for model_type in collector.product_types:
        url = f"{GLINET_API_BASE_URL}/cloud-api/products?modelType={quote(model_type, safe='')}"
        try:
            response = http_client.get(url)
        except Exception:
            continue
        sources.append(
            _source_from_response(
                collector.name,
                collector.vendor,
                response,
                collected_at,
                extractor="glinet-products-api",
                model_type=model_type,
            )
        )
        payload = _json_response(response)
        if response.status_code >= 400 or not isinstance(payload, dict):
            continue
        for row in payload.get("info") or []:
            if not isinstance(row, dict) or not row.get("code"):
                continue
            model = str(row.get("code")).strip()
            catalog[model] = {
                "model": model,
                "name": _clean_text(str(row.get("name") or model.upper())),
                "model_type": model_type,
                "raw": row,
            }
    return catalog, sources


def _glinet_model_info_url(model: str) -> str:
    return f"{GLINET_API_BASE_URL}/cloud-api/model/info?model={quote(model, safe='')}"


def _glinet_records_from_model_info(
    collector: GlinetCollector,
    source_url: str,
    payload: Dict[str, Any],
    collected_at: str,
    catalog: Dict[str, Dict[str, Any]],
) -> List[FirmwareRecord]:
    records: List[FirmwareRecord] = []
    for release in payload.get("info") or []:
        if not isinstance(release, dict):
            continue
        model = _clean_text(str(release.get("model") or _glinet_model_from_url(source_url) or "unknown"))
        product = _clean_text(str(catalog.get(model, {}).get("name") or model.upper()))
        version = _clean_text(str(release.get("version") or "unknown"))
        release_date = _glinet_release_date(release.get("release_time"))
        for download in release.get("download") or []:
            if not isinstance(download, dict) or not download.get("link"):
                continue
            download_url = str(download.get("link")).strip()
            if not download_url.startswith(("http://", "https://")):
                continue
            records.append(
                FirmwareRecord(
                    vendor=collector.vendor,
                    product=product,
                    model=model,
                    firmware_version=version,
                    release_date=release_date or _glinet_release_date(download.get("compileTime")),
                    download_url=download_url,
                    sha256=str(download.get("sha256")).lower() if download.get("sha256") else None,
                    file_size=_int_or_none(download.get("size")),
                    collected_at=collected_at,
                    source_url=source_url,
                    source_type="vendor_api",
                    plugin_name=collector.name,
                    provenance={
                        "extractor": "glinet-model-info-api",
                        "stage": release.get("stage"),
                        "download_name": download.get("name"),
                        "date_source": "release_time" if release_date else "compileTime",
                    },
                    raw_metadata={
                        "model": release.get("model"),
                        "version": release.get("version"),
                        "stage": release.get("stage"),
                        "release_time": release.get("release_time"),
                        "download": {key: download.get(key) for key in ("name", "size", "sha256", "compileTime")},
                    },
                )
            )
    return records


def _glinet_model_from_url(url: str) -> Optional[str]:
    values = parse_qs(urlparse(url).query).get("model")
    return values[0] if values else None


def _glinet_release_date(value: Any) -> Optional[str]:
    if value in (None, ""):
        return None
    text = str(value)
    normalized = _normalize_date(text)
    if normalized:
        return normalized
    match = re.search(r"\b(20\d{2}|19\d{2})-(\d{1,2})-(\d{1,2})", text)
    if match:
        year, month, day = match.groups()
        return f"{int(year):04d}-{int(month):02d}-{int(day):02d}"
    return None


class MercusysCollector(GenericFirmwareCollector):
    name = "mercusys"
    vendor = "Mercusys"
    homepage = "https://www.mercusys.com/en/support/"
    default_seed_urls = ["https://www.mercusys.com/en/support/"]
    default_discovery_urls = [
        "https://www.mercusys.com/en/sitemap.xml",
        "https://www.mercusys.com/en/support/",
    ]
    seed_url_patterns = [
        r"mercusys\.com/.*/download/[^/?#]+/?$",
        r"mercusys\.com/.*/download/[^/?#]+/v\d+/?",
    ]

    def discover_seed_urls(
        self,
        http_client,
        discovery_urls: Optional[List[str]] = None,
        query: Optional[str] = None,
        limit: Optional[int] = None,
    ) -> List[ProductSeed]:
        seeds = super().discover_seed_urls(
            http_client,
            discovery_urls=discovery_urls,
            query=query,
            limit=limit,
        )
        normalized = []
        for seed in seeds:
            model = _model_label_from_slug(urlparse(seed.seed_url).path.rstrip("/").rsplit("/", 1)[-1])
            normalized.append(replace(seed, product=model, model=model))
        return normalized


class PlanetCollector(GenericFirmwareCollector):
    name = "planet"
    vendor = "PLANET"
    structured_extractor = "planet-support-download-page"
    search_terms = ["gs-", "xgs-", "fgs", "igs", "wgs", "vip", "ica", "nvr", "ipx"]
    homepage = "https://www.planet.com.tw/en/support/downloads"
    default_seed_urls = [
        "https://www.planet.com.tw/en/support/downloads?keyword=gs-&method=keyword&view=5",
    ]
    default_discovery_urls = default_seed_urls
    seed_url_patterns = [
        r"planet\.com\.tw/.*/support/downloads\?.*view=5",
    ]

    def collect(
        self,
        http_client,
        seed_urls: Optional[List[str]] = None,
        limit: Optional[int] = None,
    ) -> CollectionBatch:
        collected_at = utc_now_iso()
        records: List[FirmwareRecord] = []
        sources: List[CollectionSource] = []
        for seed_url in seed_urls or self.default_seed_urls:
            try:
                response = http_client.get(seed_url)
            except Exception:
                continue
            sources.append(_source_from_response(self.name, self.vendor, response, collected_at, extractor=self.structured_extractor))
            if response.status_code >= 400 or not response.text:
                continue
            records.extend(
                _records_from_structured_download_source(
                    vendor=self.vendor,
                    plugin_name=self.name,
                    source_url=response.url,
                    html=response.text,
                    collected_at=collected_at,
                    extractor=self.structured_extractor,
                )
            )
            if limit is not None and len(records) >= limit:
                break
        return CollectionBatch(records=unique_records(records), sources=sources).limited(limit)

    def discover_seed_urls(
        self,
        http_client,
        discovery_urls: Optional[List[str]] = None,
        query: Optional[str] = None,
        limit: Optional[int] = None,
    ) -> List[ProductSeed]:
        if discovery_urls:
            urls = discovery_urls
        else:
            terms = [query] if query else self.search_terms
            urls = [
                f"https://www.planet.com.tw/en/support/downloads?keyword={quote(term, safe='-')}&method=keyword&view=5"
                for term in terms
                if term
            ]
        generic_seeds = GenericFirmwareCollector.discover_seed_urls(
            self,
            http_client,
            discovery_urls=urls,
            query=None,
            limit=limit,
        )
        collected_at = utc_now_iso()
        seeds: Dict[str, ProductSeed] = {seed.seed_url: seed for seed in generic_seeds}
        for discovery_url in urls:
            try:
                response = http_client.get(discovery_url)
            except Exception:
                continue
            if response.status_code >= 400 or not response.text:
                continue
            page_records = _records_from_structured_download_source(
                vendor=self.vendor,
                plugin_name=self.name,
                source_url=response.url,
                html=response.text,
                collected_at=collected_at,
                extractor=self.structured_extractor,
            )
            if page_records:
                seeds[response.url] = ProductSeed(
                    vendor=self.vendor,
                    plugin_name=self.name,
                    seed_url=response.url,
                    source_url=response.url,
                    collected_at=collected_at,
                    product=_model_from_seed_url(response.url),
                    model=_model_from_seed_url(response.url),
                    confidence=0.9,
                    discovery_method="planet-support-query-page",
                    provenance={"records_seen": len(page_records)},
                    raw_metadata={"sample_download_urls": [record.download_url for record in page_records[:5]]},
                )
            if limit is not None and len(seeds) >= limit:
                break
        result = sorted(seeds.values(), key=lambda seed: (-seed.confidence, seed.seed_url))
        return result[:limit] if limit is not None else result


class CudyCollector(GenericFirmwareCollector):
    name = "cudy"
    vendor = "Cudy"
    homepage = "https://www.cudy.com/en-us/pages/download-center"
    default_seed_urls = ["https://www.cudy.com/en-us/pages/download-center/search"]
    default_discovery_urls = default_seed_urls
    seed_url_patterns = [
        r"cudy\.com/.*/pages/download-center/[a-z0-9-]+",
    ]

    def collect(
        self,
        http_client,
        seed_urls: Optional[List[str]] = None,
        limit: Optional[int] = None,
    ) -> CollectionBatch:
        collected_at = utc_now_iso()
        if seed_urls is None or seed_urls == self.default_seed_urls:
            seeds = self.discover_seed_urls(http_client, limit=limit or 50)
            seed_urls = [seed.seed_url for seed in seeds] or self.default_seed_urls
        records: List[FirmwareRecord] = []
        sources: List[CollectionSource] = []
        for seed_url in seed_urls:
            try:
                response = http_client.get(seed_url)
            except Exception:
                continue
            sources.append(_source_from_response(self.name, self.vendor, response, collected_at, extractor="cudy-download-page"))
            if response.status_code >= 400 or not response.text:
                continue
            records.extend(_cudy_records_from_html(self, response.url, response.text, collected_at))
            if limit is not None and len(records) >= limit:
                break
        return CollectionBatch(records=unique_records(records), sources=sources).limited(limit)

    def discover_seed_urls(
        self,
        http_client,
        discovery_urls: Optional[List[str]] = None,
        query: Optional[str] = None,
        limit: Optional[int] = None,
    ) -> List[ProductSeed]:
        collected_at = utc_now_iso()
        seeds: Dict[str, ProductSeed] = {}
        for discovery_url in discovery_urls or self.default_discovery_urls:
            try:
                response = http_client.get(discovery_url)
            except Exception:
                continue
            if response.status_code >= 400 or not response.text:
                continue
            for handle in _cudy_download_handles(response.text):
                product = _model_label_from_slug(handle)
                context = f"{product} {handle}"
                if query and query.casefold() not in context.casefold():
                    continue
                seed_url = f"https://www.cudy.com/en-us/pages/download-center/{handle}"
                seeds[seed_url] = ProductSeed(
                    vendor=self.vendor,
                    plugin_name=self.name,
                    seed_url=seed_url,
                    source_url=response.url,
                    collected_at=collected_at,
                    product=product,
                    model=product,
                    confidence=0.86,
                    discovery_method="cudy-download-center-handle",
                    provenance={"handle": handle},
                    raw_metadata={"handle": handle},
                )
                if limit is not None and len(seeds) >= limit:
                    return list(seeds.values())[:limit]
        return sorted(seeds.values(), key=lambda seed: (-seed.confidence, seed.seed_url))


def _cudy_download_handles(html: str) -> List[str]:
    handles = set(re.findall(r'"handle"\s*:\s*"([a-z0-9][a-z0-9-]+-\d+-\d+)"', html or "", re.I))
    handles.update(re.findall(r"/pages/download-center/([a-z0-9][a-z0-9-]+-\d+-\d+)", html or "", re.I))
    return sorted(handles)


def _cudy_records_from_html(
    collector: CudyCollector,
    source_url: str,
    html: str,
    collected_at: str,
) -> List[FirmwareRecord]:
    soup = _safe_soup(html)
    product = _cudy_page_product(soup, source_url)
    records: List[FirmwareRecord] = []
    firmware_section = soup.find(id="firmware-files") or soup
    for row in firmware_section.select(".dl-row-wrapper"):
        link = row.find("a", href=True)
        if not link:
            continue
        download_url = _absolute_url(link.get("href", ""), source_url)
        context = _clean_text(row.get_text(" "))
        filename = unquote(urlparse(download_url or "").path.rsplit("/", 1)[-1])
        if not download_url or not is_firmware_download_url(download_url, f"firmware {filename}"):
            continue
        cells = row.select(".dl-row")
        version = _clean_text(cells[0].select_one(".main").get_text(" ")) if cells and cells[0].select_one(".main") else ""
        release_date_text = _clean_text(cells[0].select_one(".secondary").get_text(" ")) if cells and cells[0].select_one(".secondary") else ""
        records.append(
            FirmwareRecord(
                vendor=collector.vendor,
                product=product,
                model=product,
                firmware_version=version or _version_from_title(filename) or "unknown",
                release_date=_normalize_vendor_date(release_date_text) or _date_from_filename(filename),
                download_url=download_url,
                file_size=_parse_vendor_file_size(context),
                collected_at=collected_at,
                source_url=source_url,
                plugin_name=collector.name,
                provenance={
                    "extractor": "cudy-download-page",
                    "date_source": "page_row" if _normalize_vendor_date(release_date_text) else "filename",
                    "filename": filename,
                },
                raw_metadata={"row_text": context[:1000]},
            )
        )
    return records


def _cudy_page_product(soup: BeautifulSoup, source_url: str) -> str:
    node = soup.select_one("#current-model-version-name")
    if node and _clean_text(node.get_text(" ")):
        return _clean_text(node.get_text(" "))
    title = soup.find("title")
    if title:
        text = _clean_text(title.get_text(" "))
        match = re.search(r"Downloads for\s+(.+?)(?:\s+[–-]\s+Cudy|$)", text, re.I)
        if match:
            return _clean_text(match.group(1))
    handle = urlparse(source_url).path.rstrip("/").rsplit("/", 1)[-1]
    return _model_label_from_slug(handle)


class HikvisionCollector(GenericFirmwareCollector):
    name = "hikvision"
    vendor = "Hikvision"
    homepage = "https://www.hikvision.com/en/support/download/firmware/"
    default_seed_urls = ["https://www.hikvision.com/en/support/download/firmware/"]
    default_discovery_urls = default_seed_urls
    seed_url_patterns = [
        r"hikvision\.com/.*/support/download/firmware",
    ]

    def collect(
        self,
        http_client,
        seed_urls: Optional[List[str]] = None,
        limit: Optional[int] = None,
    ) -> CollectionBatch:
        collected_at = utc_now_iso()
        records: List[FirmwareRecord] = []
        sources: List[CollectionSource] = []
        for seed_url in seed_urls or self.default_seed_urls:
            try:
                response = http_client.get(seed_url)
            except Exception:
                continue
            sources.append(_source_from_response(self.name, self.vendor, response, collected_at, extractor="hikvision-firmware-url-scan"))
            if response.status_code >= 400 or not response.text:
                continue
            records.extend(_hikvision_records_from_html(self, response.url, response.text, collected_at))
            if limit is not None and len(records) >= limit:
                break
        return CollectionBatch(records=unique_records(records), sources=sources).limited(limit)


def _hikvision_records_from_html(
    collector: HikvisionCollector,
    source_url: str,
    html: str,
    collected_at: str,
) -> List[FirmwareRecord]:
    records: List[FirmwareRecord] = []
    seen = set()
    url_re = re.compile(r"https://assets\.hikvision\.com/prd/[^\"'<>\\\s]+?Firmware__[^\"'<>\\\s]+?\.zip", re.I)
    for match in url_re.finditer(html or ""):
        download_url = _js_string(match.group(0)).rstrip("),.;")
        if download_url in seen:
            continue
        seen.add(download_url)
        context = _clean_text(_safe_soup(_js_string(html[max(0, match.start() - 1000) : min(len(html), match.end() + 1000)])).get_text(" "))
        filename = unquote(urlparse(download_url).path.rsplit("/", 1)[-1])
        version = _hikvision_version(filename) or _version_from_title(context) or "unknown"
        model = _hikvision_model(context) or _hikvision_package_id(filename) or "Hikvision firmware"
        records.append(
            FirmwareRecord(
                vendor=collector.vendor,
                product=model,
                model=model,
                firmware_version=version,
                release_date=_date_from_hikvision_filename(filename) or _date_from_hikvision_path(download_url),
                download_url=download_url,
                collected_at=collected_at,
                source_url=source_url,
                plugin_name=collector.name,
                provenance={
                    "extractor": "hikvision-firmware-url-scan",
                    "filename": filename,
                    "model_inference": "context" if _hikvision_model(context) else "package_id",
                    "date_source": "filename_version_date" if _date_from_hikvision_filename(filename) else "path_month",
                },
                raw_metadata={"context_text": context[:1000]},
            )
        )
    return records


def _hikvision_version(filename: str) -> Optional[str]:
    match = re.search(r"Firmware__V?([0-9][A-Za-z0-9.]*?)(?:_\d{6}|_S\d+|\.zip)", filename, re.I)
    return match.group(1).strip("_-") if match else None


def _hikvision_model(context: str) -> Optional[str]:
    match = re.search(r"\b(DS-[A-Z0-9][A-Z0-9/\-]+|iDS-[A-Z0-9][A-Z0-9/\-]+|AE-[A-Z0-9][A-Z0-9/\-]+)\b", context, re.I)
    return match.group(1).strip() if match else None


def _hikvision_package_id(filename: str) -> Optional[str]:
    match = re.search(r"_(S\d+)\.zip$", filename, re.I)
    return match.group(1) if match else None


def _date_from_hikvision_filename(filename: str) -> Optional[str]:
    match = re.search(r"_(\d{2})(\d{2})(\d{2})(?:_|\.|$)", filename)
    if not match:
        return None
    year, month, day = match.groups()
    return _date_from_yy_mm_dd(year, month, day)


def _date_from_hikvision_path(download_url: str) -> Optional[str]:
    match = re.search(r"/files/(20\d{2})(\d{2})/", download_url)
    if not match:
        return None
    year, month = match.groups()
    return f"{int(year):04d}-{int(month):02d}-01"


def _date_from_filename(filename: str) -> Optional[str]:
    match = re.search(r"[-_](20\d{2})(\d{2})(\d{2})(?:[-_]|$)", filename)
    if match:
        year, month, day = match.groups()
        return f"{int(year):04d}-{int(month):02d}-{int(day):02d}"
    return None


def _date_from_yy_mm_dd(year: str, month: str, day: str) -> Optional[str]:
    full_year = 1900 + int(year) if int(year) >= 80 else 2000 + int(year)
    try:
        return f"{full_year:04d}-{int(month):02d}-{int(day):02d}"
    except ValueError:
        return None


def _normalize_vendor_date(value: str) -> Optional[str]:
    normalized = _normalize_date(value)
    if normalized:
        return normalized
    match = re.search(r"\b(\d{1,2})[- ]([A-Za-z]{3,9})[- ]((?:19|20)\d{2})\b", value or "")
    if not match:
        return None
    day, month_name, year = match.groups()
    months = {
        "jan": 1,
        "january": 1,
        "feb": 2,
        "february": 2,
        "mar": 3,
        "march": 3,
        "apr": 4,
        "april": 4,
        "may": 5,
        "jun": 6,
        "june": 6,
        "jul": 7,
        "july": 7,
        "aug": 8,
        "august": 8,
        "sep": 9,
        "sept": 9,
        "september": 9,
        "oct": 10,
        "october": 10,
        "nov": 11,
        "november": 11,
        "dec": 12,
        "december": 12,
    }
    month = months.get(month_name.casefold())
    if not month:
        return None
    return f"{int(year):04d}-{month:02d}-{int(day):02d}"


def _int_or_none(value: Any) -> Optional[int]:
    if isinstance(value, bool) or value in (None, ""):
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


class UbiquitiCollector(GenericFirmwareCollector):
    name = "ubiquiti"
    vendor = "Ubiquiti"
    structured_extractor = "ubiquiti-download-json"
    downloads_endpoint = "https://download.svc.ui.com/v1/downloads?page={page}"
    products_endpoint = "https://download.svc.ui.com/v1/products"
    max_api_pages = 10
    homepage = "https://ui.com/download"
    default_seed_urls = [
        "https://ui.com/download/releases/firmware",
        "https://ui.com/download",
    ]
    default_discovery_urls = [
        "https://ui.com/download/releases/firmware",
        "https://ui.com/download",
        "https://dl.ui.com/",
    ]
    seed_url_patterns = [
        r"ui\.com/download/releases/firmware",
        r"ui\.com/download/software/[^/?#]+",
        r"dl\.ui\.com/.+(?:\.bin|\.fw|\.image)(?:$|\?)",
    ]

    def collect(
        self,
        http_client,
        seed_urls: Optional[List[str]] = None,
        limit: Optional[int] = None,
    ) -> CollectionBatch:
        api_batch = self._collect_downloads_api(http_client, limit=limit)
        if api_batch.records:
            return api_batch
        return _collect_structured_download_pages(
            collector=self,
            http_client=http_client,
            seed_urls=seed_urls,
            limit=limit,
            extractor=self.structured_extractor,
        )

    def discover_seed_urls(
        self,
        http_client,
        discovery_urls: Optional[List[str]] = None,
        query: Optional[str] = None,
        limit: Optional[int] = None,
    ) -> List[ProductSeed]:
        api_seeds = self._discover_download_api_seeds(http_client, query=query, limit=limit)
        if api_seeds and not discovery_urls:
            return _merge_seeds(api_seeds, limit=limit)
        structured = _discover_structured_download_seeds(
            collector=self,
            http_client=http_client,
            discovery_urls=discovery_urls,
            query=query,
            limit=limit,
            extractor=self.structured_extractor,
        )
        return _merge_seeds(api_seeds, structured, limit=limit)

    def _collect_downloads_api(self, http_client, limit: Optional[int]) -> CollectionBatch:
        collected_at = utc_now_iso()
        records: List[FirmwareRecord] = []
        sources: List[CollectionSource] = []
        for page in range(1, self.max_api_pages + 1):
            url = self.downloads_endpoint.format(page=page)
            try:
                response = http_client.get(url)
            except Exception:
                break
            sources.append(
                _source_from_response(
                    self.name,
                    self.vendor,
                    response,
                    collected_at,
                    extractor="ubiquiti-download-service-api",
                    page=page,
                )
            )
            data = _json_response(response)
            if not isinstance(data, dict):
                break
            rows = data.get("downloads") or []
            if not rows:
                break
            for row in rows:
                if not isinstance(row, dict):
                    continue
                category = row.get("category") or {}
                category_name = category.get("name") if isinstance(category, dict) else ""
                if str(category_name or "").casefold() != "firmware":
                    continue
                download_url = row.get("file_path") or row.get("file_url")
                if not download_url:
                    continue
                context = _clean_text(f"firmware {row.get('name', '')} {row.get('version', '')} {download_url}")
                if not is_firmware_download_url(download_url, context):
                    continue
                product, model = _ubiquiti_product_model(row)
                records.append(
                    FirmwareRecord(
                        vendor=self.vendor,
                        product=product,
                        model=model,
                        firmware_version=_clean_candidate_version(str(row.get("version") or "unknown"), model),
                        release_date=_normalize_date(row.get("date_published") or ""),
                        download_url=download_url,
                        file_size=_parse_vendor_file_size(str(row.get("size") or row.get("mib") or "")),
                        collected_at=collected_at,
                        source_url=response.url,
                        source_type="vendor_api",
                        plugin_name=self.name,
                        provenance={
                            "extractor": "ubiquiti-download-service-api",
                            "api": "download.svc.ui.com/v1/downloads",
                            "release_notes_url": row.get("release_notes_url") or row.get("changelog"),
                            "category": category_name,
                        },
                        raw_metadata=_compact_json_metadata(row),
                    )
                )
                if limit is not None and len(records) >= limit:
                    return CollectionBatch(records=unique_records(records), sources=sources).limited(limit)
            pagination = data.get("pagination") or {}
            total_pages = pagination.get("totalPages") if isinstance(pagination, dict) else None
            if total_pages and page >= int(total_pages):
                break
        return CollectionBatch(records=unique_records(records), sources=sources).limited(limit)

    def _discover_download_api_seeds(self, http_client, query: Optional[str], limit: Optional[int]) -> List[ProductSeed]:
        collected_at = utc_now_iso()
        seeds: Dict[str, ProductSeed] = {
            self.default_seed_urls[0]: ProductSeed(
                vendor=self.vendor,
                plugin_name=self.name,
                seed_url=self.default_seed_urls[0],
                source_url=self.downloads_endpoint.format(page=1),
                collected_at=collected_at,
                product="Firmware releases",
                model="firmware",
                confidence=0.94,
                discovery_method="api",
                provenance={"api": "download.svc.ui.com/v1/downloads"},
            )
        }
        try:
            response = http_client.get(self.products_endpoint)
        except Exception:
            return list(seeds.values())[:limit] if limit is not None else list(seeds.values())
        data = _json_response(response)
        rows = data.get("products") if isinstance(data, dict) else []
        if isinstance(rows, list):
            for row in rows:
                if not isinstance(row, dict):
                    continue
                name = str(row.get("name") or row.get("title") or "").strip()
                slug = str(row.get("slug") or "").strip()
                context = f"{name} {slug} {row.get('metadata', '')}"
                if not slug or (query and query.casefold() not in context.casefold()):
                    continue
                seed_url = f"https://ui.com/download/software/{quote(slug, safe='-_.~')}"
                seeds[seed_url] = ProductSeed(
                    vendor=self.vendor,
                    plugin_name=self.name,
                    seed_url=seed_url,
                    source_url=response.url,
                    collected_at=collected_at,
                    product=row.get("title") or name,
                    model=name,
                    confidence=0.88,
                    discovery_method="api",
                    provenance={"api": "download.svc.ui.com/v1/products"},
                    raw_metadata=_compact_json_metadata(row),
                )
                if limit is not None and len(seeds) >= limit:
                    break
        result = sorted(seeds.values(), key=lambda seed: (-seed.confidence, seed.seed_url))
        return result[:limit] if limit is not None else result


class MikrotikCollector(GenericFirmwareCollector):
    name = "mikrotik"
    vendor = "MikroTik"
    structured_extractor = "mikrotik-download-json"
    changelog_url = "https://mikrotik.com/download/changelogs"
    routeros_architectures = ["arm", "arm64", "mipsbe", "mmips", "tile", "ppc", "x86"]
    homepage = "https://mikrotik.com/download"
    default_seed_urls = [
        "https://mikrotik.com/download",
        "https://mikrotik.com/download/archive",
    ]
    default_discovery_urls = [
        "https://mikrotik.com/download",
        "https://mikrotik.com/download/archive",
        "https://download.mikrotik.com/routeros/",
    ]
    seed_url_patterns = [
        r"mikrotik\.com/download(?:/archive)?(?:$|\?)",
        r"download\.mikrotik\.com/routeros/",
    ]

    def collect(
        self,
        http_client,
        seed_urls: Optional[List[str]] = None,
        limit: Optional[int] = None,
    ) -> CollectionBatch:
        batch = _collect_structured_download_pages(
            collector=self,
            http_client=http_client,
            seed_urls=seed_urls,
            limit=limit,
            extractor=self.structured_extractor,
        )
        if batch.records:
            return batch
        api_batch = self._collect_routeros_packages(http_client, limit=limit)
        return CollectionBatch(
            records=unique_records([*batch.records, *api_batch.records]),
            sources=[*batch.sources, *api_batch.sources],
        ).limited(limit)

    def discover_seed_urls(
        self,
        http_client,
        discovery_urls: Optional[List[str]] = None,
        query: Optional[str] = None,
        limit: Optional[int] = None,
    ) -> List[ProductSeed]:
        return _discover_structured_download_seeds(
            collector=self,
            http_client=http_client,
            discovery_urls=discovery_urls,
            query=query,
            limit=limit,
            extractor=self.structured_extractor,
        )

    def _collect_routeros_packages(self, http_client, limit: Optional[int]) -> CollectionBatch:
        collected_at = utc_now_iso()
        sources: List[CollectionSource] = []
        records: List[FirmwareRecord] = []
        try:
            response = http_client.get(self.changelog_url)
        except Exception:
            return CollectionBatch(records=[], sources=[])
        sources.append(
            _source_from_response(
                self.name,
                self.vendor,
                response,
                collected_at,
                extractor="mikrotik-changelog-version-discovery",
            )
        )
        if response.status_code >= 400 or not response.text:
            return CollectionBatch(records=[], sources=sources)
        versions = _mikrotik_versions_from_changelog(response.text)
        for version in versions:
            for arch in self.routeros_architectures:
                url = f"https://download.mikrotik.com/routeros/{version}/routeros-{version}-{arch}.npk"
                if not _head_exists(http_client, url):
                    alt_url = f"https://download.mikrotik.com/routeros/{version}/routeros-{arch}-{version}.npk"
                    if _head_exists(http_client, alt_url):
                        url = alt_url
                    else:
                        continue
                records.append(
                    FirmwareRecord(
                        vendor=self.vendor,
                        product="RouterOS",
                        model=arch,
                        firmware_version=version,
                        download_url=url,
                        collected_at=collected_at,
                        source_url=self.changelog_url,
                        source_type="vendor_api",
                        plugin_name=self.name,
                        provenance={
                            "extractor": "mikrotik-changelog-url-generator",
                            "version_source": self.changelog_url,
                            "head_verified": True,
                        },
                        raw_metadata={"version": version, "architecture": arch},
                    )
                )
                if limit is not None and len(records) >= limit:
                    return CollectionBatch(records=unique_records(records), sources=sources).limited(limit)
        return CollectionBatch(records=unique_records(records), sources=sources).limited(limit)


class SynologyCollector(GenericFirmwareCollector):
    name = "synology"
    vendor = "Synology"
    homepage = "https://www.synology.com/en-us/support/download"
    default_seed_urls = ["https://www.synology.com/en-us/support/download"]
    default_discovery_urls = [
        "https://www.synology.com/en-us/support/download",
        "https://archive.synology.com/download/Os/DSM",
        "https://global.synologydownload.com/download/DSM/",
    ]
    seed_url_patterns = [
        r"synology\.com/.*/support/download/",
        r"archive\.synology\.com/download/",
        r"synologydownload\.com/download/",
    ]

    def collect(
        self,
        http_client,
        seed_urls: Optional[List[str]] = None,
        limit: Optional[int] = None,
    ) -> CollectionBatch:
        batch = super().collect(http_client, seed_urls=seed_urls, limit=limit)
        records = [_normalize_synology_record(record) for record in batch.records]
        return CollectionBatch(records=unique_records(records), sources=batch.sources).limited(limit)


class QnapCollector(GenericFirmwareCollector):
    name = "qnap"
    vendor = "QNAP"
    structured_extractor = "qnap-download-json"
    models_endpoint = "https://www.qnap.com/api/v1/download/models?locale_set=en-us"
    resources_endpoint = "https://www.qnap.com/api/v1/download/resources?locale_set=en-us&model={model}"
    model_seed_terms = ["ts", "tvs", "qsw", "qhora", "qgd", "qmiro", "quts"]
    homepage = "https://www.qnap.com/en-us/download"
    default_seed_urls = ["https://www.qnap.com/en-us/download"]
    default_discovery_urls = [
        "https://www.qnap.com/en-us/download",
        "https://download.qnap.com/",
    ]
    seed_url_patterns = [
        r"qnap\.com/.*/download",
        r"download\.qnap\.com/.+",
    ]

    def collect(
        self,
        http_client,
        seed_urls: Optional[List[str]] = None,
        limit: Optional[int] = None,
    ) -> CollectionBatch:
        seed_urls = seed_urls or self.default_seed_urls
        model_seeds = [_qnap_model_from_seed(seed_url) for seed_url in seed_urls]
        model_seeds = [model for model in model_seeds if model]
        if not model_seeds and seed_urls == self.default_seed_urls:
            discovered = self.discover_seed_urls(http_client, limit=limit or 25)
            model_seeds = [_qnap_model_from_seed(seed.seed_url) for seed in discovered]
            model_seeds = [model for model in model_seeds if model]
        if model_seeds:
            return self._collect_resource_api(http_client, model_seeds, limit=limit)
        return _collect_structured_download_pages(
            collector=self,
            http_client=http_client,
            seed_urls=seed_urls,
            limit=limit,
            extractor=self.structured_extractor,
        )

    def discover_seed_urls(
        self,
        http_client,
        discovery_urls: Optional[List[str]] = None,
        query: Optional[str] = None,
        limit: Optional[int] = None,
    ) -> List[ProductSeed]:
        api_seeds = self._discover_model_api_seeds(http_client, query=query, limit=limit)
        if api_seeds and not discovery_urls:
            return _merge_seeds(api_seeds, limit=limit)
        structured = _discover_structured_download_seeds(
            collector=self,
            http_client=http_client,
            discovery_urls=discovery_urls,
            query=query,
            limit=limit,
            extractor=self.structured_extractor,
        )
        return _merge_seeds(api_seeds, structured, limit=limit)

    def _discover_model_api_seeds(self, http_client, query: Optional[str], limit: Optional[int]) -> List[ProductSeed]:
        collected_at = utc_now_iso()
        try:
            response = http_client.get(self.models_endpoint)
        except Exception:
            return []
        data = _json_response(response)
        if not isinstance(data, dict):
            return []
        rows = data.get("modelList") or []
        seeds: Dict[str, ProductSeed] = {}
        for row in rows:
            if not isinstance(row, dict):
                continue
            model = str(row.get("model_name") or row.get("modelID") or "").strip()
            label = str(row.get("model_name") or model).strip()
            if not model:
                continue
            context = f"{model} {label} {row.get('product_line_id', '')}".casefold()
            if query:
                if query.casefold() not in context:
                    continue
            elif not any(term in context for term in self.model_seed_terms):
                continue
            seed_url = f"https://www.qnap.com/en-us/download?model={quote(model, safe='-_.~')}"
            seeds[seed_url] = ProductSeed(
                vendor=self.vendor,
                plugin_name=self.name,
                seed_url=seed_url,
                source_url=response.url,
                collected_at=collected_at,
                product=label,
                model=model,
                confidence=0.93,
                discovery_method="api",
                provenance={"api": "download/models"},
                raw_metadata=row,
            )
            if limit is not None and len(seeds) >= limit:
                break
        return sorted(seeds.values(), key=lambda seed: (-seed.confidence, seed.model or "", seed.seed_url))

    def _collect_resource_api(self, http_client, models: List[str], limit: Optional[int]) -> CollectionBatch:
        collected_at = utc_now_iso()
        records: List[FirmwareRecord] = []
        sources: List[CollectionSource] = []
        for model in dict.fromkeys(models):
            url = self.resources_endpoint.format(model=quote(model, safe="-_.~"))
            try:
                response = http_client.get(url)
            except Exception:
                continue
            sources.append(
                _source_from_response(
                    self.name,
                    self.vendor,
                    response,
                    collected_at,
                    extractor="qnap-download-resources-api",
                    model=model,
                )
            )
            data = _json_response(response)
            if not isinstance(data, dict):
                continue
            model_name = data.get("model_name") or model
            downloads = data.get("downloads") or {}
            firmware_rows = downloads.get("firmware") if isinstance(downloads, dict) else []
            if not isinstance(firmware_rows, list):
                continue
            for row in firmware_rows:
                if not isinstance(row, dict):
                    continue
                links = row.get("links") or {}
                raw_url = links.get("global") if isinstance(links, dict) else None
                if not raw_url and isinstance(links, dict):
                    raw_url = next((value for value in links.values() if value), None)
                download_url = _absolute_url(raw_url or "", "https://www.qnap.com/")
                if not download_url:
                    continue
                context = _clean_text(f"firmware {row.get('category', '')} {row.get('name', '')} {row.get('version', '')} {download_url}")
                if not is_firmware_download_url(download_url, context):
                    continue
                records.append(
                    FirmwareRecord(
                        vendor=self.vendor,
                        product=row.get("category") or row.get("name") or "QNAP Firmware",
                        model=model_name,
                        firmware_version=_qnap_firmware_version(row.get("version") or "") or "unknown",
                        release_date=_normalize_date(row.get("published_at") or ""),
                        download_url=download_url,
                        file_size=_parse_vendor_file_size(str(row.get("size") or "")),
                        collected_at=collected_at,
                        source_url=response.url,
                        source_type="vendor_api",
                        plugin_name=self.name,
                        provenance={
                            "extractor": "qnap-download-resources-api",
                            "api": "download/resources",
                            "model_id": data.get("model_id"),
                            "md5": row.get("md5"),
                            "release_notes_url": row.get("release_notes_url"),
                        },
                        raw_metadata=_compact_json_metadata(row),
                    )
                )
                if limit is not None and len(records) >= limit:
                    return CollectionBatch(records=unique_records(records), sources=sources).limited(limit)
        return CollectionBatch(records=unique_records(records), sources=sources).limited(limit)


def _head_exists(http_client, url: str) -> bool:
    if not hasattr(http_client, "head"):
        return True
    try:
        response = http_client.head(url)
    except Exception:
        return False
    return 200 <= (response.status_code or 0) < 400


def _ubiquiti_product_model(row: Dict[str, Any]) -> tuple[str, str]:
    products = row.get("products") or []
    if isinstance(products, list) and products:
        first = products[0] if isinstance(products[0], dict) else {}
        model = str(first.get("name") or first.get("title") or row.get("name") or "Ubiquiti").strip()
        family = first.get("productFamily") if isinstance(first.get("productFamily"), dict) else {}
        product = str(family.get("name") or first.get("product_line") or row.get("name") or model).strip()
        return product or model, model or product
    model = _specific_model_token(f"{row.get('name', '')} {row.get('file_path', '')}") or "Ubiquiti"
    return row.get("name") or model, model


def _mikrotik_versions_from_changelog(html: str) -> List[str]:
    candidates = set()
    patterns = [
        r"(?:RouterOS|What's new in|Version|Release)\s+v?(\d+\.\d+(?:\.\d+)?)",
        r"\bv(\d+\.\d+(?:\.\d+)?)\b",
    ]
    for pattern in patterns:
        for match in re.finditer(pattern, html or "", re.I):
            version = match.group(1)
            if _mikrotik_version_plausible(version):
                candidates.add(version)
    if not candidates:
        for version in re.findall(r"\b7\.\d{1,2}(?:\.\d{1,2})?\b", html or ""):
            if _mikrotik_version_plausible(version):
                candidates.add(version)
    return sorted(candidates, key=_version_sort_key, reverse=True)[:8]


def _mikrotik_version_plausible(version: str) -> bool:
    try:
        parts = [int(part) for part in version.split(".")]
    except ValueError:
        return False
    if len(parts) < 2 or len(parts) > 3:
        return False
    major, minor = parts[0], parts[1]
    patch = parts[2] if len(parts) == 3 else 0
    return major in {6, 7} and 0 <= minor <= 30 and 0 <= patch <= 99


def _version_sort_key(version: str) -> tuple[int, int, int]:
    parts = [int(part) for part in version.split(".")]
    parts += [0] * (3 - len(parts))
    return tuple(parts[:3])


def _qnap_model_from_seed(seed_url: str) -> Optional[str]:
    parsed = urlparse(seed_url)
    params = parse_qs(parsed.query)
    if params.get("model"):
        return unquote(params["model"][0]).strip()
    return None


def _qnap_firmware_version(value: str) -> Optional[str]:
    text = _clean_text(value)
    match = re.search(r"\b([a-z]?\d+(?:\.\d+){1,5})\b", text, re.I)
    if match:
        version = match.group(1)
        build = re.search(r"\bBuild\s+(\d{8})\b", text, re.I)
        return f"{version} Build {build.group(1)}" if build else version
    return text or None


def _normalize_synology_record(record: FirmwareRecord) -> FirmwareRecord:
    metadata = _synology_metadata_from_url(record.download_url)
    if not metadata:
        return record
    provenance = dict(record.provenance or {})
    provenance["synology_url_parser"] = metadata
    raw_metadata = dict(record.raw_metadata or {})
    raw_metadata["synology_url_parser"] = metadata
    return replace(
        record,
        product=metadata.get("product") or record.product,
        model=metadata.get("model") or record.model,
        firmware_version=metadata.get("firmware_version") or record.firmware_version,
        provenance=provenance,
        raw_metadata=raw_metadata,
    )


def _synology_metadata_from_url(url: str) -> Dict[str, str]:
    parsed = urlparse(url)
    path = unquote(parsed.path or "")
    filename = path.rsplit("/", 1)[-1]
    if not filename.casefold().endswith(".pat"):
        return {}
    parts = [part for part in path.split("/") if part]
    version_from_path = _synology_version_from_path(parts)

    match = re.match(r"DSM_(?P<model>[^_]+)_(?P<version>\d+(?:-\d+)?)\.pat$", filename, re.I)
    if match:
        return {
            "product": "DSM",
            "model": match.group("model"),
            "firmware_version": match.group("version"),
            "filename": filename,
        }

    match = re.match(r"synology_(?P<platform>[^_]+)_(?P<model>.+)\.pat$", filename, re.I)
    if match:
        model = match.group("model")
        metadata = {
            "product": "DSM",
            "model": model,
            "firmware_version": version_from_path or record_like_version(model) or "unknown",
            "platform": match.group("platform"),
            "filename": filename,
        }
        return {key: value for key, value in metadata.items() if value}

    match = re.match(r".*_(?P<model>[A-Za-z]{0,4}\d{2,5}\+?)_(?P<version>\d{4,}(?:-\d+)?)\.pat$", filename, re.I)
    if match:
        return {
            "product": "DSM",
            "model": match.group("model"),
            "firmware_version": match.group("version"),
            "filename": filename,
        }
    return {}


def _synology_version_from_path(parts: List[str]) -> Optional[str]:
    for part in reversed(parts[:-1]):
        if re.fullmatch(r"\d{4,}(?:-\d+)?", part):
            return part
    return None


def record_like_version(value: str) -> Optional[str]:
    match = re.search(r"\b(\d{4,}(?:-\d+)?)\b", value or "")
    return match.group(1) if match else None


def _collect_structured_download_pages(
    *,
    collector,
    http_client,
    seed_urls: Optional[List[str]],
    limit: Optional[int],
    extractor: str,
) -> CollectionBatch:
    collected_at = utc_now_iso()
    records: List[FirmwareRecord] = []
    sources: List[CollectionSource] = []

    for seed_url in seed_urls or collector.default_seed_urls:
        try:
            response = http_client.get(seed_url)
        except Exception:
            continue
        sources.append(
            _source_from_response(
                collector.name,
                collector.vendor,
                response,
                collected_at,
                extractor=extractor,
            )
        )
        if response.status_code >= 400 or not response.text:
            continue
        page_records = _records_from_structured_download_source(
            vendor=collector.vendor,
            plugin_name=collector.name,
            source_url=response.url,
            html=response.text,
            collected_at=collected_at,
            extractor=extractor,
        )
        records.extend(_normalize_download_records(collector.name, page_records))
        if limit is not None and len(records) >= limit:
            break

    return CollectionBatch(records=unique_records(records), sources=sources).limited(limit)


def _discover_structured_download_seeds(
    *,
    collector,
    http_client,
    discovery_urls: Optional[List[str]],
    query: Optional[str],
    limit: Optional[int],
    extractor: str,
    confidence: float = 0.83,
) -> List[ProductSeed]:
    generic_seeds = GenericFirmwareCollector.discover_seed_urls(
        collector,
        http_client,
        discovery_urls=discovery_urls,
        query=query,
        limit=limit,
    )
    collected_at = utc_now_iso()
    seeds: Dict[str, ProductSeed] = {seed.seed_url: seed for seed in generic_seeds}
    for discovery_url in discovery_urls or collector.default_discovery_urls:
        try:
            response = http_client.get(discovery_url)
        except Exception:
            continue
        if response.status_code >= 400 or not response.text:
            continue
        page_records = _records_from_structured_download_source(
            vendor=collector.vendor,
            plugin_name=collector.name,
            source_url=response.url,
            html=response.text,
            collected_at=collected_at,
            extractor=extractor,
        )
        if page_records:
            context = f"{response.url} {' '.join(record.product for record in page_records[:5])}"
            if not query or query.casefold() in context.casefold():
                seeds[response.url] = ProductSeed(
                    vendor=collector.vendor,
                    plugin_name=collector.name,
                    seed_url=response.url,
                    source_url=response.url,
                    collected_at=collected_at,
                    product=_model_from_seed_url(response.url),
                    model=_model_from_seed_url(response.url),
                    confidence=confidence,
                    discovery_method="structured-download-page",
                    provenance={"extractor": extractor, "records_seen": len(page_records)},
                    raw_metadata={"sample_download_urls": [record.download_url for record in page_records[:5]]},
                )
        for record in page_records:
            source_page = record.source_url or response.url
            if source_page in seeds:
                continue
            context = f"{record.product} {record.model} {record.download_url}"
            if query and query.casefold() not in context.casefold():
                continue
            seeds[source_page] = ProductSeed(
                vendor=collector.vendor,
                plugin_name=collector.name,
                seed_url=source_page,
                source_url=response.url,
                collected_at=collected_at,
                product=record.product,
                model=record.model,
                confidence=confidence,
                discovery_method="structured-download-record",
                provenance={"extractor": extractor},
                raw_metadata={"download_url": record.download_url},
            )
        if limit is not None and len(seeds) >= limit:
            break

    result = sorted(seeds.values(), key=lambda seed: (-seed.confidence, seed.vendor, seed.seed_url))
    return result[:limit] if limit is not None else result


def _records_from_structured_download_source(
    *,
    vendor: str,
    plugin_name: str,
    source_url: str,
    html: str,
    collected_at: str,
    extractor: str,
) -> List[FirmwareRecord]:
    records = extract_firmware_records_from_html(
        vendor=vendor,
        plugin_name=plugin_name,
        source_url=source_url,
        html=html,
        collected_at=collected_at,
    )
    records.extend(
        _records_from_embedded_json(
            vendor=vendor,
            plugin_name=plugin_name,
            source_url=source_url,
            html=html,
            collected_at=collected_at,
            extractor=extractor,
        )
    )
    records.extend(
        _records_from_embedded_url_text(
            vendor=vendor,
            plugin_name=plugin_name,
            source_url=source_url,
            text=html,
            collected_at=collected_at,
            extractor=f"{extractor}-script-url",
        )
    )
    return unique_records(records)


def _records_from_embedded_json(
    *,
    vendor: str,
    plugin_name: str,
    source_url: str,
    html: str,
    collected_at: str,
    extractor: str,
) -> List[FirmwareRecord]:
    soup = _safe_soup(html)
    records: List[FirmwareRecord] = []
    for script in soup.find_all("script"):
        text = script.string or script.get_text() or ""
        text = text.strip()
        if not text:
            continue
        script_type = (script.get("type") or "").casefold()
        script_id = (script.get("id") or "").casefold()
        payload = None
        if "json" in script_type or script_id == "__next_data__" or text[:1] in "[{":
            payload = _loads_jsonish(text)
        if payload is None:
            payload = _loads_jsonish(_extract_assignment_json(text))
        if payload is None:
            continue
        records.extend(
            _records_from_json_payload(
                vendor=vendor,
                plugin_name=plugin_name,
                source_url=source_url,
                payload=payload,
                collected_at=collected_at,
                extractor=extractor,
            )
        )
    return unique_records(records)


def _loads_jsonish(text: Optional[str]) -> Any:
    if not text:
        return None
    cleaned = text.strip().rstrip(";")
    if not cleaned:
        return None
    try:
        return json.loads(cleaned)
    except json.JSONDecodeError:
        return None


def _extract_assignment_json(text: str) -> Optional[str]:
    match = re.search(r"=\s*(\{.*\}|\[.*\])\s*;?\s*$", text.strip(), re.S)
    return match.group(1) if match else None


def _records_from_json_payload(
    *,
    vendor: str,
    plugin_name: str,
    source_url: str,
    payload: Any,
    collected_at: str,
    extractor: str,
) -> List[FirmwareRecord]:
    records: List[FirmwareRecord] = []
    if isinstance(payload, dict):
        context = _json_context_text(payload)
        for raw_url in _download_url_values(payload):
            record = _record_from_download_candidate(
                vendor=vendor,
                plugin_name=plugin_name,
                source_url=source_url,
                download_url=raw_url,
                context=context,
                collected_at=collected_at,
                extractor=extractor,
                raw_metadata=_compact_json_metadata(payload),
                product_hint=_first_dict_value(payload, "product", "productName", "series", "platform"),
                model_hint=_first_dict_value(payload, "model", "modelName", "device", "deviceName", "name"),
                version_hint=_first_dict_value(
                    payload,
                    "version",
                    "firmwareVersion",
                    "fw_version",
                    "releaseVersion",
                    "build",
                ),
                date_hint=_first_dict_value(payload, "releaseDate", "release_date", "date", "publishedAt"),
                size_hint=_first_dict_value(payload, "fileSize", "filesize", "size", "downloadSize"),
            )
            if record:
                records.append(record)
        for value in payload.values():
            records.extend(
                _records_from_json_payload(
                    vendor=vendor,
                    plugin_name=plugin_name,
                    source_url=source_url,
                    payload=value,
                    collected_at=collected_at,
                    extractor=extractor,
                )
            )
    elif isinstance(payload, list):
        for item in payload:
            records.extend(
                _records_from_json_payload(
                    vendor=vendor,
                    plugin_name=plugin_name,
                    source_url=source_url,
                    payload=item,
                    collected_at=collected_at,
                    extractor=extractor,
                )
            )
    return unique_records(records)


def _download_url_values(payload: Dict[str, Any]) -> List[str]:
    values: List[str] = []
    url_field_re = re.compile(r"(download|firmware|image|file|url|href|link)", re.I)
    for key, value in payload.items():
        if isinstance(value, str):
            if url_field_re.search(str(key)) or _looks_like_firmware_urlish(value):
                values.extend(_urls_from_text(value))
        elif isinstance(value, list) and url_field_re.search(str(key)):
            for item in value:
                if isinstance(item, str):
                    values.extend(_urls_from_text(item))
    return values


def _records_from_embedded_url_text(
    *,
    vendor: str,
    plugin_name: str,
    source_url: str,
    text: str,
    collected_at: str,
    extractor: str,
) -> List[FirmwareRecord]:
    records: List[FirmwareRecord] = []
    seen = set()
    url_re = re.compile(
        r"(?:https?:)?\\?/\\?/[^\"'<>\\\s]+|"
        r"https?://[^\"'<>\\\s]+|"
        r"(?:download|fw|dl)\.[A-Za-z0-9.-]+/[^\"'<>\\\s]+",
        re.I,
    )
    for match in url_re.finditer(text or ""):
        raw_url = _js_string(match.group(0)).rstrip("),.;")
        start = max(0, match.start() - 240)
        end = min(len(text), match.end() + 240)
        context = _clean_text(_js_string(text[start:end]))
        record = _record_from_download_candidate(
            vendor=vendor,
            plugin_name=plugin_name,
            source_url=source_url,
            download_url=raw_url,
            context=context,
            collected_at=collected_at,
            extractor=extractor,
            raw_metadata={"context_excerpt": context[:1000]},
        )
        if record and record.download_url not in seen:
            records.append(record)
            seen.add(record.download_url)
    return records


def _record_from_download_candidate(
    *,
    vendor: str,
    plugin_name: str,
    source_url: str,
    download_url: str,
    context: str,
    collected_at: str,
    extractor: str,
    raw_metadata: Optional[Dict[str, Any]] = None,
    product_hint: Optional[str] = None,
    model_hint: Optional[str] = None,
    version_hint: Optional[str] = None,
    date_hint: Optional[str] = None,
    size_hint: Optional[Any] = None,
) -> Optional[FirmwareRecord]:
    absolute = _absolute_url(_js_string(download_url), source_url)
    if not absolute:
        return None
    context = _clean_text(f"{context} {absolute}")
    if not is_firmware_download_url(absolute, context):
        return None
    metadata = _metadata_from_download_url(plugin_name, absolute, context)
    product = _clean_text(product_hint or metadata.get("product") or _product_from_download_context(context, absolute))
    model = _clean_text(model_hint or metadata.get("model") or _specific_model_token(context) or product)
    version = (
        _clean_text(version_hint or metadata.get("firmware_version") or "")
        or _version_from_title(context)
        or _version_from_title(unquote(urlparse(absolute).path.rsplit("/", 1)[-1]))
        or "unknown"
    )
    version = _clean_candidate_version(version, model)
    return FirmwareRecord(
        vendor=vendor,
        product=product or model or "unknown",
        model=model or product or "unknown",
        firmware_version=version,
        release_date=_normalize_date(str(date_hint or "")) or _normalize_date(context),
        download_url=absolute,
        sha256=_extract_sha256(context),
        file_size=_parse_vendor_file_size(str(size_hint or "")) or _parse_vendor_file_size(context),
        collected_at=collected_at,
        source_url=source_url,
        source_type="vendor_api" if "json" in extractor or "api" in extractor else "vendor_page",
        plugin_name=plugin_name,
        provenance={"extractor": extractor, **({"url_parser": metadata} if metadata else {})},
        raw_metadata=raw_metadata or {"context_text": context[:1000]},
    )


def _urls_from_text(value: str) -> List[str]:
    value = _js_string(value or "").strip()
    if not value:
        return []
    if _looks_like_firmware_urlish(value):
        return [value]
    return [match.group(0).rstrip("),.;") for match in re.finditer(r"https?://[^\s\"'<>]+", value)]


def _looks_like_firmware_urlish(value: str) -> bool:
    decoded = _js_string(value or "")
    path = unquote(urlparse(decoded if "://" in decoded else f"https://placeholder/{decoded.lstrip('/')}").path)
    return any(path.casefold().endswith(ext) for ext in FIRMWARE_EXTENSIONS)


def _json_context_text(payload: Dict[str, Any]) -> str:
    values: List[str] = []
    for key, value in payload.items():
        if re.search(r"firmware", str(key), re.I):
            values.append("firmware")
        if re.search(r"download", str(key), re.I):
            values.append("download")
        if isinstance(value, (str, int, float)):
            values.append(f"{key}: {value}")
        if len(values) >= 40:
            break
    return _clean_text(" ".join(values))


def _first_dict_value(payload: Dict[str, Any], *keys: str) -> Optional[str]:
    lowered = {str(key).casefold(): value for key, value in payload.items()}
    for key in keys:
        value = lowered.get(key.casefold())
        if value not in (None, "") and isinstance(value, (str, int, float)):
            return str(value)
    return None


def _compact_json_metadata(payload: Dict[str, Any]) -> Dict[str, Any]:
    compact: Dict[str, Any] = {}
    for key, value in payload.items():
        if isinstance(value, (str, int, float, bool)) or value is None:
            compact[str(key)] = value
        if len(compact) >= 30:
            break
    return compact


def _product_from_download_context(context: str, download_url: str) -> str:
    model = _specific_model_token(f"{context} {download_url}")
    if model:
        return model
    parsed = urlparse(download_url)
    parts = [unquote(part) for part in parsed.path.split("/") if part]
    for part in reversed(parts[:-1]):
        lowered = part.casefold()
        if lowered not in {"download", "downloads", "firmware", "firmwares", "release", "releases"}:
            return part.replace("_", " ").replace("-", " ").strip() or "unknown"
    return "unknown"


def _specific_model_token(value: str) -> Optional[str]:
    text = _clean_text(value)
    patterns = [
        r"\b(FRITZ[.! ]?(?:Box|Repeater|Powerline)[-_ ]?[A-Z0-9]+(?:[-_ ][A-Z0-9]+)*)\b",
        r"\b(Vigor[A-Z0-9]+)\b",
        r"\b(TS|TVS|TBS|QSW|QHora|QGD|QMiro|QVP)[-_ ][A-Z0-9+.-]{2,24}\b",
        r"\b(UAP|UDM|UXG|USG|USW|UCK|ER|UF|AF|AM|UISP)[-_ ][A-Z0-9+.-]{2,24}(?:[-_ ][A-Z0-9+.-]+)?\b",
        r"\b(RB\d{3,5}[A-Za-z0-9+.-]*|hAP\s+[A-Za-z0-9+.-]+|cAP\s+[A-Za-z0-9+.-]+|mAP\s+[A-Za-z0-9+.-]+)\b",
        r"\b(WXR|WSR|WZR|WHR|LS|TS|TeraStation)[-_ ][A-Z0-9+.-]{2,24}\b",
        r"\b(BR|EW|IC|ES|GS)[-_ ][A-Z0-9+.-]{2,24}\b",
    ]
    for pattern in patterns:
        match = re.search(pattern, text, re.I)
        if match:
            return match.group(0).replace("_", "-").strip()
    token = _model_token(text)
    if token and token != text and any(char.isdigit() for char in token):
        return token
    return None


def _metadata_from_download_url(plugin_name: str, download_url: str, context: str) -> Dict[str, str]:
    filename = unquote(urlparse(download_url).path.rsplit("/", 1)[-1])
    path_parts = [unquote(part) for part in urlparse(download_url).path.split("/") if part]
    metadata: Dict[str, str] = {}
    if plugin_name == "mikrotik":
        version = _version_from_title("/".join(path_parts)) or _version_from_title(filename)
        arch = _mikrotik_arch_from_filename(filename)
        metadata.update(
            {
                "product": "RouterOS",
                "model": arch or "RouterOS",
                "firmware_version": version or "unknown",
            }
        )
    elif plugin_name == "avm":
        avm_model = _avm_model_from_path(path_parts, filename)
        if avm_model:
            metadata["product"] = avm_model.split()[0] if " " in avm_model else "FRITZ!OS"
            metadata["model"] = avm_model
        version = re.search(r"[-_](\d+(?:\.\d+){1,3})\.image$", filename, re.I)
        if version:
            metadata["firmware_version"] = version.group(1)
    elif plugin_name == "draytek":
        model = _specific_model_token(f"{filename} {context}")
        if model:
            model = re.sub(r"[-_]v\d.*$", "", model, flags=re.I)
            metadata["product"] = model
            metadata["model"] = model
        version = re.search(r"[_-]v?(\d+(?:\.\d+){1,4})(?:[_-]|\.|$)", filename, re.I)
        if version:
            metadata["firmware_version"] = version.group(1)
    elif plugin_name == "qnap":
        model = _specific_model_token(f"{context} {filename}")
        if model:
            metadata["product"] = "QTS" if re.search(r"\bqts\b", context, re.I) else model
            metadata["model"] = model
    elif plugin_name == "buffalo":
        model = _specific_model_token(f"{context} {filename}")
        if model:
            model = re.sub(r"[-_]v?\d+(?:\.\d+)?(?:\.[A-Za-z0-9]+)?$", "", model, flags=re.I)
            model = re.sub(r"[-_]\d+(?:\.\d+)?$", "", model)
            metadata["product"] = model
            metadata["model"] = model
    else:
        model = _specific_model_token(f"{context} {filename}")
        if model:
            metadata["product"] = model
            metadata["model"] = model
    return {key: value for key, value in metadata.items() if value}


def _normalize_buffalo_records(records: List[FirmwareRecord]) -> List[FirmwareRecord]:
    normalized = []
    for record in records:
        seed_product = _buffalo_product_from_seed(record.source_url or "")
        filename_model = _buffalo_model_from_url(record.download_url)
        filename_version = _buffalo_version_from_url(record.download_url)

        product = record.product
        model = record.model
        if seed_product and (
            _is_generic_download_label(product)
            or _clean_text(product).casefold() == seed_product.casefold()
        ):
            product = seed_product
        if filename_model and (
            _is_generic_download_label(model)
            or _is_generic_download_label(record.product)
            or (seed_product and _clean_text(model).casefold() == seed_product.casefold())
            or (seed_product and _clean_text(record.product).casefold() == seed_product.casefold())
        ):
            model = filename_model
        elif seed_product and _is_generic_download_label(model):
            model = seed_product

        provenance = dict(record.provenance)
        if seed_product or filename_model or filename_version:
            provenance["buffalo_normalizer"] = {
                "seed_product": seed_product,
                "filename_model": filename_model,
                "filename_version": filename_version,
            }

        normalized.append(
            replace(
                record,
                product=product,
                model=model,
                firmware_version=filename_version or record.firmware_version,
                provenance=provenance,
            )
        )
    return normalized


def _is_generic_download_label(value: str) -> bool:
    lowered = _clean_text(value).casefold()
    return (
        not lowered
        or lowered == "unknown"
        or lowered.startswith("download")
        or lowered in {"support", "support download", "downloads", "firmware download"}
    )


def _buffalo_product_from_seed(seed_url: str) -> Optional[str]:
    slug = _model_from_seed_url(seed_url)
    if not slug or slug == "unknown":
        return None
    words = [part for part in re.split(r"[-_\s]+", slug) if part]
    if not words:
        return None
    brand_words = {
        "airstation": "AirStation",
        "buffalo": "Buffalo",
        "linkstation": "LinkStation",
        "terastation": "TeraStation",
    }
    rendered = [brand_words.get(word.casefold(), word.upper() if word.isupper() else word.title()) for word in words]
    return _clean_text(" ".join(rendered)) or None


def _buffalo_model_from_url(download_url: str) -> Optional[str]:
    filename = unquote(urlparse(download_url).path.rsplit("/", 1)[-1])
    stem = filename.rsplit(".", 1)[0]
    model = _specific_model_token(stem)
    if model:
        model = re.sub(r"[-_]V?\d+(?:\.\d+)?$", "", model, flags=re.I)
        return model.upper()
    match = re.search(r"\b((?:ts|ls)[-_]?\d{3,5})(?=[_-]|$)", stem, re.I)
    if match:
        return match.group(1).replace("_", "-").upper()
    match = re.search(r"\b((?:ts|ls|wxr|wsr|wzr|whr)[-_]?\d{3,5}[A-Za-z0-9-]*)\b", stem, re.I)
    if match:
        model = re.sub(r"[-_]V?\d+(?:\.\d+)?$", "", match.group(1), flags=re.I)
        return model.replace("_", "-").upper()
    return None


def _buffalo_version_from_url(download_url: str) -> Optional[str]:
    filename = unquote(urlparse(download_url).path.rsplit("/", 1)[-1])
    match = re.search(r"[-_]v?(\d+(?:[._]\d+)*)(?:[_-]|\.|$)", filename, re.I)
    if not match:
        return None
    return match.group(1).replace("_", ".")


def _mikrotik_arch_from_filename(filename: str) -> Optional[str]:
    stem = filename.rsplit(".", 1)[0]
    for pattern in (
        r"routeros[-_](?P<arch>[A-Za-z0-9]+)[-_]\d",
        r"routeros[-_]\d+(?:\.\d+)+[-_](?P<arch>[A-Za-z0-9]+)",
        r"all[-_]packages[-_](?P<arch>[A-Za-z0-9]+)",
    ):
        match = re.search(pattern, stem, re.I)
        if match:
            return match.group("arch")
    return None


def _avm_model_from_path(parts: List[str], filename: str) -> Optional[str]:
    for part in parts:
        lowered = part.casefold()
        if lowered.startswith("fritzbox-"):
            return "FRITZ!Box " + part.split("-", 1)[1].replace("-", " ").upper()
        if lowered.startswith("fritzrepeater-"):
            return "FRITZ!Repeater " + part.split("-", 1)[1].replace("-", " ").upper()
        if lowered.startswith("fritzpowerline-"):
            return "FRITZ!Powerline " + part.split("-", 1)[1].replace("-", " ").upper()
    match = re.search(r"FRITZ[._-](?:Box|Repeater|Powerline)[._-]([A-Z0-9_.-]+?)[-_]\d", filename, re.I)
    if match:
        return "FRITZ!Box " + match.group(1).replace(".", " ").replace("_", " ").upper()
    return None


def _normalize_download_records(plugin_name: str, records: List[FirmwareRecord]) -> List[FirmwareRecord]:
    return [replace(record, **_record_replacements(plugin_name, record)) for record in records]


def _record_replacements(plugin_name: str, record: FirmwareRecord) -> Dict[str, Any]:
    metadata = _metadata_from_download_url(plugin_name, record.download_url, _clean_text(str(record.raw_metadata)))
    replacements: Dict[str, Any] = {}
    if metadata.get("product") and record.product in {"unknown", record.model}:
        replacements["product"] = metadata["product"]
    if metadata.get("model"):
        replacements["model"] = metadata["model"]
    if metadata.get("firmware_version") and record.firmware_version == "unknown":
        replacements["firmware_version"] = metadata["firmware_version"]
    cleaned_version = _clean_candidate_version(
        replacements.get("firmware_version", record.firmware_version),
        metadata.get("model") or replacements.get("model") or record.model,
    )
    if cleaned_version and cleaned_version != record.firmware_version:
        replacements["firmware_version"] = cleaned_version
    if metadata:
        provenance = dict(record.provenance or {})
        provenance["url_parser"] = metadata
        raw_metadata = dict(record.raw_metadata or {})
        raw_metadata["url_parser"] = metadata
        replacements["provenance"] = provenance
        replacements["raw_metadata"] = raw_metadata
    return replacements


def _clean_candidate_version(value: str, model: Optional[str] = None) -> str:
    cleaned = _clean_text(value)
    if model and model in cleaned:
        cleaned = cleaned.split(model, 1)[0].strip(" _-,:;")
    match = re.match(r"^(?:version\s+|ver\.?\s*)?([A-Za-z]?\d+(?:\.\d+){1,5}[A-Za-z0-9._()\-]*)", cleaned, re.I)
    if match:
        cleaned = match.group(1)
    cleaned = re.sub(r"[_-](?:STD|WEB|FIRMWARE|FW|IMG|IMAGE|ALL|BIN|ZIP).*$", "", cleaned, flags=re.I)
    cleaned = re.sub(r"\.(?:all|bin|img|image|zip|trx|chk|fw)$", "", cleaned, flags=re.I)
    return cleaned.strip(" _-,:;") or value


class StructuredDownloadCollector(GenericFirmwareCollector):
    structured_extractor = "structured-download-page"

    def collect(
        self,
        http_client,
        seed_urls: Optional[List[str]] = None,
        limit: Optional[int] = None,
    ) -> CollectionBatch:
        return _collect_structured_download_pages(
            collector=self,
            http_client=http_client,
            seed_urls=seed_urls,
            limit=limit,
            extractor=self.structured_extractor,
        )

    def discover_seed_urls(
        self,
        http_client,
        discovery_urls: Optional[List[str]] = None,
        query: Optional[str] = None,
        limit: Optional[int] = None,
    ) -> List[ProductSeed]:
        return _discover_structured_download_seeds(
            collector=self,
            http_client=http_client,
            discovery_urls=discovery_urls,
            query=query,
            limit=limit,
            extractor=self.structured_extractor,
        )


class DirectoryIndexFirmwareCollector(StructuredDownloadCollector):
    directory_extractor = "directory-index"
    max_directory_depth = 4
    max_directory_pages = 180

    def collect(
        self,
        http_client,
        seed_urls: Optional[List[str]] = None,
        limit: Optional[int] = None,
    ) -> CollectionBatch:
        collected_at = utc_now_iso()
        records: List[FirmwareRecord] = []
        sources: List[CollectionSource] = []
        for seed_url in seed_urls or self.default_seed_urls:
            if _directory_index_seed(seed_url):
                batch = _collect_directory_index(
                    vendor=self.vendor,
                    plugin_name=self.name,
                    http_client=http_client,
                    root_url=seed_url,
                    collected_at=collected_at,
                    extractor=self.directory_extractor,
                    max_depth=self.max_directory_depth,
                    max_pages=self.max_directory_pages,
                    limit=limit,
                )
                sources.extend(batch.sources)
                records.extend(_normalize_download_records(self.name, batch.records))
            else:
                batch = _collect_structured_download_pages(
                    collector=self,
                    http_client=http_client,
                    seed_urls=[seed_url],
                    limit=limit,
                    extractor=self.structured_extractor,
                )
                sources.extend(batch.sources)
                records.extend(batch.records)
            if limit is not None and len(records) >= limit:
                break
        return CollectionBatch(records=unique_records(records), sources=sources).limited(limit)

    def discover_seed_urls(
        self,
        http_client,
        discovery_urls: Optional[List[str]] = None,
        query: Optional[str] = None,
        limit: Optional[int] = None,
    ) -> List[ProductSeed]:
        structured = super().discover_seed_urls(
            http_client,
            discovery_urls=discovery_urls,
            query=query,
            limit=limit,
        )
        directory = _discover_directory_index_seeds(
            vendor=self.vendor,
            plugin_name=self.name,
            http_client=http_client,
            discovery_urls=discovery_urls or self.default_discovery_urls,
            query=query,
            limit=limit,
            max_pages=min(self.max_directory_pages, 80),
            max_depth=2,
        )
        return _merge_seeds(directory, structured, limit=limit)


def _directory_index_seed(url: str) -> bool:
    parsed = urlparse(url)
    return parsed.netloc.casefold() in {"download.avm.de", "fw.draytek.com.tw"} or parsed.path.endswith("/")


def _collect_directory_index(
    *,
    vendor: str,
    plugin_name: str,
    http_client,
    root_url: str,
    collected_at: str,
    extractor: str,
    max_depth: int,
    max_pages: int,
    limit: Optional[int],
) -> CollectionBatch:
    queue: List[tuple[str, int]] = [(root_url, 0)]
    visited = set()
    records: List[FirmwareRecord] = []
    sources: List[CollectionSource] = []
    root = urlparse(root_url)

    while queue and len(visited) < max_pages:
        index_url, depth = queue.pop(0)
        if index_url in visited:
            continue
        visited.add(index_url)
        try:
            response = http_client.get(index_url)
        except Exception:
            continue
        sources.append(
            _source_from_response(
                plugin_name,
                vendor,
                response,
                collected_at,
                extractor=extractor,
                depth=depth,
                root_url=root_url,
            )
        )
        if response.status_code >= 400 or not response.text:
            continue
        for entry in _directory_index_entries(response.url, response.text):
            entry_url = entry["url"]
            parsed = urlparse(entry_url)
            if parsed.netloc != root.netloc:
                continue
            if entry["is_dir"]:
                if depth < max_depth and entry_url not in visited and _directory_path_allowed(root.path, parsed.path):
                    queue.append((entry_url, depth + 1))
                continue
            record = _record_from_download_candidate(
                vendor=vendor,
                plugin_name=plugin_name,
                source_url=response.url,
                download_url=entry_url,
                context=entry["context"],
                collected_at=collected_at,
                extractor=extractor,
                raw_metadata={
                    "index_url": response.url,
                    "row_text": entry["context"],
                    "link_text": entry["link_text"],
                },
            )
            if record:
                records.append(record)
            if limit is not None and len(records) >= limit:
                return CollectionBatch(records=unique_records(records), sources=sources).limited(limit)
    return CollectionBatch(records=unique_records(records), sources=sources).limited(limit)


def _discover_directory_index_seeds(
    *,
    vendor: str,
    plugin_name: str,
    http_client,
    discovery_urls: List[str],
    query: Optional[str],
    limit: Optional[int],
    max_pages: int,
    max_depth: int,
) -> List[ProductSeed]:
    collected_at = utc_now_iso()
    seeds: Dict[str, ProductSeed] = {}
    queue: List[tuple[str, int, str]] = [(url, 0, url) for url in discovery_urls if _directory_index_seed(url)]
    visited = set()
    while queue and len(visited) < max_pages:
        source_url, depth, root_url = queue.pop(0)
        if source_url in visited:
            continue
        visited.add(source_url)
        try:
            response = http_client.get(source_url)
        except Exception:
            continue
        if response.status_code >= 400 or not response.text:
            continue
        for entry in _directory_index_entries(response.url, response.text):
            entry_url = entry["url"]
            if not entry["is_dir"]:
                continue
            context = f"{entry_url} {entry['context']}"
            if query and query.casefold() not in context.casefold():
                continue
            if plugin_name == "draytek" and not re.search(r"\bVigor", context, re.I):
                continue
            model = _specific_model_token(context) or _model_from_seed_url(entry_url)
            seeds[entry_url] = ProductSeed(
                vendor=vendor,
                plugin_name=plugin_name,
                seed_url=entry_url,
                source_url=response.url,
                collected_at=collected_at,
                product=model,
                model=model,
                confidence=0.86 if depth else 0.78,
                discovery_method="directory-index",
                provenance={"root_url": root_url, "depth": depth},
                raw_metadata={"row_text": entry["context"]},
            )
            if depth < max_depth:
                queue.append((entry_url, depth + 1, root_url))
            if limit is not None and len(seeds) >= limit:
                return sorted(seeds.values(), key=lambda seed: (-seed.confidence, seed.seed_url))[:limit]
    return sorted(seeds.values(), key=lambda seed: (-seed.confidence, seed.seed_url))


def _directory_index_entries(source_url: str, html: str) -> List[Dict[str, Any]]:
    soup = _safe_soup(html)
    entries: List[Dict[str, Any]] = []
    for link in soup.find_all("a", href=True):
        href = (link.get("href") or "").strip()
        link_text = _clean_text(link.get_text(" "))
        if not href or href.startswith("?") or href.startswith("#") or href.startswith("../"):
            continue
        if link_text.casefold() in {"name", "last modified", "size", "description", "parent directory"}:
            continue
        absolute = urljoin(source_url, href)
        if not absolute:
            continue
        row = link.find_parent("tr") or link.parent
        row_text = _clean_text(row.get_text(" ")) if row else link_text
        context = row_text or f"{link_text} {absolute}"
        entries.append(
            {
                "url": absolute,
                "is_dir": href.endswith("/") or absolute.endswith("/"),
                "link_text": link_text,
                "context": context,
            }
        )
    return entries


def _directory_path_allowed(root_path: str, child_path: str) -> bool:
    root = root_path.rstrip("/")
    return not root or child_path.startswith(root)


class DraytekCollector(DirectoryIndexFirmwareCollector):
    name = "draytek"
    vendor = "DrayTek"
    structured_extractor = "draytek-download-page"
    directory_extractor = "draytek-directory-index"
    homepage = "https://www.draytek.com/support/download"
    default_seed_urls = [
        "https://www.draytek.com/support/download",
        "https://fw.draytek.com.tw/",
    ]
    default_discovery_urls = [
        "https://www.draytek.com/support/download",
        "https://fw.draytek.com.tw/",
    ]
    seed_url_patterns = [
        r"draytek\.com/.*/support/download",
        r"fw\.draytek\.com\.tw/",
    ]


class BuffaloCollector(StructuredDownloadCollector):
    name = "buffalo"
    vendor = "Buffalo"
    structured_extractor = "buffalo-support-download-json"
    support_search_terms = ["TeraStation", "LinkStation", "LS", "TS", "WXR", "WSR"]
    homepage = "https://www.buffalotech.com/support/download"
    default_seed_urls = ["https://www.buffalotech.com/support/download"]
    default_discovery_urls = [
        "https://www.buffalotech.com/support/download",
        "https://www.buffalotech.com/sitemap.xml",
    ]
    seed_url_patterns = [
        r"buffalotech\.com/.*/support/download",
        r"buffaloamericas\.com/support/downloads/[^/?#]+",
        r"buffaloamericas\.com/support/downloads-results/[^/?#]+",
        r"buffalotech\.com/products/[^/?#]+",
    ]

    def collect(
        self,
        http_client,
        seed_urls: Optional[List[str]] = None,
        limit: Optional[int] = None,
    ) -> CollectionBatch:
        if not seed_urls or seed_urls == self.default_seed_urls:
            seeds = self.discover_seed_urls(http_client, limit=limit or 25)
            if seeds:
                seed_urls = [seed.seed_url for seed in seeds]
        batch = super().collect(http_client, seed_urls=seed_urls, limit=limit)
        return CollectionBatch(
            records=unique_records(_normalize_buffalo_records(batch.records)),
            sources=batch.sources,
        ).limited(limit)

    def discover_seed_urls(
        self,
        http_client,
        discovery_urls: Optional[List[str]] = None,
        query: Optional[str] = None,
        limit: Optional[int] = None,
    ) -> List[ProductSeed]:
        search_seeds = self._discover_support_search_seeds(http_client, query=query, limit=limit)
        if search_seeds and not discovery_urls:
            return _merge_seeds(search_seeds, limit=limit)
        structured = super().discover_seed_urls(
            http_client,
            discovery_urls=discovery_urls,
            query=query,
            limit=limit,
        )
        return _merge_seeds(search_seeds, structured, limit=limit)

    def _discover_support_search_seeds(self, http_client, query: Optional[str], limit: Optional[int]) -> List[ProductSeed]:
        if not hasattr(http_client, "session"):
            return []
        collected_at = utc_now_iso()
        try:
            response = http_client.get("https://buffaloamericas.com/support/download")
        except Exception:
            return []
        form = _buffalo_download_form(response.text or "")
        if not form:
            return []
        terms = [query] if query else self.support_search_terms
        seeds: Dict[str, ProductSeed] = {}
        for term in terms:
            if not term:
                continue
            data = {**form, "keywords": term}
            try:
                raw = http_client.session.post(
                    "https://buffaloamericas.com/",
                    data=data,
                    timeout=getattr(http_client, "timeout", 30.0),
                    allow_redirects=True,
                )
            except Exception:
                continue
            html = raw.text or ""
            for seed in _buffalo_download_result_seeds(
                vendor=self.vendor,
                plugin_name=self.name,
                source_url=raw.url,
                html=html,
                search_term=term,
                collected_at=collected_at,
            ):
                previous = seeds.get(seed.seed_url)
                if previous is None or seed.confidence > previous.confidence:
                    seeds[seed.seed_url] = seed
                if limit is not None and len(seeds) >= limit:
                    return list(seeds.values())[:limit]
        return sorted(seeds.values(), key=lambda seed: (-seed.confidence, seed.seed_url))


class EdimaxCollector(StructuredDownloadCollector):
    name = "edimax"
    vendor = "Edimax"
    structured_extractor = "edimax-support-download-json"
    support_search_terms = ["BR-", "EW-", "IC-", "GS-", "CAP", "RE"]
    homepage = "https://www.edimax.com/edimax/download/"
    default_seed_urls = ["https://www.edimax.com/edimax/download/"]
    default_discovery_urls = [
        "https://www.edimax.com/edimax/download/",
        "https://www.edimax.com/sitemap.xml",
    ]
    seed_url_patterns = [
        r"edimax\.com/.*/download",
        r"edimax\.com/.*/download/product/.+",
        r"edimax\.com/.*/support_detail",
    ]

    def collect(
        self,
        http_client,
        seed_urls: Optional[List[str]] = None,
        limit: Optional[int] = None,
    ) -> CollectionBatch:
        collected_at = utc_now_iso()
        if not seed_urls or seed_urls == self.default_seed_urls:
            seeds = self.discover_seed_urls(http_client, limit=limit or 25)
            if seeds:
                seed_urls = [seed.seed_url for seed in seeds]
        records: List[FirmwareRecord] = []
        sources: List[CollectionSource] = []
        for seed_url in seed_urls or self.default_seed_urls:
            try:
                response = http_client.get(seed_url)
            except Exception:
                continue
            sources.append(_source_from_response(self.name, self.vendor, response, collected_at, extractor=self.structured_extractor))
            if response.status_code >= 400 or not response.text:
                continue
            ajax_url = _edimax_download_ajax_url(response.text)
            if ajax_url:
                try:
                    ajax_response = http_client.get(urljoin(response.url, ajax_url))
                except Exception:
                    ajax_response = None
                if ajax_response is not None:
                    sources.append(
                        _source_from_response(
                            self.name,
                            self.vendor,
                            ajax_response,
                            collected_at,
                            source_url=ajax_response.url,
                            extractor="edimax-download-list-api",
                            seed_url=seed_url,
                        )
                    )
                    if ajax_response.status_code < 400 and ajax_response.text:
                        ajax_records = _records_from_structured_download_source(
                            vendor=self.vendor,
                            plugin_name=self.name,
                            source_url=ajax_response.url,
                            html=ajax_response.text,
                            collected_at=collected_at,
                            extractor="edimax-download-list-api",
                        )
                        records.extend(_normalize_edimax_records(seed_url, ajax_records))
            if not ajax_url:
                records.extend(
                    _records_from_structured_download_source(
                        vendor=self.vendor,
                        plugin_name=self.name,
                        source_url=response.url,
                        html=response.text,
                        collected_at=collected_at,
                        extractor=self.structured_extractor,
                    )
                )
            if limit is not None and len(records) >= limit:
                break
        return CollectionBatch(records=unique_records(records), sources=sources).limited(limit)

    def discover_seed_urls(
        self,
        http_client,
        discovery_urls: Optional[List[str]] = None,
        query: Optional[str] = None,
        limit: Optional[int] = None,
    ) -> List[ProductSeed]:
        search_seeds = self._discover_search_result_seeds(http_client, query=query, limit=limit)
        if search_seeds and not discovery_urls:
            return _merge_seeds(search_seeds, limit=limit)
        structured = super().discover_seed_urls(
            http_client,
            discovery_urls=discovery_urls,
            query=query,
            limit=limit,
        )
        return _merge_seeds(search_seeds, structured, limit=limit)

    def _discover_search_result_seeds(self, http_client, query: Optional[str], limit: Optional[int]) -> List[ProductSeed]:
        if not hasattr(http_client, "session"):
            return []
        collected_at = utc_now_iso()
        terms = [query] if query else self.support_search_terms
        seeds: Dict[str, ProductSeed] = {}
        for term in terms:
            if not term:
                continue
            try:
                raw = http_client.session.post(
                    "https://www.edimax.com/edimax/web/search_result/data/edimax/global/search_result/",
                    data={"dw_sn_key": term},
                    timeout=getattr(http_client, "timeout", 30.0),
                    allow_redirects=True,
                )
            except Exception:
                continue
            for seed in _edimax_search_result_seeds(
                vendor=self.vendor,
                plugin_name=self.name,
                source_url=raw.url,
                html=raw.text or "",
                search_term=term,
                collected_at=collected_at,
            ):
                previous = seeds.get(seed.seed_url)
                if previous is None or seed.confidence > previous.confidence:
                    seeds[seed.seed_url] = seed
                if limit is not None and len(seeds) >= limit:
                    return list(seeds.values())[:limit]
        return sorted(seeds.values(), key=lambda seed: (-seed.confidence, seed.seed_url))


class AvmCollector(DirectoryIndexFirmwareCollector):
    name = "avm"
    vendor = "AVM"
    structured_extractor = "avm-download-page"
    directory_extractor = "avm-directory-index"
    homepage = "https://en.avm.de/service/downloads/"
    default_seed_urls = [
        "https://en.avm.de/service/downloads/",
        "https://download.avm.de/",
    ]
    default_discovery_urls = [
        "https://en.avm.de/service/downloads/",
        "https://download.avm.de/",
    ]
    seed_url_patterns = [
        r"avm\.de/.*/service/downloads",
        r"download\.avm\.de/.+",
    ]


BUILTIN_COLLECTORS = [
    TPLinkCollector,
    NetgearCollector,
    DLinkCollector,
    AsusCollector,
    ZyxelCollector,
    LinksysCollector,
    BelkinCollector,
    TrendnetCollector,
    TendaCollector,
    TotolinkCollector,
    GlinetCollector,
    MercusysCollector,
    PlanetCollector,
    CudyCollector,
    HikvisionCollector,
    UbiquitiCollector,
    MikrotikCollector,
    SynologyCollector,
    QnapCollector,
    DraytekCollector,
    BuffaloCollector,
    EdimaxCollector,
    AvmCollector,
]
