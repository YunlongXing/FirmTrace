"""Product seed discovery for vendor firmware collectors."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
import gzip
import re
import warnings
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple
from urllib.parse import parse_qs, unquote, urljoin, urlparse
from xml.etree import ElementTree

try:
    from bs4 import BeautifulSoup, XMLParsedAsHTMLWarning
except ImportError:  # pragma: no cover - exercised on older distro bs4 builds.
    from bs4 import BeautifulSoup

    try:
        from bs4._warnings import XMLParsedAsHTMLWarning
    except ImportError:
        XMLParsedAsHTMLWarning = UserWarning

from firmtrace.collection.records import utc_now_iso


@dataclass(frozen=True)
class ProductSeed:
    """A product/support page that can be used as a firmware collection seed."""

    vendor: str
    plugin_name: str
    seed_url: str
    source_url: str
    collected_at: str
    product: Optional[str] = None
    model: Optional[str] = None
    confidence: float = 0.0
    discovery_method: str = "generic"
    provenance: Dict[str, Any] = field(default_factory=dict)
    raw_metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class SeedDiscoveryConfig:
    """Vendor-specific URL patterns for product seed discovery."""

    discovery_urls: Sequence[str]
    seed_url_patterns: Sequence[str]
    sitemap_url_patterns: Sequence[str] = (r"\.xml(?:\.gz)?(?:$|\?)", r"sitemap")
    positive_terms: Sequence[str] = ("firmware", "download", "support", "driver", "bios")
    negative_terms: Sequence[str] = (
        "manual",
        "guide",
        "brochure",
        "datasheet",
        "privacy",
        "warranty",
        "license",
        "contact",
    )
    max_sources: int = 40


def discover_product_seeds(
    *,
    vendor: str,
    plugin_name: str,
    http_client,
    config: SeedDiscoveryConfig,
    seed_urls: Optional[List[str]] = None,
    query: Optional[str] = None,
    limit: Optional[int] = None,
    collected_at: Optional[str] = None,
) -> List[ProductSeed]:
    """Discover product seed URLs from vendor sitemaps, HTML pages, or JSON-like text."""

    collected_at = collected_at or utc_now_iso()
    queue = list(seed_urls or config.discovery_urls)
    visited = set()
    seeds: Dict[str, ProductSeed] = {}

    while queue and len(visited) < config.max_sources:
        source_url = queue.pop(0)
        if source_url in visited:
            continue
        visited.add(source_url)
        try:
            response = http_client.get(source_url)
        except Exception:
            continue
        text = response.text or _decode_content(response.content)
        if response.status_code >= 400 or not text:
            continue

        links = _links_from_source(response.url, text)
        for link_url, link_text, method in links:
            if _matches_any(link_url, config.sitemap_url_patterns) and link_url not in visited:
                queue.append(link_url)
                continue
            candidate = _candidate_seed(
                vendor=vendor,
                plugin_name=plugin_name,
                source_url=response.url,
                link_url=link_url,
                link_text=link_text,
                method=method,
                config=config,
                query=query,
                collected_at=collected_at,
            )
            if candidate is None:
                continue
            previous = seeds.get(candidate.seed_url)
            if previous is None or candidate.confidence > previous.confidence:
                seeds[candidate.seed_url] = candidate
        if limit is not None and len(seeds) >= limit:
            break

    result = sorted(seeds.values(), key=lambda item: (-item.confidence, item.vendor, item.seed_url))
    return result[:limit] if limit is not None else result


def seed_urls(seeds: Iterable[ProductSeed]) -> List[str]:
    """Return discovered seed URLs without duplicates, preserving order."""

    seen = set()
    urls: List[str] = []
    for seed in seeds:
        if seed.seed_url in seen:
            continue
        seen.add(seed.seed_url)
        urls.append(seed.seed_url)
    return urls


def seeds_to_json_lines(seeds: Iterable[ProductSeed]) -> str:
    import json

    return "\n".join(json.dumps(seed.to_dict(), sort_keys=True) for seed in seeds)


def _candidate_seed(
    *,
    vendor: str,
    plugin_name: str,
    source_url: str,
    link_url: str,
    link_text: str,
    method: str,
    config: SeedDiscoveryConfig,
    query: Optional[str],
    collected_at: str,
) -> Optional[ProductSeed]:
    if not _matches_any(link_url, config.seed_url_patterns):
        return None

    context = f"{link_url} {link_text}".casefold()
    if query and query.casefold() not in context:
        return None
    if any(term.casefold() in context for term in config.negative_terms):
        return None

    confidence = _seed_confidence(link_url, link_text, config)
    product = _infer_product_from_seed_url(link_url) or _clean_label(link_text)
    model = _infer_model(link_url, link_text) or product
    return ProductSeed(
        vendor=vendor,
        plugin_name=plugin_name,
        seed_url=link_url,
        source_url=source_url,
        collected_at=collected_at,
        product=product,
        model=model,
        confidence=confidence,
        discovery_method=method,
        provenance={"patterns": list(config.seed_url_patterns)},
        raw_metadata={"link_text": _clean_label(link_text)},
    )


def _links_from_source(source_url: str, text: str) -> List[Tuple[str, str, str]]:
    stripped = text.lstrip()
    if stripped.startswith("<"):
        xml_links = _links_from_xml(source_url, text)
        if xml_links:
            return xml_links
    html_links = _links_from_html(source_url, text)
    if html_links:
        return html_links
    return _links_from_text(source_url, text)


def _decode_content(content: bytes) -> str:
    if not content:
        return ""
    if content.startswith(b"\x1f\x8b"):
        try:
            content = gzip.decompress(content)
        except OSError:
            pass
    return content.decode("utf-8", errors="ignore")


def _links_from_xml(source_url: str, text: str) -> List[Tuple[str, str, str]]:
    try:
        root = ElementTree.fromstring(text.encode("utf-8"))
    except ElementTree.ParseError:
        return []
    links = []
    for node in root.iter():
        if _strip_namespace(node.tag) != "loc" or not node.text:
            continue
        url = urljoin(source_url, node.text.strip())
        links.append((url, "", "sitemap"))
    return links


def _links_from_html(source_url: str, text: str) -> List[Tuple[str, str, str]]:
    with warnings.catch_warnings():
        warnings.filterwarnings("ignore", category=XMLParsedAsHTMLWarning)
        soup = BeautifulSoup(text, "html.parser")
    links = []
    for node in soup.find_all("a", href=True):
        links.append((urljoin(source_url, node.get("href", "")), node.get_text(" ", strip=True), "html"))
    return links


def _links_from_text(source_url: str, text: str) -> List[Tuple[str, str, str]]:
    del source_url
    pattern = re.compile(r"https?://[^\s\"'<>]+")
    return [(match.group(0).rstrip("),.;"), "", "text") for match in pattern.finditer(text)]


def _matches_any(value: str, patterns: Sequence[str]) -> bool:
    return any(re.search(pattern, value, re.I) for pattern in patterns)


def _seed_confidence(url: str, text: str, config: SeedDiscoveryConfig) -> float:
    context = f"{url} {text}".casefold()
    confidence = 0.62
    if "firmware" in context:
        confidence += 0.18
    if any(term.casefold() in context for term in config.positive_terms):
        confidence += 0.10
    if _infer_model(url, text):
        confidence += 0.06
    return round(min(confidence, 0.98), 4)


def _infer_product_from_seed_url(url: str) -> Optional[str]:
    parsed = urlparse(url)
    params = parse_qs(parsed.query)
    for key in ("model", "m", "product", "model2Name"):
        if params.get(key):
            return _slug_to_label(params[key][0])
    parts = [part for part in parsed.path.split("/") if part]
    ignored = {
        "us",
        "uk",
        "en",
        "en-us",
        "en-gb",
        "support",
        "download",
        "downloads",
        "product",
        "products",
        "helpdesk_bios",
        "supportonly",
        "kb",
        "article",
    }
    for part in reversed(parts):
        lowered = part.casefold()
        if lowered in ignored or lowered.isdigit() or re.fullmatch(r"\d+[-_][a-z]{2,5}", lowered):
            continue
        if lowered.endswith(".aspx") or lowered.endswith(".html"):
            continue
        label = _slug_to_label(part)
        if label:
            return label
    return None


def _infer_model(url: str, text: str) -> Optional[str]:
    parsed = urlparse(url)
    params = parse_qs(parsed.query)
    for key in ("model", "m", "sku", "product", "model2Name"):
        if params.get(key):
            return _slug_to_label(params[key][0]).replace(" ", "-")
    decoded = unquote(f"{url} {text}")
    patterns = [
        r"\b([A-Z]{1,8}[-_ ]?[A-Z0-9]{2,16}(?:[-_ ]?[A-Z0-9]{1,8})?)\b",
        r"\b(Archer[-_ ]?[A-Z0-9]+)\b",
        r"\b(RT[-_ ][A-Z0-9]+)\b",
        r"\b(DIR[-_ ][A-Z0-9]+)\b",
        r"\b(WRT[-_ ][A-Z0-9]+)\b",
    ]
    for pattern in patterns:
        for match in re.finditer(pattern, decoded, re.I):
            candidate = match.group(1).replace("_", "-").strip(" -_")
            if any(char.isdigit() for char in candidate):
                return candidate
    return None


def _slug_to_label(value: str) -> str:
    decoded = unquote(value).strip("/")
    decoded = re.sub(r"\.[a-z0-9]+$", "", decoded, flags=re.I)
    decoded = decoded.replace("_", "-")
    decoded = re.sub(r"[-\s]+", " ", decoded)
    return decoded.strip()


def _clean_label(value: str) -> Optional[str]:
    cleaned = re.sub(r"\s+", " ", value or "").strip()
    return cleaned[:120] or None


def _strip_namespace(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]
