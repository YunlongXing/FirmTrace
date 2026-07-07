"""Deterministic identifier helpers for FIRMTRACE records."""

from __future__ import annotations

import hashlib
import re
import unicodedata
from typing import Iterable

_ALLOWED_PREFIXES = {
    "ven",
    "prod",
    "fw",
    "compver",
    "occ",
    "map",
    "edge",
}


def normalize_key_part(value: object) -> str:
    """Normalize one semantic key part for deterministic ID generation."""
    text = unicodedata.normalize("NFKC", str(value)).casefold().strip()
    text = re.sub(r"\s+", " ", text)
    return text


def slugify(value: object, max_length: int = 32) -> str:
    """Create a short readable slug for IDs."""
    text = normalize_key_part(value)
    text = re.sub(r"[^a-z0-9]+", "-", text)
    text = text.strip("-")
    if not text:
        return "unknown"
    return text[:max_length].strip("-") or "unknown"


def stable_id(prefix: str, parts: Iterable[object]) -> str:
    """Build a deterministic ID from a prefix and semantic key parts."""
    if prefix not in _ALLOWED_PREFIXES:
        raise ValueError(f"unsupported ID prefix: {prefix}")

    normalized_parts = [normalize_key_part(part) for part in parts]
    if not normalized_parts or any(part == "" for part in normalized_parts):
        raise ValueError("stable IDs require non-empty key parts")

    key = "\x1f".join(normalized_parts)
    digest = hashlib.sha256(key.encode("utf-8")).hexdigest()[:16]
    return f"{prefix}_{slugify(normalized_parts[-1])}_{digest}"


def make_vendor_id(vendor_name: str) -> str:
    return stable_id("ven", [vendor_name])


def make_product_id(vendor_id: str, product_name: str) -> str:
    return stable_id("prod", [vendor_id, product_name])


def make_firmware_id(
    vendor_id: str,
    product_id: str,
    version: str,
    content_sha256_or_url: str,
) -> str:
    return stable_id("fw", [vendor_id, product_id, version, content_sha256_or_url])


def make_component_version_id(name: str, version: str, ecosystem: str) -> str:
    return stable_id("compver", [ecosystem, name, version])


def make_component_occurrence_id(
    firmware_id: str,
    component_version_id: str,
    evidence_locator: str,
) -> str:
    return stable_id("occ", [firmware_id, component_version_id, evidence_locator])


def make_vulnerability_mapping_id(
    component_version_id: str,
    vulnerability_id: str,
    source: str = "unknown",
) -> str:
    return stable_id("map", [component_version_id, vulnerability_id, source])


def make_evolution_edge_id(
    from_firmware_id: str,
    to_firmware_id: str,
    relation: str,
) -> str:
    return stable_id("edge", [from_firmware_id, to_firmware_id, relation])
