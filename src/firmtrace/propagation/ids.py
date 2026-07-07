"""Stable node identifiers for the propagation graph."""

from __future__ import annotations

import re
from typing import Optional

_SAFE_RE = re.compile(r"[^a-z0-9_.:-]+")


def vendor_node_id(vendor: str) -> str:
    return f"vendor:{_slug(vendor)}"


def product_node_id(vendor: str, product: str, model: Optional[str] = None) -> str:
    parts = [_slug(vendor), _slug(product)]
    if model:
        parts.append(_slug(model))
    return "product:" + ":".join(parts)


def firmware_node_id(record_id: str) -> str:
    return f"firmware:{record_id}"


def component_node_id(canonical_id: str) -> str:
    return f"component:{_slug(canonical_id)}"


def component_version_node_id(canonical_id: str, version: str) -> str:
    return f"component_version:{_slug(canonical_id)}:{_slug(version or 'unknown')}"


def cve_node_id(vulnerability_id: str) -> str:
    return f"cve:{vulnerability_id.upper()}"


def _slug(value: str) -> str:
    normalized = value.strip().casefold().replace(" ", "_")
    normalized = _SAFE_RE.sub("_", normalized)
    return normalized.strip("_") or "unknown"
