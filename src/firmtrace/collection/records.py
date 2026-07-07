"""Collection-facing records for firmware metadata ingestion."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
import json
import re
from typing import Any, Dict, Iterable, List, Optional, Sequence
from urllib.parse import urlparse

from firmtrace.ids import make_firmware_id, make_product_id, make_vendor_id

_SHA256_RE = re.compile(r"^[A-Fa-f0-9]{64}$")


class RecordValidationError(ValueError):
    """Raised when a collection record cannot be persisted safely."""

    def __init__(self, errors: Sequence[str]):
        self.errors = list(errors)
        super().__init__("\n".join(self.errors))


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


@dataclass(frozen=True)
class CollectionSource:
    """One fetched source page or API response used during collection."""

    plugin_name: str
    vendor: str
    source_url: str
    retrieved_at: str
    http_status: Optional[int] = None
    content_type: Optional[str] = None
    content_sha256: Optional[str] = None
    raw_excerpt: Optional[str] = None
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class FirmwareRecord:
    """A normalized firmware metadata record emitted by a collector plugin."""

    vendor: str
    product: str
    model: str
    firmware_version: str
    download_url: str
    release_date: Optional[str] = None
    sha256: Optional[str] = None
    file_size: Optional[int] = None
    collected_at: str = field(default_factory=utc_now_iso)
    source_url: Optional[str] = None
    source_type: str = "vendor_page"
    plugin_name: Optional[str] = None
    provenance: Dict[str, Any] = field(default_factory=dict)
    raw_metadata: Dict[str, Any] = field(default_factory=dict)

    @property
    def record_id(self) -> str:
        vendor_id = make_vendor_id(self.vendor)
        product_id = make_product_id(vendor_id, self.product)
        return make_firmware_id(
            vendor_id,
            product_id,
            self.firmware_version,
            self.download_url,
        )

    @property
    def normalized_sha256(self) -> Optional[str]:
        return self.sha256.lower() if self.sha256 else None

    def validate(self) -> None:
        errors: List[str] = []
        _require(errors, "vendor", self.vendor)
        _require(errors, "product", self.product)
        _require(errors, "model", self.model)
        _require(errors, "firmware_version", self.firmware_version)
        _require(errors, "download_url", self.download_url)
        _validate_url(errors, "download_url", self.download_url)
        if self.source_url:
            _validate_url(errors, "source_url", self.source_url)
        if self.release_date:
            _validate_date(errors, "release_date", self.release_date)
        if self.sha256 and not _SHA256_RE.match(self.sha256):
            errors.append("sha256 must be a 64-character hexadecimal digest")
        if self.file_size is not None and (
            isinstance(self.file_size, bool)
            or not isinstance(self.file_size, int)
            or self.file_size < 0
        ):
            errors.append("file_size must be a non-negative integer")
        _validate_timestamp(errors, "collected_at", self.collected_at)
        if errors:
            raise RecordValidationError(errors)

    def to_dict(self) -> Dict[str, Any]:
        data = asdict(self)
        data["record_id"] = self.record_id
        data["sha256"] = self.normalized_sha256
        return data

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), sort_keys=True)

    @classmethod
    def from_mapping(cls, data: Dict[str, Any]) -> "FirmwareRecord":
        allowed = {
            "vendor",
            "product",
            "model",
            "firmware_version",
            "download_url",
            "release_date",
            "sha256",
            "file_size",
            "collected_at",
            "source_url",
            "source_type",
            "plugin_name",
            "provenance",
            "raw_metadata",
        }
        kwargs = {key: data[key] for key in allowed if key in data}
        if "model" not in kwargs and "product" in kwargs:
            kwargs["model"] = kwargs["product"]
        return cls(**kwargs)


@dataclass(frozen=True)
class CollectionBatch:
    """Records and provenance emitted by one plugin invocation."""

    records: List[FirmwareRecord]
    sources: List[CollectionSource] = field(default_factory=list)

    def limited(self, limit: Optional[int]) -> "CollectionBatch":
        if limit is None:
            return self
        return CollectionBatch(records=self.records[:limit], sources=self.sources)


def unique_records(records: Iterable[FirmwareRecord]) -> List[FirmwareRecord]:
    seen = set()
    unique: List[FirmwareRecord] = []
    for record in records:
        key = (record.vendor.casefold(), record.download_url)
        if key in seen:
            continue
        seen.add(key)
        unique.append(record)
    return unique


def _require(errors: List[str], field_name: str, value: object) -> None:
    if value is None or value == "":
        errors.append(f"{field_name} is required")


def _validate_url(errors: List[str], field_name: str, value: str) -> None:
    if not isinstance(value, str):
        errors.append(f"{field_name} must be an absolute URL")
        return
    parsed = urlparse(value)
    if parsed.scheme not in {"http", "https", "ftp"} or not parsed.netloc:
        errors.append(f"{field_name} must be an absolute URL")


def _validate_date(errors: List[str], field_name: str, value: str) -> None:
    if not isinstance(value, str):
        errors.append(f"{field_name} must use YYYY-MM-DD")
        return
    try:
        datetime.strptime(value, "%Y-%m-%d")
    except ValueError:
        errors.append(f"{field_name} must use YYYY-MM-DD")


def _validate_timestamp(errors: List[str], field_name: str, value: str) -> None:
    if not isinstance(value, str):
        errors.append(f"{field_name} must be an ISO-8601 timestamp")
        return
    normalized = value[:-1] + "+00:00" if value.endswith("Z") else value
    try:
        datetime.fromisoformat(normalized)
    except ValueError:
        errors.append(f"{field_name} must be an ISO-8601 timestamp")
