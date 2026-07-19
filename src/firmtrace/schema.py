"""Normalized schema models and validation for the FIRMTRACE dataset."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import date, datetime
from numbers import Real
import re
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence
from urllib.parse import urlparse

SCHEMA_VERSION = "0.2.0"

EVIDENCE_TYPES = {
    "sbom",
    "package_manifest",
    "binary_string",
    "file_path",
    "signature",
    "manual",
}

MAPPING_STATUSES = {
    "SKIPPED",
    "AMBIGUOUS_IDENTITY",
    "VERSION_RANGE_MATCH",
    "CONTEXT_UNKNOWN",
    "CONTEXT_INCOMPATIBLE",
    "CONTEXT_COMPATIBLE",
    "VALIDATED_EXPOSURE",
    "VALIDATED_NOT_AFFECTED",
    "AMBIGUOUS",
    "CONFIGURATION_RELATED",
}

EVOLUTION_RELATIONS = {
    "supersedes",
    "same_release",
    "repackage_of",
    "variant_of",
}

_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")
_SHA256_RE = re.compile(r"^[A-Fa-f0-9]{64}$")


class ValidationError(ValueError):
    """Raised when a FIRMTRACE dataset or record violates the schema."""

    def __init__(self, errors: Sequence[str]):
        self.errors = list(errors)
        super().__init__("\n".join(self.errors))


@dataclass(frozen=True)
class SourceRef:
    """Provenance pointer for a record-level claim."""

    source_type: str
    locator: str
    observed_at: Optional[str] = None
    retrieved_at: Optional[str] = None
    confidence: Optional[float] = None
    metadata: Dict[str, Any] = field(default_factory=dict)

    def validate(self, path: str) -> List[str]:
        errors: List[str] = []
        _require(errors, path, "source_type", self.source_type)
        _require(errors, path, "locator", self.locator)
        _validate_optional_timestamp(errors, path, "observed_at", self.observed_at)
        _validate_optional_timestamp(errors, path, "retrieved_at", self.retrieved_at)
        _validate_optional_confidence(errors, path, "confidence", self.confidence)
        return errors


@dataclass(frozen=True)
class Vendor:
    vendor_id: str
    name: str
    aliases: List[str] = field(default_factory=list)
    homepage: Optional[str] = None
    country: Optional[str] = None
    source_refs: List[SourceRef] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)

    def validate(self, path: str) -> List[str]:
        errors: List[str] = []
        _require(errors, path, "vendor_id", self.vendor_id)
        _require(errors, path, "name", self.name)
        _validate_optional_url(errors, path, "homepage", self.homepage)
        _validate_source_refs(errors, path, self.source_refs)
        return errors


@dataclass(frozen=True)
class Product:
    product_id: str
    vendor_id: str
    name: str
    model: Optional[str] = None
    category: Optional[str] = None
    aliases: List[str] = field(default_factory=list)
    source_refs: List[SourceRef] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)

    def validate(self, path: str) -> List[str]:
        errors: List[str] = []
        _require(errors, path, "product_id", self.product_id)
        _require(errors, path, "vendor_id", self.vendor_id)
        _require(errors, path, "name", self.name)
        _validate_source_refs(errors, path, self.source_refs)
        return errors


@dataclass(frozen=True)
class FirmwareRelease:
    firmware_id: str
    vendor_id: str
    product_id: str
    version: str
    release_date: Optional[str] = None
    download_url: Optional[str] = None
    file_name: Optional[str] = None
    size_bytes: Optional[int] = None
    sha256: Optional[str] = None
    collected_at: Optional[str] = None
    source_refs: List[SourceRef] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)

    def validate(self, path: str) -> List[str]:
        errors: List[str] = []
        _require(errors, path, "firmware_id", self.firmware_id)
        _require(errors, path, "vendor_id", self.vendor_id)
        _require(errors, path, "product_id", self.product_id)
        _require(errors, path, "version", self.version)
        if not self.download_url and not self.sha256:
            errors.append(f"{path}: at least one of download_url or sha256 is required")
        _validate_optional_date(errors, path, "release_date", self.release_date)
        _validate_optional_url(errors, path, "download_url", self.download_url)
        _validate_optional_sha256(errors, path, "sha256", self.sha256)
        _validate_optional_timestamp(errors, path, "collected_at", self.collected_at)
        if self.size_bytes is not None and (
            isinstance(self.size_bytes, bool)
            or not isinstance(self.size_bytes, int)
            or self.size_bytes < 0
        ):
            errors.append(f"{path}.size_bytes must be a non-negative integer")
        _validate_source_refs(errors, path, self.source_refs)
        return errors


@dataclass(frozen=True)
class ComponentVersion:
    component_version_id: str
    name: str
    version: str
    ecosystem: str
    purl: Optional[str] = None
    cpe: Optional[str] = None
    aliases: List[str] = field(default_factory=list)
    source_refs: List[SourceRef] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)

    def validate(self, path: str) -> List[str]:
        errors: List[str] = []
        _require(errors, path, "component_version_id", self.component_version_id)
        _require(errors, path, "name", self.name)
        _require(errors, path, "version", self.version)
        _require(errors, path, "ecosystem", self.ecosystem)
        _validate_source_refs(errors, path, self.source_refs)
        return errors


@dataclass(frozen=True)
class ComponentOccurrence:
    occurrence_id: str
    firmware_id: str
    component_version_id: str
    evidence_type: str
    confidence: float
    path: Optional[str] = None
    extractor: Optional[str] = None
    extracted_at: Optional[str] = None
    source_refs: List[SourceRef] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)

    def validate(self, path: str) -> List[str]:
        errors: List[str] = []
        _require(errors, path, "occurrence_id", self.occurrence_id)
        _require(errors, path, "firmware_id", self.firmware_id)
        _require(errors, path, "component_version_id", self.component_version_id)
        _require(errors, path, "evidence_type", self.evidence_type)
        if self.evidence_type and self.evidence_type not in EVIDENCE_TYPES:
            errors.append(
                f"{path}.evidence_type must be one of {sorted(EVIDENCE_TYPES)}"
            )
        _validate_confidence(errors, path, "confidence", self.confidence)
        _validate_optional_timestamp(errors, path, "extracted_at", self.extracted_at)
        _validate_source_refs(errors, path, self.source_refs)
        return errors


@dataclass(frozen=True)
class Vulnerability:
    vulnerability_id: str
    aliases: List[str] = field(default_factory=list)
    summary: Optional[str] = None
    published_date: Optional[str] = None
    modified_date: Optional[str] = None
    severity: Optional[str] = None
    cvss_score: Optional[float] = None
    source_refs: List[SourceRef] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)

    def validate(self, path: str) -> List[str]:
        errors: List[str] = []
        _require(errors, path, "vulnerability_id", self.vulnerability_id)
        if self.vulnerability_id and self.vulnerability_id.startswith("CVE-"):
            _validate_cve(errors, path, "vulnerability_id", self.vulnerability_id)
        _validate_optional_date(errors, path, "published_date", self.published_date)
        _validate_optional_date(errors, path, "modified_date", self.modified_date)
        if self.cvss_score is not None and (
            isinstance(self.cvss_score, bool)
            or not isinstance(self.cvss_score, Real)
            or not 0.0 <= self.cvss_score <= 10.0
        ):
            errors.append(f"{path}.cvss_score must be in [0.0, 10.0]")
        _validate_source_refs(errors, path, self.source_refs)
        return errors


@dataclass(frozen=True)
class VulnerabilityMapping:
    mapping_id: str
    component_version_id: str
    vulnerability_id: str
    status: str
    confidence: float
    source: str = "unknown"
    introduced_version: Optional[str] = None
    fixed_version: Optional[str] = None
    version_match: Optional[bool] = None
    dependency_conditions: Dict[str, Any] = field(default_factory=dict)
    build_conditions: Dict[str, Any] = field(default_factory=dict)
    runtime_conditions: Dict[str, Any] = field(default_factory=dict)
    platform_conditions: Dict[str, Any] = field(default_factory=dict)
    backport_status: str = "unknown"
    mapping_source: Optional[str] = None
    mapping_source_snapshot: Optional[str] = None
    mapping_source_last_modified: Optional[str] = None
    mapping_reason: Optional[str] = None
    unresolved_conditions: List[str] = field(default_factory=list)
    source_refs: List[SourceRef] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)

    def validate(self, path: str) -> List[str]:
        errors: List[str] = []
        _require(errors, path, "mapping_id", self.mapping_id)
        _require(errors, path, "component_version_id", self.component_version_id)
        _require(errors, path, "vulnerability_id", self.vulnerability_id)
        _require(errors, path, "status", self.status)
        if self.status and self.status not in MAPPING_STATUSES:
            errors.append(f"{path}.status must be one of {sorted(MAPPING_STATUSES)}")
        _validate_confidence(errors, path, "confidence", self.confidence)
        _validate_source_refs(errors, path, self.source_refs)
        return errors


@dataclass(frozen=True)
class FirmwareEvolutionEdge:
    edge_id: str
    from_firmware_id: str
    to_firmware_id: str
    relation: str
    confidence: float = 1.0
    source_refs: List[SourceRef] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)

    def validate(self, path: str) -> List[str]:
        errors: List[str] = []
        _require(errors, path, "edge_id", self.edge_id)
        _require(errors, path, "from_firmware_id", self.from_firmware_id)
        _require(errors, path, "to_firmware_id", self.to_firmware_id)
        _require(errors, path, "relation", self.relation)
        if self.relation and self.relation not in EVOLUTION_RELATIONS:
            errors.append(
                f"{path}.relation must be one of {sorted(EVOLUTION_RELATIONS)}"
            )
        if (
            self.from_firmware_id
            and self.to_firmware_id
            and self.from_firmware_id == self.to_firmware_id
        ):
            errors.append(f"{path}: evolution edge cannot point to itself")
        _validate_confidence(errors, path, "confidence", self.confidence)
        _validate_source_refs(errors, path, self.source_refs)
        return errors


@dataclass(frozen=True)
class FirmtraceDataset:
    vendors: List[Vendor] = field(default_factory=list)
    products: List[Product] = field(default_factory=list)
    firmware_releases: List[FirmwareRelease] = field(default_factory=list)
    component_versions: List[ComponentVersion] = field(default_factory=list)
    component_occurrences: List[ComponentOccurrence] = field(default_factory=list)
    vulnerabilities: List[Vulnerability] = field(default_factory=list)
    vulnerability_mappings: List[VulnerabilityMapping] = field(default_factory=list)
    firmware_evolution_edges: List[FirmwareEvolutionEdge] = field(
        default_factory=list
    )

    def validate(self) -> None:
        """Validate all records and cross-table references."""
        errors: List[str] = []

        _validate_records(errors, "vendors", self.vendors)
        _validate_records(errors, "products", self.products)
        _validate_records(errors, "firmware_releases", self.firmware_releases)
        _validate_records(errors, "component_versions", self.component_versions)
        _validate_records(errors, "component_occurrences", self.component_occurrences)
        _validate_records(errors, "vulnerabilities", self.vulnerabilities)
        _validate_records(errors, "vulnerability_mappings", self.vulnerability_mappings)
        _validate_records(
            errors,
            "firmware_evolution_edges",
            self.firmware_evolution_edges,
        )

        vendor_ids = _unique_ids(errors, "vendors", self.vendors, "vendor_id")
        product_ids = _unique_ids(errors, "products", self.products, "product_id")
        firmware_ids = _unique_ids(
            errors, "firmware_releases", self.firmware_releases, "firmware_id"
        )
        product_vendor_by_id = {
            product.product_id: product.vendor_id for product in self.products
        }
        component_version_ids = _unique_ids(
            errors,
            "component_versions",
            self.component_versions,
            "component_version_id",
        )
        vulnerability_ids = _unique_ids(
            errors, "vulnerabilities", self.vulnerabilities, "vulnerability_id"
        )
        _unique_ids(errors, "component_occurrences", self.component_occurrences, "occurrence_id")
        _unique_ids(errors, "vulnerability_mappings", self.vulnerability_mappings, "mapping_id")
        _unique_ids(errors, "firmware_evolution_edges", self.firmware_evolution_edges, "edge_id")

        for index, product in enumerate(self.products):
            _fk(errors, f"products[{index}].vendor_id", product.vendor_id, vendor_ids)

        for index, release in enumerate(self.firmware_releases):
            _fk(errors, f"firmware_releases[{index}].vendor_id", release.vendor_id, vendor_ids)
            _fk(errors, f"firmware_releases[{index}].product_id", release.product_id, product_ids)
            product_vendor = product_vendor_by_id.get(release.product_id)
            if product_vendor and release.vendor_id != product_vendor:
                errors.append(
                    f"firmware_releases[{index}].vendor_id does not match "
                    f"products[{release.product_id}].vendor_id"
                )

        for index, occurrence in enumerate(self.component_occurrences):
            _fk(
                errors,
                f"component_occurrences[{index}].firmware_id",
                occurrence.firmware_id,
                firmware_ids,
            )
            _fk(
                errors,
                f"component_occurrences[{index}].component_version_id",
                occurrence.component_version_id,
                component_version_ids,
            )

        for index, mapping in enumerate(self.vulnerability_mappings):
            _fk(
                errors,
                f"vulnerability_mappings[{index}].component_version_id",
                mapping.component_version_id,
                component_version_ids,
            )
            _fk(
                errors,
                f"vulnerability_mappings[{index}].vulnerability_id",
                mapping.vulnerability_id,
                vulnerability_ids,
            )

        for index, edge in enumerate(self.firmware_evolution_edges):
            _fk(
                errors,
                f"firmware_evolution_edges[{index}].from_firmware_id",
                edge.from_firmware_id,
                firmware_ids,
            )
            _fk(
                errors,
                f"firmware_evolution_edges[{index}].to_firmware_id",
                edge.to_firmware_id,
                firmware_ids,
            )

        if errors:
            raise ValidationError(errors)

    def to_tables(self) -> Dict[str, List[Dict[str, Any]]]:
        """Return JSON-serializable records keyed by table name."""
        return {
            "vendor": _records(self.vendors),
            "product": _records(self.products),
            "firmware_release": _records(self.firmware_releases),
            "component_version": _records(self.component_versions),
            "component_occurrence": _records(self.component_occurrences),
            "vulnerability": _records(self.vulnerabilities),
            "vulnerability_mapping": _records(self.vulnerability_mappings),
            "firmware_evolution_edge": _records(self.firmware_evolution_edges),
        }


def table_schemas() -> Dict[str, Mapping[str, Any]]:
    """Return a lightweight machine-readable schema summary."""
    return {
        "vendor": {
            "primary_key": "vendor_id",
            "foreign_keys": {},
            "required": ["vendor_id", "name"],
        },
        "product": {
            "primary_key": "product_id",
            "foreign_keys": {"vendor_id": "vendor.vendor_id"},
            "required": ["product_id", "vendor_id", "name"],
        },
        "firmware_release": {
            "primary_key": "firmware_id",
            "foreign_keys": {
                "vendor_id": "vendor.vendor_id",
                "product_id": "product.product_id",
            },
            "required": ["firmware_id", "vendor_id", "product_id", "version"],
        },
        "component_version": {
            "primary_key": "component_version_id",
            "foreign_keys": {},
            "required": ["component_version_id", "name", "version", "ecosystem"],
        },
        "component_occurrence": {
            "primary_key": "occurrence_id",
            "foreign_keys": {
                "firmware_id": "firmware_release.firmware_id",
                "component_version_id": "component_version.component_version_id",
            },
            "required": [
                "occurrence_id",
                "firmware_id",
                "component_version_id",
                "evidence_type",
                "confidence",
            ],
        },
        "vulnerability": {
            "primary_key": "vulnerability_id",
            "foreign_keys": {},
            "required": ["vulnerability_id"],
        },
        "vulnerability_mapping": {
            "primary_key": "mapping_id",
            "foreign_keys": {
                "component_version_id": "component_version.component_version_id",
                "vulnerability_id": "vulnerability.vulnerability_id",
            },
            "required": [
                "mapping_id",
                "component_version_id",
                "vulnerability_id",
                "status",
                "confidence",
            ],
        },
        "firmware_evolution_edge": {
            "primary_key": "edge_id",
            "foreign_keys": {
                "from_firmware_id": "firmware_release.firmware_id",
                "to_firmware_id": "firmware_release.firmware_id",
            },
            "required": [
                "edge_id",
                "from_firmware_id",
                "to_firmware_id",
                "relation",
            ],
        },
    }


def _records(items: Iterable[Any]) -> List[Dict[str, Any]]:
    return [asdict(item) for item in items]


def _validate_records(errors: List[str], table: str, records: Sequence[Any]) -> None:
    for index, record in enumerate(records):
        errors.extend(record.validate(f"{table}[{index}]"))


def _unique_ids(
    errors: List[str],
    table: str,
    records: Sequence[Any],
    field_name: str,
) -> set:
    seen = set()
    duplicates = set()
    for record in records:
        value = getattr(record, field_name)
        if value in seen:
            duplicates.add(value)
        seen.add(value)
    for value in sorted(duplicates):
        errors.append(f"{table}.{field_name} has duplicate value: {value}")
    return seen


def _fk(errors: List[str], field_path: str, value: str, allowed: set) -> None:
    if value and value not in allowed:
        errors.append(f"{field_path} references unknown ID: {value}")


def _require(errors: List[str], path: str, field_name: str, value: object) -> None:
    if value is None or value == "":
        errors.append(f"{path}.{field_name} is required")


def _validate_source_refs(
    errors: List[str],
    path: str,
    source_refs: Sequence[SourceRef],
) -> None:
    for index, source_ref in enumerate(source_refs):
        errors.extend(source_ref.validate(f"{path}.source_refs[{index}]"))


def _validate_optional_url(
    errors: List[str],
    path: str,
    field_name: str,
    value: Optional[str],
) -> None:
    if not value:
        return
    if not isinstance(value, str):
        errors.append(f"{path}.{field_name} must be an absolute URL")
        return
    parsed = urlparse(value)
    if parsed.scheme not in {"http", "https", "ftp"} or not parsed.netloc:
        errors.append(f"{path}.{field_name} must be an absolute URL")


def _validate_optional_date(
    errors: List[str],
    path: str,
    field_name: str,
    value: Optional[str],
) -> None:
    if not value:
        return
    try:
        date.fromisoformat(value)
    except (TypeError, ValueError):
        errors.append(f"{path}.{field_name} must use YYYY-MM-DD")


def _validate_optional_timestamp(
    errors: List[str],
    path: str,
    field_name: str,
    value: Optional[str],
) -> None:
    if not value:
        return
    if not isinstance(value, str):
        errors.append(f"{path}.{field_name} must be an ISO-8601 timestamp")
        return
    normalized = value[:-1] + "+00:00" if value.endswith("Z") else value
    try:
        datetime.fromisoformat(normalized)
    except ValueError:
        errors.append(f"{path}.{field_name} must be an ISO-8601 timestamp")


def _validate_optional_sha256(
    errors: List[str],
    path: str,
    field_name: str,
    value: Optional[str],
) -> None:
    if value and (not isinstance(value, str) or not _SHA256_RE.match(value)):
        errors.append(f"{path}.{field_name} must be a 64-character SHA-256 hex digest")


def _validate_cve(
    errors: List[str],
    path: str,
    field_name: str,
    value: str,
) -> None:
    if not isinstance(value, str) or not _CVE_RE.match(value):
        errors.append(f"{path}.{field_name} must match CVE-YYYY-NNNN")


def _validate_confidence(
    errors: List[str],
    path: str,
    field_name: str,
    value: float,
) -> None:
    if (
        value is None
        or isinstance(value, bool)
        or not isinstance(value, Real)
        or not 0.0 <= value <= 1.0
    ):
        errors.append(f"{path}.{field_name} must be in [0.0, 1.0]")


def _validate_optional_confidence(
    errors: List[str],
    path: str,
    field_name: str,
    value: Optional[float],
) -> None:
    if value is not None:
        _validate_confidence(errors, path, field_name, value)
