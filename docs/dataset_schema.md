# Dataset Schema

## Version

Current schema version: `0.1.0`

The schema is normalized around the longitudinal chain:

```text
vendor -> product -> firmware_release -> component_occurrence
component_occurrence -> component_version -> vulnerability_mapping -> vulnerability
```

## Identifier Policy

FIRMTRACE uses stable, deterministic IDs. IDs are generated from normalized
semantic keys and a short SHA-256 digest. For example, a firmware release ID is
derived from vendor, product, version, and SHA-256 when available.

This makes independently regenerated records joinable across pipeline runs
without relying on database auto-increment IDs.

## Tables

### `vendor`

Represents an organization that publishes firmware.

Required fields:

- `vendor_id`
- `name`

Important optional fields:

- `aliases`
- `homepage`
- `country`
- `source_refs`

### `product`

Represents a vendor product or model line.

Required fields:

- `product_id`
- `vendor_id`
- `name`

Foreign keys:

- `vendor_id -> vendor.vendor_id`

### `firmware_release`

Represents a downloadable or observed firmware release.

Required fields:

- `firmware_id`
- `vendor_id`
- `product_id`
- `version`

At least one of `download_url` or `sha256` must be present.

Foreign keys:

- `vendor_id -> vendor.vendor_id`
- `product_id -> product.product_id`

### `component_version`

Represents a normalized component at a specific version.

Required fields:

- `component_version_id`
- `name`
- `version`
- `ecosystem`

Optional identity fields:

- `purl`
- `cpe`
- `aliases`

### `component_occurrence`

Represents evidence that a component version appears in a firmware release.

Required fields:

- `occurrence_id`
- `firmware_id`
- `component_version_id`
- `evidence_type`
- `confidence`

Foreign keys:

- `firmware_id -> firmware_release.firmware_id`
- `component_version_id -> component_version.component_version_id`

### `vulnerability`

Represents a vulnerability, usually a CVE.

Required fields:

- `vulnerability_id`

Important optional fields:

- `aliases`
- `summary`
- `published_date`
- `modified_date`
- `severity`
- `cvss_score`

### `vulnerability_mapping`

Represents evidence that a component version is affected, fixed, or unknown for
a vulnerability.

Required fields:

- `mapping_id`
- `component_version_id`
- `vulnerability_id`
- `status`
- `confidence`

Foreign keys:

- `component_version_id -> component_version.component_version_id`
- `vulnerability_id -> vulnerability.vulnerability_id`

### `firmware_evolution_edge`

Represents a relationship between two firmware releases for longitudinal
tracking.

Required fields:

- `edge_id`
- `from_firmware_id`
- `to_firmware_id`
- `relation`

Foreign keys:

- `from_firmware_id -> firmware_release.firmware_id`
- `to_firmware_id -> firmware_release.firmware_id`

Common relations:

- `supersedes`
- `same_release`
- `repackage_of`
- `variant_of`

## Validation Invariants

The Phase 1 validator checks:

- required fields are present
- dates are ISO `YYYY-MM-DD`
- timestamps are ISO-8601
- SHA-256 values are lowercase or uppercase hexadecimal strings
- CVE IDs match `CVE-YYYY-NNNN...`
- confidence values are in `[0.0, 1.0]`
- foreign keys resolve across tables
- IDs are unique within each table

## Minimal Example

```python
from firmtrace import (
    ComponentOccurrence,
    ComponentVersion,
    FirmtraceDataset,
    FirmwareRelease,
    Product,
    SourceRef,
    Vendor,
    Vulnerability,
    VulnerabilityMapping,
    make_component_occurrence_id,
    make_component_version_id,
    make_firmware_id,
    make_product_id,
    make_vendor_id,
    make_vulnerability_mapping_id,
)

vendor_id = make_vendor_id("Example Networks")
product_id = make_product_id(vendor_id, "EdgeCam 1000")
firmware_id = make_firmware_id(
    vendor_id,
    product_id,
    "1.0.0",
    "0" * 64,
)
component_version_id = make_component_version_id("openssl", "1.0.1u", "generic")

dataset = FirmtraceDataset(
    vendors=[Vendor(vendor_id=vendor_id, name="Example Networks")],
    products=[Product(product_id=product_id, vendor_id=vendor_id, name="EdgeCam 1000")],
    firmware_releases=[
        FirmwareRelease(
            firmware_id=firmware_id,
            vendor_id=vendor_id,
            product_id=product_id,
            version="1.0.0",
            release_date="2016-04-01",
            sha256="0" * 64,
            source_refs=[SourceRef(source_type="vendor_page", locator="https://example.test/fw")],
        )
    ],
    component_versions=[
        ComponentVersion(
            component_version_id=component_version_id,
            name="openssl",
            version="1.0.1u",
            ecosystem="generic",
        )
    ],
    component_occurrences=[
        ComponentOccurrence(
            occurrence_id=make_component_occurrence_id(firmware_id, component_version_id, "/usr/bin/openssl"),
            firmware_id=firmware_id,
            component_version_id=component_version_id,
            evidence_type="binary_string",
            path="/usr/bin/openssl",
            confidence=0.82,
        )
    ],
    vulnerabilities=[Vulnerability(vulnerability_id="CVE-2016-2107")],
    vulnerability_mappings=[
        VulnerabilityMapping(
            mapping_id=make_vulnerability_mapping_id(component_version_id, "CVE-2016-2107"),
            component_version_id=component_version_id,
            vulnerability_id="CVE-2016-2107",
            status="affected",
            confidence=0.91,
        )
    ],
)

dataset.validate()
```
