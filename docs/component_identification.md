# Component Identification Pipeline

## Goal

Phase 3 identifies firmware components even when package metadata is missing.
The pipeline keeps every observed signal as evidence, then fuses compatible
signals into confidence-aware component/version hypotheses.

Example output:

```json
{
  "component_name": "OpenSSL",
  "version": "1.0.1u",
  "confidence": 0.97,
  "evidence": [
    {"source_type": "package_metadata", "file_path": "usr/lib/opkg/status"},
    {"source_type": "binary_string", "matched_text": "OpenSSL 1.0.1u"},
    {"source_type": "file_path", "matched_text": "libssl.so"}
  ]
}
```

## Evidence Sources

The extractor emits `ComponentEvidence` records from five sources:

- `package_metadata`: OPKG, DPKG-style status files, APK installed database,
  and control-style package metadata
- `elf_metadata`: ELF files with recognizable library names or embedded version
  strings
- `binary_string`: printable strings such as `OpenSSL 1.0.1u`
- `symbol_signature`: known function/symbol names such as `SSL_library_init`
- `file_path`: path and filename heuristics such as `usr/lib/libssl.so`

The built-in high-precision signature set covers common IoT reuse targets:
OpenSSL, BusyBox, zlib, Dropbear SSH, curl, OpenSSH, nginx, lighttpd, mbedTLS,
SQLite, uClibc, dnsmasq, hostapd, wpa_supplicant, iptables, PPP/pppd,
miniupnpd, libxml2, Expat, Linux kernel, libpcap, wolfSSL/CyaSSL, Samba,
Avahi, NTP, and OpenVPN.

QNAP escalation runs add vendor-specific evidence for update-package payloads:

- `qpkg.cfg`, `qpkg.conf`, and `*.qpkg.conf` files are parsed for
  `QPKG_NAME`/`QPKG_VER` package metadata.
- QNAP package paths such as `.qfix`, `.qpkg`, `.tgz`, `.tbz`, and
  `update_pkg/` are treated as component presence evidence when they contain
  high-signal package names such as `Samba4`, `libcurl`, or `OpenSSL`.
- QNAP package-path evidence is intentionally lower confidence than deployed
  ELF/package metadata. It is useful for explaining wrapper contents and
  prioritizing manual review, but versioned package-path evidence should still
  be interpreted conservatively before CVE mapping.

Firmware-scale runs should treat path-only detections as presence evidence.
Versioned binary/package evidence is required before CVE mapping; unknown
versions are preserved but intentionally excluded by the precision-oriented
vulnerability mapper.

Each evidence object stores:

- `source_type`
- `component_name`
- `version`
- `confidence`
- `file_path`
- `extractor`
- `matched_text`
- `signature_id`
- `metadata`

## Evidence Graph

`EvidenceGraph` is a bipartite graph:

```mermaid
flowchart LR
  E1["package metadata: openssl 1.0.1u"] --> H["OpenSSL 1.0.1u"]
  E2["binary string: OpenSSL 1.0.1u"] --> H
  E3["file path: libssl.so"] --> H
  E4["symbol: SSL_library_init"] --> H
```

Versioned evidence creates a component/version hypothesis. Unversioned evidence
for the same component, such as file paths and symbol signatures, is attached to
existing versioned hypotheses. If no versioned hypothesis exists, the pipeline
emits `version = "unknown"` with lower confidence.

## Confidence Scoring

The default scorer uses source-aware noisy-OR fusion:

```text
confidence = 1 - product(1 - source_weight * evidence_confidence)
```

Default source weights:

- package metadata: `0.85`
- binary version string: `0.72`
- ELF metadata: `0.70`
- symbol signature: `0.62`
- file path: `0.35`

The scorer applies a version-agreement factor:

- all versioned evidence agrees: full score
- conflicting versions: score is reduced by the dominant-version ratio
- no versioned evidence: score is reduced because the component version is
  unknown

## CLI

Identify components in an extracted firmware tree:

```bash
firmtrace --db data/firmtrace.sqlite identify-components data/extracted/fw_123 \
  --record-id fw_123 \
  --extraction-id ex_456 \
  --min-confidence 0.5
```

Print results without storing them:

```bash
firmtrace identify-components data/extracted/fw_123 --no-store
```

Generate a Phase 3 input manifest from Phase 2 scheduled extraction runs:

```bash
firmtrace component-input-manifest \
  --run-dir reports/extraction_runs/vendor_batches_20260603/asus_200 \
  --run-dir reports/extraction_runs/vendor_batches_20260603/tp_link_500 \
  --archive-extracted-root /archive/metadata_baseline_v2_20260602/extracted \
  --output-dir reports/component_identification/pilot_manifest \
  --full-per-vendor 20 \
  --partial-per-vendor 10 \
  --extra-vendor ASUS \
  --extra-vendor TP-Link \
  --extra-vendor NETGEAR \
  --extra-full-per-vendor 20
```

The manifest generator reconstructs archived source paths from each Phase 2
run's `extraction_root`. It supports both historical roots such as
`.../extracted/metadata_baseline_v2_20260602/...` and large remote archive roots
such as `/workspace/dragon/firmtrace_extracted/metadata_20plus_vendor_dated_selected_9k_20260701/...`.
When using a shared archive disk, pass the archive root itself, for example:

```bash
firmtrace component-input-manifest \
  --run-dir reports/extraction_runs/metadata_20plus_vendor_dated_selected_9k_20260701_cheap_shards/asus_0001 \
  --archive-extracted-root /workspace/dragon/firmtrace_extracted \
  --output-dir reports/component_manifests/metadata_20plus_selected9k_phase3 \
  --include-status FULL \
  --include-status PARTIAL \
  --require-source-exists
```

Run the component identifier over that manifest:

```bash
firmtrace identify-components-manifest \
  --manifest reports/component_identification/pilot_manifest/component_manifest.jsonl \
  --output-dir reports/component_identification/pilot_run \
  --min-confidence 0.35
```

For remote experiments, start with a smoke run:

```bash
firmtrace identify-components-manifest \
  --manifest reports/component_identification/pilot_manifest/component_manifest.jsonl \
  --output-dir reports/component_identification/smoke_20 \
  --limit 20 \
  --min-confidence 0.35
```

The manifest preserves each firmware's Phase 2 provenance:

- extraction run directory
- `scheduled_best_results.jsonl` source
- vendor, product, model, firmware version
- extraction status and filesystem type
- archived extracted-tree path

The manifest runner writes:

- `component_identifications.jsonl` / `.csv`
- `component_firmware_summary.csv`
- `component_coverage_by_vendor.csv`
- `component_coverage_by_evidence_type.csv`
- `component_top_components.csv`
- `component_identification_errors.csv`

Audit a completed component run:

```bash
firmtrace component-run-audit \
  --run-dir reports/component_identification/pilot_run_259_precision3_20260604 \
  --output-dir reports/component_identification/pilot_run_259_precision3_20260604/audit
```

The audit writes:

- `suspicious_component_versions.csv`: version claims that should be manually
  reviewed before CVE mapping, such as short numeric versions, underscore
  versions, low-confidence binary-string-only claims, or likely toolchain
  strings.
- `unknown_component_versions.csv`: component presence without a usable
  upstream version. These rows should not be mapped to all CVEs.
- `no_component_firmware.csv`: firmware with no detected components, annotated
  with an audit reason.
- `no_component_by_vendor_filesystem.csv`: aggregation for root-cause analysis,
  especially ZIP wrappers, partial extractions, and non-rootfs payloads.
- `component_quality_by_vendor.csv`: vendor-level identification and review
  counts.

For full runs, vendor shards can be merged into one standard artifact directory:

```bash
firmtrace component-merge-runs \
  --run-dir reports/component_identification/full_run_precision5_sharded_20260604/asus \
  --run-dir reports/component_identification/full_run_precision5_sharded_20260604/tp_link \
  --run-dir reports/component_identification/full_run_precision5_sharded_20260604/netgear \
  --run-dir reports/component_identification/full_run_precision5_sharded_20260604/belkin \
  --run-dir reports/component_identification/full_run_precision5_sharded_20260604/d_link \
  --run-dir reports/component_identification/full_run_precision5_sharded_20260604/linksys \
  --run-dir reports/component_identification/full_run_precision5_sharded_20260604/zyxel \
  --output-dir reports/component_identification/full_run_precision5_sharded_merged_20260604 \
  --name full_run_precision5_sharded_merged_20260604
```

The merge preserves each firmware's original manifest index, reindexes
component identification rows, recomputes vendor/evidence/top-component
summaries, and writes the same files as a normal `identify-components-manifest`
run. The merged directory can be audited with `component-run-audit`.

## Precision Guards

The pilot runner is precision-oriented because later CVE mapping should not
inflate vulnerable-component counts.

- Shared-library SONAME path evidence, such as `libz.so.1`,
  `libcurl.so.4`, or `libsqlite3.so.0`, is treated as unversioned component
  evidence. These numbers are ABI identifiers, not upstream component
  versions.
- Binary string evidence skips common archive and firmware-wrapper suffixes
  such as `.zip`, `.trx`, `.bin`, `.tar.gz`, `.ipk`, `.deb`, and `.rpm`.
  This avoids turning source-package filenames or nested firmware containers
  into deployed component/version claims.
- Binary string evidence also skips raw nested filesystem/container images
  such as `.ubi`, `.ubifs`, `.jffs2`, `.squashfs`, and `.cramfs`, plus common
  document formats. These files should be handled by extraction or provenance
  review, not by direct CVE-oriented string matching.
- Nested Office document extraction artifacts, such as
  `.xlsx_nested/.../xl/sharedStrings.xml`, are skipped for content scanning
  because release notes can mention components that are not deployed in the
  firmware root filesystem.
- Version-string matches whose matched text looks like a package/archive
  filename are ignored even when they appear in ordinary text files such as
  package index lists.
- OpenSSL ABI/symbol version tags such as `OPENSSL_1_1_0` and
  `OPENSSL_1_1_1b` are suppressed. They describe exported symbol namespaces,
  not necessarily the deployed upstream release, and can otherwise create many
  false component-version rows for one binary.
- String-derived versions must be same-line dotted releases. One- or two-digit
  fragments such as `OpenSSH_2`, undotted fragments such as `busybox 410x`, and
  cross-line matches such as `busybox\n6IC3` are suppressed because they are
  usually protocol/symbol/build fragments rather than precise upstream
  releases. Package metadata can still provide short versions if a vendor
  really ships one.
- uClibc version strings that look like compiler/toolchain residue, such as
  `uclibc-4.5.3` in `libstdc++.so`, are suppressed unless they come from a
  libc/uClibc runtime path.
- uClibc string-derived versions outside the upstream `0.x`/`1.x` release
  families, such as `uclibc/4.3.4`, are suppressed as likely GCC/libstdc++
  fragments. Symbol signatures still preserve unversioned uClibc presence.
- uClibc composite toolchain strings such as
  `uclibc-1.0.26-glibc-2.26-binutils-2.28.1` are normalized to the uClibc
  release prefix (`1.0.26`) so glibc/binutils versions are not folded into the
  component version.
- QNAP package-wrapper path evidence is preserved as component evidence, but it
  does not by itself prove that the package is part of the active userspace
  root filesystem. QNAP-focused runs pair it with `scripts/qnap_content_audit.py`
  to distinguish userspace rootfs payloads from update/package wrappers.

List stored component identifications:

```bash
firmtrace --db data/firmtrace.sqlite component-list --limit 20
```

Filter stored identifications:

```bash
firmtrace --db data/firmtrace.sqlite component-list \
  --component-name OpenSSL \
  --min-confidence 0.8
```

## SQLite Persistence

Fused identifications are stored in `component_identifications` with the full
evidence bundle as JSON. This lets later CVE mapping consume the confidence,
component name, version, and supporting evidence without rerunning extraction.
