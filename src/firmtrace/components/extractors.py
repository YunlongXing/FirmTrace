"""Evidence extractors for component identification."""

from __future__ import annotations

from pathlib import Path
import re
from typing import Dict, Iterable, Iterator, List, Optional, Tuple

from firmtrace.components.patterns import (
    SYMBOL_SIGNATURES,
    find_component_versions_with_context,
    find_path_component,
    is_precision_version_claim,
    normalize_package_name,
    normalize_version,
    printable_strings,
)
from firmtrace.components.records import (
    ComponentEvidence,
    EVIDENCE_BINARY_STRING,
    EVIDENCE_ELF_METADATA,
    EVIDENCE_FILE_PATH,
    EVIDENCE_PACKAGE_METADATA,
    EVIDENCE_SYMBOL_SIGNATURE,
)


CONTENT_SCAN_SKIP_SUFFIXES = (
    ".7z",
    ".bin",
    ".bz2",
    ".chk",
    ".cpio",
    ".cramfs",
    ".deb",
    ".doc",
    ".docx",
    ".gz",
    ".htm",
    ".html",
    ".img",
    ".ipk",
    ".iso",
    ".jffs2",
    ".lzma",
    ".pdf",
    ".pkg",
    ".rar",
    ".rtf",
    ".rpm",
    ".sqfs",
    ".squashfs",
    ".tar",
    ".tbz",
    ".tbz2",
    ".tgz",
    ".trx",
    ".txz",
    ".ubi",
    ".ubifs",
    ".xz",
    ".zip",
)


class ComponentEvidenceExtractor:
    """Extract component evidence from an extracted firmware filesystem tree."""

    def __init__(
        self,
        max_file_size: int = 20 * 1024 * 1024,
        max_string_files: int = 50000,
    ) -> None:
        self.max_file_size = max_file_size
        self.max_string_files = max_string_files

    def extract(self, root: Path) -> List[ComponentEvidence]:
        root = Path(root)
        files = list(_iter_files(root))
        evidence: List[ComponentEvidence] = []
        evidence.extend(self._extract_package_metadata_from_files(root, files))
        evidence.extend(self._extract_qnap_package_evidence_from_files(root, files))
        evidence.extend(self._extract_file_path_evidence_from_files(root, files))
        evidence.extend(self._extract_content_evidence_from_files(root, files))
        return _dedupe_evidence(evidence)

    def extract_package_metadata(self, root: Path) -> List[ComponentEvidence]:
        return self._extract_package_metadata_from_files(Path(root), list(_iter_files(Path(root))))

    def _extract_package_metadata_from_files(self, root: Path, files: Iterable[Path]) -> List[ComponentEvidence]:
        evidence: List[ComponentEvidence] = []
        for path in files:
            relative = _relative_path(root, path)
            lowered = relative.casefold()
            if _is_package_metadata_path(lowered):
                text = _read_text(path)
                evidence.extend(_parse_package_metadata_text(text, relative))
        return evidence

    def _extract_qnap_package_evidence_from_files(self, root: Path, files: Iterable[Path]) -> List[ComponentEvidence]:
        evidence: List[ComponentEvidence] = []
        for path in files:
            relative = _relative_path(root, path)
            lowered = relative.casefold()
            if _is_qnap_metadata_path(lowered):
                evidence.extend(_parse_qnap_qpkg_metadata_text(_read_text(path), relative))
            for component, version, matched in _infer_qnap_package_path_components(relative):
                evidence.append(
                    ComponentEvidence(
                        source_type=EVIDENCE_FILE_PATH,
                        component_name=component,
                        version=version,
                        confidence=0.88 if version else 0.80,
                        file_path=relative,
                        extractor="qnap_package_path",
                        matched_text=matched,
                        metadata={"vendor_format": "qnap"},
                    )
                )
        return evidence

    def extract_file_path_evidence(self, root: Path) -> List[ComponentEvidence]:
        return self._extract_file_path_evidence_from_files(Path(root), list(_iter_files(Path(root))))

    def _extract_file_path_evidence_from_files(self, root: Path, files: Iterable[Path]) -> List[ComponentEvidence]:
        evidence: List[ComponentEvidence] = []
        for path in files:
            relative = _relative_path(root, path)
            match = find_path_component(relative)
            if not match:
                continue
            component, version, matched = match
            evidence.append(
                ComponentEvidence(
                    source_type=EVIDENCE_FILE_PATH,
                    component_name=component,
                    version=version,
                    confidence=0.92 if version else 0.82,
                    file_path=relative,
                    extractor="file_path_heuristics",
                    matched_text=matched,
                )
            )
        return evidence

    def extract_binary_string_evidence(self, root: Path) -> List[ComponentEvidence]:
        evidence: List[ComponentEvidence] = []
        processed = 0
        for path in _iter_files(root):
            if processed >= self.max_string_files or not _is_content_scan_candidate(path, self.max_file_size):
                continue
            processed += 1
            relative = _relative_path(root, path)
            text = "\n".join(printable_strings(_read_bytes(path)))
            if not text:
                continue
            for component, version, matched, context in find_component_versions_with_context(text):
                if not is_precision_version_claim(component, version, matched, relative, string_context=context):
                    continue
                evidence.append(
                    ComponentEvidence(
                        source_type=EVIDENCE_BINARY_STRING,
                        component_name=component,
                        version=version,
                        confidence=0.96,
                        file_path=relative,
                        extractor="binary_version_strings",
                        matched_text=matched,
                        metadata={"string_context": context},
                    )
                )
        return evidence

    def extract_elf_metadata(self, root: Path) -> List[ComponentEvidence]:
        evidence: List[ComponentEvidence] = []
        for path in _iter_files(root):
            if not _is_content_scan_candidate(path, self.max_file_size):
                continue
            data = _read_bytes(path, limit=4)
            if not data.startswith(b"\x7fELF"):
                continue
            relative = _relative_path(root, path)
            path_match = find_path_component(relative)
            if path_match:
                component, version, matched = path_match
                evidence.append(
                    ComponentEvidence(
                        source_type=EVIDENCE_ELF_METADATA,
                        component_name=component,
                        version=version,
                        confidence=0.88 if version else 0.74,
                        file_path=relative,
                        extractor="elf_metadata",
                        matched_text=matched,
                        metadata={"elf": True},
                    )
                )
            text = "\n".join(printable_strings(_read_bytes(path)))
            for component, version, matched, context in find_component_versions_with_context(text):
                if not is_precision_version_claim(component, version, matched, relative, string_context=context):
                    continue
                evidence.append(
                    ComponentEvidence(
                        source_type=EVIDENCE_ELF_METADATA,
                        component_name=component,
                        version=version,
                        confidence=0.90,
                        file_path=relative,
                        extractor="elf_metadata",
                        matched_text=matched,
                        metadata={"elf": True, "string_context": context},
                    )
                )
        return evidence

    def extract_symbol_signatures(self, root: Path) -> List[ComponentEvidence]:
        evidence: List[ComponentEvidence] = []
        for path in _iter_files(root):
            if not _is_content_scan_candidate(path, self.max_file_size):
                continue
            relative = _relative_path(root, path)
            text = "\n".join(printable_strings(_read_bytes(path)))
            if not text:
                continue
            for signature_id, (component, symbols) in SYMBOL_SIGNATURES.items():
                matched = [symbol for symbol in symbols if symbol in text]
                if not matched:
                    continue
                evidence.append(
                    ComponentEvidence(
                        source_type=EVIDENCE_SYMBOL_SIGNATURE,
                        component_name=component,
                        version=None,
                        confidence=min(1.0, 0.70 + 0.08 * len(matched)),
                        file_path=relative,
                        extractor="symbol_signatures",
                        matched_text=", ".join(matched[:8]),
                        signature_id=signature_id,
                        metadata={"matched_symbols": matched},
                    )
                )
        return evidence

    def _extract_content_evidence_from_files(self, root: Path, files: Iterable[Path]) -> List[ComponentEvidence]:
        evidence: List[ComponentEvidence] = []
        processed_strings = 0
        for path in files:
            if not _is_content_scan_candidate(path, self.max_file_size):
                continue
            relative = _relative_path(root, path)
            if _is_package_metadata_path(relative.casefold()):
                continue
            data = _read_bytes(path)
            is_elf = data.startswith(b"\x7fELF")
            path_match = find_path_component(relative)
            if is_elf and path_match:
                component, version, matched = path_match
                evidence.append(
                    ComponentEvidence(
                        source_type=EVIDENCE_ELF_METADATA,
                        component_name=component,
                        version=version,
                        confidence=0.88 if version else 0.74,
                        file_path=relative,
                        extractor="elf_metadata",
                        matched_text=matched,
                        metadata={"elf": True},
                    )
                )
            if processed_strings >= self.max_string_files:
                continue
            processed_strings += 1
            text = "\n".join(printable_strings(data))
            if not text:
                continue
            for component, version, matched, context in find_component_versions_with_context(text):
                if not is_precision_version_claim(component, version, matched, relative, string_context=context):
                    continue
                evidence.append(
                    ComponentEvidence(
                        source_type=EVIDENCE_BINARY_STRING,
                        component_name=component,
                        version=version,
                        confidence=0.96,
                        file_path=relative,
                        extractor="binary_version_strings",
                        matched_text=matched,
                        metadata={"string_context": context},
                    )
                )
                if is_elf:
                    evidence.append(
                        ComponentEvidence(
                            source_type=EVIDENCE_ELF_METADATA,
                            component_name=component,
                            version=version,
                            confidence=0.90,
                            file_path=relative,
                            extractor="elf_metadata",
                            matched_text=matched,
                            metadata={"elf": True, "string_context": context},
                        )
                    )
            for signature_id, (component, symbols) in SYMBOL_SIGNATURES.items():
                matched_symbols = [symbol for symbol in symbols if symbol in text]
                if not matched_symbols:
                    continue
                evidence.append(
                    ComponentEvidence(
                        source_type=EVIDENCE_SYMBOL_SIGNATURE,
                        component_name=component,
                        version=None,
                        confidence=min(1.0, 0.70 + 0.08 * len(matched_symbols)),
                        file_path=relative,
                        extractor="symbol_signatures",
                        matched_text=", ".join(matched_symbols[:8]),
                        signature_id=signature_id,
                        metadata={"matched_symbols": matched_symbols},
                    )
                )
        return evidence


def _parse_package_metadata_text(text: str, relative_path: str) -> List[ComponentEvidence]:
    qnap = _parse_qnap_qpkg_metadata_text(text, relative_path)
    if qnap:
        return qnap
    if "\nP:" in f"\n{text}" and "\nV:" in f"\n{text}":
        return _parse_apk_installed(text, relative_path)
    return _parse_debian_style_status(text, relative_path)


def _parse_qnap_qpkg_metadata_text(text: str, relative_path: str) -> List[ComponentEvidence]:
    fields = _parse_qnap_key_value_fields(text)
    package = (
        fields.get("qpkg_name")
        or fields.get("name")
        or fields.get("package")
        or fields.get("pkg_name")
    )
    version = (
        fields.get("qpkg_ver")
        or fields.get("version")
        or fields.get("pkg_ver")
        or fields.get("ver")
    )
    if not package:
        return []
    component = normalize_package_name(package)
    if not component:
        return []
    normalized_version = normalize_version(version)
    return [
        ComponentEvidence(
            source_type=EVIDENCE_PACKAGE_METADATA,
            component_name=component,
            version=normalized_version,
            confidence=0.96 if normalized_version else 0.84,
            file_path=relative_path,
            extractor="qnap_qpkg_metadata",
            matched_text=f"QPKG_NAME={package}; QPKG_VER={version or ''}",
            metadata={"package_name": package, "raw_version": version, "format": "qnap_qpkg"},
        )
    ]


def _parse_qnap_key_value_fields(text: str) -> Dict[str, str]:
    fields: Dict[str, str] = {}
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith(("#", ";")):
            continue
        if "=" not in stripped:
            continue
        key, value = stripped.split("=", 1)
        key = key.strip().casefold()
        value = value.strip().strip("\"'")
        if key:
            fields[key] = value
    return fields


def _parse_debian_style_status(text: str, relative_path: str) -> List[ComponentEvidence]:
    evidence: List[ComponentEvidence] = []
    for paragraph in text.split("\n\n"):
        fields = _parse_colon_fields(paragraph)
        package = fields.get("package")
        version = fields.get("version")
        if not package or not version:
            continue
        component = normalize_package_name(package)
        if not component and ".deb_nested/" in relative_path.casefold():
            if re.fullmatch(r"openssl-[0-9][a-z0-9.+-]*-bin", package, re.I):
                component = "OpenSSL"
        if not component:
            continue
        evidence.append(
            ComponentEvidence(
                source_type=EVIDENCE_PACKAGE_METADATA,
                component_name=component,
                version=normalize_version(version),
                confidence=0.99,
                file_path=relative_path,
                extractor="package_metadata",
                matched_text=f"Package: {package}; Version: {version}",
                metadata={"package_name": package, "raw_version": version},
            )
        )
    return evidence


def _parse_apk_installed(text: str, relative_path: str) -> List[ComponentEvidence]:
    evidence: List[ComponentEvidence] = []
    current: Dict[str, str] = {}
    for line in text.splitlines() + [""]:
        if not line.strip():
            evidence.extend(_apk_record_to_evidence(current, relative_path))
            current = {}
            continue
        if len(line) >= 2 and line[1] == ":":
            current[line[0]] = line[2:]
    return evidence


def _apk_record_to_evidence(record: Dict[str, str], relative_path: str) -> List[ComponentEvidence]:
    package = record.get("P")
    version = record.get("V")
    if not package or not version:
        return []
    component = normalize_package_name(package)
    if not component:
        return []
    return [
        ComponentEvidence(
            source_type=EVIDENCE_PACKAGE_METADATA,
            component_name=component,
            version=normalize_version(version),
            confidence=0.99,
            file_path=relative_path,
            extractor="package_metadata",
            matched_text=f"P:{package}; V:{version}",
            metadata={"package_name": package, "raw_version": version, "format": "apk"},
        )
    ]


def _parse_colon_fields(text: str) -> Dict[str, str]:
    fields: Dict[str, str] = {}
    current: Optional[str] = None
    for line in text.splitlines():
        if not line:
            continue
        if line[0].isspace() and current:
            fields[current] += "\n" + line.strip()
            continue
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        current = key.strip().casefold()
        fields[current] = value.strip()
    return fields


def _is_package_metadata_path(relative_path: str) -> bool:
    return (
        (".deb_nested/" in relative_path and relative_path.endswith("/control"))
        or (".ipk_nested/" in relative_path and relative_path.endswith("/control"))
        or relative_path.endswith("/opkg/status")
        or relative_path.endswith("opkg/status")
        or relative_path.endswith("/dpkg/status")
        or relative_path.endswith("dpkg/status")
        or relative_path.endswith("/apk/db/installed")
        or relative_path.endswith("apk/db/installed")
        or relative_path.endswith(".control")
        or _is_qnap_metadata_path(relative_path)
    )


def _is_qnap_metadata_path(relative_path: str) -> bool:
    name = relative_path.rsplit("/", 1)[-1]
    return name in {"qpkg.cfg", "qpkg.conf"} or name.endswith(".qpkg.conf")


QNAP_PACKAGE_SUFFIX_RE = re.compile(
    r"(?:\.tar(?:\.(?:gz|bz2|xz))?|\.tgz|\.tbz2?|\.qfix|\.qpkg|\.zip)(?:\.extracted)?$",
    re.I,
)
QNAP_VERSION_RE = re.compile(r"(?<![A-Za-z0-9])v?([0-9]+(?:[._-][0-9A-Za-z]+){1,5})(?![A-Za-z0-9])")
QNAP_PACKAGE_ALIASES = {
    "openssl": "OpenSSL",
    "libssl": "OpenSSL",
    "libcrypto": "OpenSSL",
    "curl": "curl",
    "libcurl": "curl",
    "samba": "Samba",
    "samba4": "Samba",
    "smbd": "Samba",
    "libsmbclient": "Samba",
    "libwbclient": "Samba",
    "busybox": "BusyBox",
    "zlib": "zlib",
    "sqlite": "SQLite",
    "sqlite3": "SQLite",
    "libxml2": "libxml2",
    "expat": "Expat",
    "openvpn": "OpenVPN",
    "ntp": "NTP",
    "ntpd": "NTP",
    "openssh": "OpenSSH",
    "dropbear": "Dropbear SSH",
}


def _infer_qnap_package_path_components(relative_path: str) -> List[Tuple[str, Optional[str], str]]:
    lowered = relative_path.casefold()
    if not any(marker in lowered for marker in (".qfix", ".qpkg", ".tgz", ".tbz", "/update_pkg/", "/qpkg/")):
        return []
    evidence: List[Tuple[str, Optional[str], str]] = []
    seen = set()
    for segment in relative_path.split("/"):
        if not segment or segment.startswith("_") and segment[1:].isdigit():
            continue
        if not _is_qnap_package_segment(segment):
            continue
        cleaned = _clean_qnap_package_segment(segment)
        lowered_cleaned = cleaned.casefold()
        segment_components = set()
        for alias, component in sorted(QNAP_PACKAGE_ALIASES.items(), key=lambda item: len(item[0]), reverse=True):
            if not _contains_qnap_alias(lowered_cleaned, alias):
                continue
            if component in segment_components:
                continue
            version = _extract_qnap_package_version(cleaned, alias)
            key = (component, version, segment)
            if key in seen:
                continue
            segment_components.add(component)
            seen.add(key)
            evidence.append((component, version, segment))
    return evidence


def _is_qnap_package_segment(segment: str) -> bool:
    lowered = segment.casefold()
    return any(
        marker in lowered
        for marker in (
            ".qfix",
            ".qpkg",
            ".tgz",
            ".tbz",
            ".tbz2",
            ".tar.gz",
            ".tar.bz2",
            ".tar.xz",
        )
    )


def _clean_qnap_package_segment(segment: str) -> str:
    value = segment
    while True:
        next_value = re.sub(r"\.extracted$", "", value, flags=re.I)
        next_value = QNAP_PACKAGE_SUFFIX_RE.sub("", next_value)
        if next_value == value:
            break
        value = next_value
    return value.strip("._-")


def _contains_qnap_alias(value: str, alias: str) -> bool:
    compact = re.sub(r"[^a-z0-9]+", "", value)
    alias_compact = re.sub(r"[^a-z0-9]+", "", alias.casefold())
    if alias_compact in {"curl", "ntp"}:
        return bool(re.search(rf"(?:^|[^a-z0-9]){re.escape(alias.casefold())}(?:[^a-z0-9]|$)", value))
    return alias_compact in compact


def _extract_qnap_package_version(segment: str, alias: str) -> Optional[str]:
    lowered = segment.casefold()
    alias_index = lowered.find(alias.casefold())
    candidates = [segment[alias_index + len(alias):]] if alias_index >= 0 else [segment]
    candidates.append(segment)
    for candidate in candidates:
        match = QNAP_VERSION_RE.search(candidate)
        if not match:
            continue
        version = _normalize_qnap_package_version(match.group(1))
        if version:
            return version
    return None


def _normalize_qnap_package_version(version: str) -> Optional[str]:
    value = normalize_version(version)
    if not value:
        return None
    value = re.sub(
        r"(?:[_-](?:x86(?:_64)?|x64|amd64|arm(?:_al)?|armv[0-9A-Za-z_]*|aarch64|x86_64|noarch))+$",
        "",
        value,
        flags=re.I,
    )
    return normalize_version(value)


def _iter_files(root: Path) -> Iterator[Path]:
    try:
        if root.is_file() and not root.is_symlink():
            yield root
            return
    except OSError:
        return
    if not root.exists():
        return
    for path in root.rglob("*"):
        try:
            if path.is_symlink():
                continue
            if path.is_file():
                yield path
        except OSError:
            continue


def _relative_path(root: Path, path: Path) -> str:
    try:
        return str(path.relative_to(root)).replace("\\", "/")
    except ValueError:
        return str(path).replace("\\", "/")


def _read_text(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def _read_bytes(path: Path, limit: Optional[int] = None) -> bytes:
    try:
        with path.open("rb") as handle:
            return handle.read() if limit is None else handle.read(limit)
    except OSError:
        return b""


def _is_readable_candidate(path: Path, max_file_size: int) -> bool:
    try:
        return path.is_file() and path.stat().st_size <= max_file_size
    except OSError:
        return False


def _is_content_scan_candidate(path: Path, max_file_size: int) -> bool:
    if not _is_readable_candidate(path, max_file_size):
        return False
    normalized_path = str(path).replace("\\", "/").casefold()
    if any(marker in normalized_path for marker in (".docx", ".pptx", ".xlsx", "/xl/sharedstrings.xml")):
        return False
    lowered = path.name.casefold()
    return not lowered.endswith(CONTENT_SCAN_SKIP_SUFFIXES)


def _dedupe_evidence(items: Iterable[ComponentEvidence]) -> List[ComponentEvidence]:
    seen = set()
    result: List[ComponentEvidence] = []
    for item in items:
        if item.evidence_id in seen:
            continue
        seen.add(item.evidence_id)
        result.append(item)
    return result
