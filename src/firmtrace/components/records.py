"""Records used by component identification."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
import hashlib
from typing import Any, Dict, List, Optional

from firmtrace.collection.records import utc_now_iso
from firmtrace.ids import normalize_key_part

EVIDENCE_PACKAGE_METADATA = "package_metadata"
EVIDENCE_ELF_METADATA = "elf_metadata"
EVIDENCE_BINARY_STRING = "binary_string"
EVIDENCE_SYMBOL_SIGNATURE = "symbol_signature"
EVIDENCE_FILE_PATH = "file_path"

EVIDENCE_TYPES = {
    EVIDENCE_PACKAGE_METADATA,
    EVIDENCE_ELF_METADATA,
    EVIDENCE_BINARY_STRING,
    EVIDENCE_SYMBOL_SIGNATURE,
    EVIDENCE_FILE_PATH,
}


@dataclass(frozen=True)
class ComponentEvidence:
    """One observed signal supporting a component/version hypothesis."""

    source_type: str
    component_name: str
    version: Optional[str]
    confidence: float
    file_path: Optional[str] = None
    extractor: Optional[str] = None
    matched_text: Optional[str] = None
    signature_id: Optional[str] = None
    metadata: Dict[str, Any] = field(default_factory=dict)

    @property
    def evidence_id(self) -> str:
        key = "|".join(
            [
                normalize_key_part(self.source_type),
                normalize_key_part(self.component_name),
                normalize_key_part(self.version or "unknown"),
                normalize_key_part(self.file_path or ""),
                normalize_key_part(self.matched_text or ""),
                normalize_key_part(self.signature_id or ""),
            ]
        )
        return "ev_" + hashlib.sha256(key.encode("utf-8")).hexdigest()[:16]

    @property
    def normalized_component(self) -> str:
        return canonical_component_name(self.component_name)

    def to_dict(self) -> Dict[str, Any]:
        data = asdict(self)
        data["evidence_id"] = self.evidence_id
        data["component_name"] = self.normalized_component
        return data


@dataclass(frozen=True)
class ComponentIdentification:
    """Fused component identification output."""

    component_name: str
    version: str
    confidence: float
    evidence: List[ComponentEvidence]
    record_id: Optional[str] = None
    extraction_id: Optional[str] = None
    source_root: Optional[str] = None
    detected_at: str = field(default_factory=utc_now_iso)
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "component_name": self.component_name,
            "version": self.version,
            "confidence": self.confidence,
            "evidence": [item.to_dict() for item in self.evidence],
            "record_id": self.record_id,
            "extraction_id": self.extraction_id,
            "source_root": self.source_root,
            "detected_at": self.detected_at,
            "metadata": self.metadata,
        }


_ALIASES = {
    "openssl": "OpenSSL",
    "libssl": "OpenSSL",
    "libcrypto": "OpenSSL",
    "busybox": "BusyBox",
    "zlib": "zlib",
    "libz": "zlib",
    "dropbear": "Dropbear SSH",
    "dropbear ssh": "Dropbear SSH",
    "libcurl": "curl",
    "curl": "curl",
    "openssh": "OpenSSH",
    "sshd": "OpenSSH",
    "nginx": "nginx",
    "lighttpd": "lighttpd",
    "mbedtls": "mbedTLS",
    "mbed tls": "mbedTLS",
    "libmbedtls": "mbedTLS",
    "sqlite": "SQLite",
    "sqlite3": "SQLite",
    "uclibc": "uClibc",
    "uClibc": "uClibc",
    "dnsmasq": "dnsmasq",
    "hostapd": "hostapd",
    "wpa supplicant": "wpa_supplicant",
    "wpa-supplicant": "wpa_supplicant",
    "wpa_supplicant": "wpa_supplicant",
    "iptables": "iptables",
    "ip6tables": "iptables",
    "ppp": "PPP",
    "pppd": "PPP",
    "miniupnpd": "miniupnpd",
    "libxml2": "libxml2",
    "expat": "Expat",
    "libexpat": "Expat",
    "linux": "Linux kernel",
    "linux kernel": "Linux kernel",
    "linux-kernel": "Linux kernel",
    "kernel": "Linux kernel",
    "libpcap": "libpcap",
    "wolfssl": "wolfSSL",
    "cyassl": "wolfSSL",
    "samba": "Samba",
    "samba4": "Samba",
    "smbd": "Samba",
    "libsmbclient": "Samba",
    "libwbclient": "Samba",
    "avahi": "Avahi",
    "avahi daemon": "Avahi",
    "avahi-daemon": "Avahi",
    "ntp": "NTP",
    "ntpd": "NTP",
    "openvpn": "OpenVPN",
}


def canonical_component_name(name: str) -> str:
    key = normalize_key_part(name).replace("_", "-")
    key = key.replace("-", "")
    compact_aliases = {alias.replace(" ", "").replace("-", ""): value for alias, value in _ALIASES.items()}
    return compact_aliases.get(key, _ALIASES.get(normalize_key_part(name), name.strip()))
