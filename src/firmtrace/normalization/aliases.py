"""Alias database and canonical identifier helpers."""

from __future__ import annotations

from dataclasses import dataclass, field
import json
from pathlib import Path
from typing import Dict, Iterable, List, Optional

from firmtrace.ids import normalize_key_part, slugify
from firmtrace.normalization.records import NormalizedComponent


@dataclass(frozen=True)
class ComponentAliasEntry:
    canonical_component: str
    canonical_id: str
    aliases: List[str]
    purl_type: str
    purl_name: str
    cpe_vendor: Optional[str] = None
    cpe_product: Optional[str] = None
    cpe_part: str = "a"
    ecosystem: str = "generic"
    metadata: Dict[str, str] = field(default_factory=dict)

    def purl(self, version: Optional[str]) -> str:
        normalized_version = identifier_version(version)
        suffix = f"@{normalized_version}" if normalized_version else ""
        return f"pkg:{self.purl_type}/{self.purl_name}{suffix}"

    def cpe(self, version: Optional[str]) -> Optional[str]:
        if not self.cpe_vendor or not self.cpe_product:
            return None
        cpe_version = identifier_version(version) or "*"
        return f"cpe:2.3:{self.cpe_part}:{self.cpe_vendor}:{self.cpe_product}:{cpe_version}:*:*:*:*:*:*:*"

    def all_aliases(self) -> List[str]:
        values = [self.canonical_component] + list(self.aliases)
        seen = set()
        result = []
        for value in values:
            key = normalize_alias(value)
            if key in seen:
                continue
            seen.add(key)
            result.append(value)
        return result


class AliasDatabase:
    """In-memory alias database for component normalization."""

    def __init__(self, entries: Iterable[ComponentAliasEntry]) -> None:
        self.entries = list(entries)
        self.by_canonical_id = {entry.canonical_id: entry for entry in self.entries}
        self.alias_index: Dict[str, List[ComponentAliasEntry]] = {}
        for entry in self.entries:
            for alias in entry.all_aliases():
                self.alias_index.setdefault(normalize_alias(alias), []).append(entry)

    def exact(self, raw_name: str) -> List[ComponentAliasEntry]:
        return list(self.alias_index.get(normalize_alias(raw_name), []))

    def candidates(self) -> List[ComponentAliasEntry]:
        return list(self.entries)

    @classmethod
    def from_json(cls, path: Path) -> "AliasDatabase":
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        return cls(ComponentAliasEntry(**item) for item in data)

    def to_jsonable(self) -> List[Dict[str, object]]:
        return [entry.__dict__ for entry in self.entries]


def normalize_alias(value: str) -> str:
    text = normalize_key_part(value)
    replacements = {
        "+": " plus ",
        "&": " and ",
        "_": " ",
        "-": " ",
        ".": " ",
        "/": " ",
    }
    for needle, replacement in replacements.items():
        text = text.replace(needle, replacement)
    words = text.split()
    normalized = "".join(words)
    if normalized.startswith("lib") and len(normalized) > 5:
        without_lib = normalized[3:]
        if without_lib in {"ssl", "crypto", "z", "curl", "sqlite3", "mbedtls", "xml2", "expat", "pcap", "wolfssl"}:
            return without_lib
    return normalized


def identifier_version(version: Optional[str]) -> Optional[str]:
    """Return the version value safe to embed in PURL/CPE identifiers."""

    if version is None:
        return None
    value = str(version).strip()
    if value.casefold() in {"", "unknown", "*", "-", "n/a", "none", "null"}:
        return None
    return value


def builtin_alias_database() -> AliasDatabase:
    return AliasDatabase(
        [
            ComponentAliasEntry(
                canonical_component="OpenSSL",
                canonical_id="component:openssl",
                aliases=[
                    "openssl",
                    "OpenSSL Project OpenSSL",
                    "libssl",
                    "libssl.so",
                    "libcrypto",
                    "libcrypto.so",
                    "openssl-libs",
                ],
                purl_type="generic",
                purl_name="openssl",
                cpe_vendor="openssl",
                cpe_product="openssl",
                ecosystem="crypto",
            ),
            ComponentAliasEntry(
                canonical_component="BusyBox",
                canonical_id="component:busybox",
                aliases=["busybox", "busybox-static", "/bin/busybox"],
                purl_type="generic",
                purl_name="busybox",
                cpe_vendor="busybox",
                cpe_product="busybox",
                ecosystem="userspace",
            ),
            ComponentAliasEntry(
                canonical_component="zlib",
                canonical_id="component:zlib",
                aliases=["zlib", "libz", "libz.so", "zlib1g"],
                purl_type="generic",
                purl_name="zlib",
                cpe_vendor="zlib",
                cpe_product="zlib",
                ecosystem="compression",
            ),
            ComponentAliasEntry(
                canonical_component="Dropbear SSH",
                canonical_id="component:dropbear",
                aliases=["dropbear", "dropbear ssh", "dropbearmulti", "dropbearkey"],
                purl_type="generic",
                purl_name="dropbear",
                cpe_vendor="dropbear_ssh_project",
                cpe_product="dropbear_ssh",
                ecosystem="network",
            ),
            ComponentAliasEntry(
                canonical_component="curl",
                canonical_id="component:curl",
                aliases=["curl", "libcurl", "libcurl.so", "curl libcurl"],
                purl_type="generic",
                purl_name="curl",
                cpe_vendor="haxx",
                cpe_product="curl",
                ecosystem="network",
            ),
            ComponentAliasEntry(
                canonical_component="OpenSSH",
                canonical_id="component:openssh",
                aliases=["openssh", "openssh-server", "sshd", "ssh", "sftp-server"],
                purl_type="generic",
                purl_name="openssh",
                cpe_vendor="openbsd",
                cpe_product="openssh",
                ecosystem="network",
            ),
            ComponentAliasEntry(
                canonical_component="nginx",
                canonical_id="component:nginx",
                aliases=["nginx", "nginx-full", "nginx-light"],
                purl_type="generic",
                purl_name="nginx",
                cpe_vendor="nginx",
                cpe_product="nginx",
                ecosystem="web",
            ),
            ComponentAliasEntry(
                canonical_component="lighttpd",
                canonical_id="component:lighttpd",
                aliases=["lighttpd", "lighty"],
                purl_type="generic",
                purl_name="lighttpd",
                cpe_vendor="lighttpd",
                cpe_product="lighttpd",
                ecosystem="web",
            ),
            ComponentAliasEntry(
                canonical_component="mbedTLS",
                canonical_id="component:mbedtls",
                aliases=["mbedtls", "mbed tls", "libmbedtls", "polarssl"],
                purl_type="generic",
                purl_name="mbedtls",
                cpe_vendor="arm",
                cpe_product="mbed_tls",
                ecosystem="crypto",
            ),
            ComponentAliasEntry(
                canonical_component="SQLite",
                canonical_id="component:sqlite",
                aliases=["sqlite", "sqlite3", "libsqlite3", "libsqlite3.so"],
                purl_type="generic",
                purl_name="sqlite",
                cpe_vendor="sqlite",
                cpe_product="sqlite",
                ecosystem="database",
            ),
            ComponentAliasEntry(
                canonical_component="uClibc",
                canonical_id="component:uclibc",
                aliases=["uclibc", "uClibc", "libc.so.0"],
                purl_type="generic",
                purl_name="uclibc",
                cpe_vendor="uclibc",
                cpe_product="uclibc",
                ecosystem="libc",
            ),
            ComponentAliasEntry(
                canonical_component="dnsmasq",
                canonical_id="component:dnsmasq",
                aliases=["dnsmasq"],
                purl_type="generic",
                purl_name="dnsmasq",
                cpe_vendor="thekelleys",
                cpe_product="dnsmasq",
                ecosystem="network",
            ),
            ComponentAliasEntry(
                canonical_component="hostapd",
                canonical_id="component:hostapd",
                aliases=["hostapd", "hostapd_cli"],
                purl_type="generic",
                purl_name="hostapd",
                cpe_vendor="w1.fi",
                cpe_product="hostapd",
                ecosystem="wireless",
            ),
            ComponentAliasEntry(
                canonical_component="wpa_supplicant",
                canonical_id="component:wpa_supplicant",
                aliases=["wpa_supplicant", "wpa supplicant", "wpa-supplicant", "wpa_cli"],
                purl_type="generic",
                purl_name="wpa_supplicant",
                cpe_vendor="w1.fi",
                cpe_product="wpa_supplicant",
                ecosystem="wireless",
            ),
            ComponentAliasEntry(
                canonical_component="iptables",
                canonical_id="component:iptables",
                aliases=["iptables", "ip6tables", "xtables"],
                purl_type="generic",
                purl_name="iptables",
                cpe_vendor="netfilter",
                cpe_product="iptables",
                ecosystem="network",
            ),
            ComponentAliasEntry(
                canonical_component="PPP",
                canonical_id="component:ppp",
                aliases=["ppp", "pppd", "ppp daemon"],
                purl_type="generic",
                purl_name="ppp",
                cpe_vendor="point-to-point_protocol_project",
                cpe_product="point-to-point_protocol",
                ecosystem="network",
            ),
            ComponentAliasEntry(
                canonical_component="miniupnpd",
                canonical_id="component:miniupnpd",
                aliases=["miniupnpd", "miniupnp daemon"],
                purl_type="generic",
                purl_name="miniupnpd",
                cpe_vendor="miniupnp_project",
                cpe_product="miniupnpd",
                ecosystem="network",
            ),
            ComponentAliasEntry(
                canonical_component="libxml2",
                canonical_id="component:libxml2",
                aliases=["libxml2", "xml2", "libxml2.so"],
                purl_type="generic",
                purl_name="libxml2",
                cpe_vendor="xmlsoft",
                cpe_product="libxml2",
                ecosystem="xml",
            ),
            ComponentAliasEntry(
                canonical_component="Expat",
                canonical_id="component:expat",
                aliases=["expat", "libexpat", "libexpat.so", "XML Expat"],
                purl_type="generic",
                purl_name="expat",
                cpe_vendor="libexpat_project",
                cpe_product="libexpat",
                ecosystem="xml",
            ),
            ComponentAliasEntry(
                canonical_component="Linux kernel",
                canonical_id="component:linux_kernel",
                aliases=["linux kernel", "linux-kernel", "kernel", "Linux"],
                purl_type="generic",
                purl_name="linux_kernel",
                cpe_vendor="linux",
                cpe_product="linux_kernel",
                cpe_part="o",
                ecosystem="kernel",
            ),
            ComponentAliasEntry(
                canonical_component="libpcap",
                canonical_id="component:libpcap",
                aliases=["libpcap", "libpcap.so", "pcap"],
                purl_type="generic",
                purl_name="libpcap",
                cpe_vendor="tcpdump",
                cpe_product="libpcap",
                ecosystem="network",
            ),
            ComponentAliasEntry(
                canonical_component="wolfSSL",
                canonical_id="component:wolfssl",
                aliases=["wolfssl", "wolfSSL", "libwolfssl", "cyassl", "CyaSSL", "libcyassl"],
                purl_type="generic",
                purl_name="wolfssl",
                cpe_vendor="wolfssl",
                cpe_product="wolfssl",
                ecosystem="crypto",
            ),
            ComponentAliasEntry(
                canonical_component="Samba",
                canonical_id="component:samba",
                aliases=["samba", "smbd", "nmbd"],
                purl_type="generic",
                purl_name="samba",
                cpe_vendor="samba",
                cpe_product="samba",
                ecosystem="network",
            ),
            ComponentAliasEntry(
                canonical_component="Avahi",
                canonical_id="component:avahi",
                aliases=["avahi", "avahi-daemon", "avahi daemon"],
                purl_type="generic",
                purl_name="avahi",
                cpe_vendor="avahi",
                cpe_product="avahi",
                ecosystem="network",
            ),
            ComponentAliasEntry(
                canonical_component="NTP",
                canonical_id="component:ntp",
                aliases=["ntp", "ntpd", "ntpdate"],
                purl_type="generic",
                purl_name="ntp",
                cpe_vendor="ntp",
                cpe_product="ntp",
                ecosystem="time",
            ),
            ComponentAliasEntry(
                canonical_component="OpenVPN",
                canonical_id="component:openvpn",
                aliases=["openvpn", "OpenVPN"],
                purl_type="generic",
                purl_name="openvpn",
                cpe_vendor="openvpn",
                cpe_product="openvpn",
                ecosystem="vpn",
            ),
        ]
    )


def unknown_component(raw_name: str, raw_version: Optional[str], confidence: float = 0.0) -> NormalizedComponent:
    slug = slugify(raw_name)
    return NormalizedComponent(
        raw_name=raw_name,
        raw_version=raw_version,
        canonical_component=raw_name.strip(),
        canonical_id=f"component:unknown:{slug}",
        purl=None,
        cpe=None,
        aliases=[raw_name],
        confidence=confidence,
        match_type="unknown",
        match_score=0.0,
    )
