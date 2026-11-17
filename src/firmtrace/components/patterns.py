"""Shared component-name and version pattern helpers."""

from __future__ import annotations

import re
from typing import Dict, Iterable, Iterator, Optional, Tuple

from firmtrace.components.records import canonical_component_name


COMPONENT_VERSION_PATTERNS = [
    ("OpenSSL", re.compile(r"\bOpenSSL[ /_-]+([0-9][A-Za-z0-9.+~:_-]*)\b", re.I)),
    ("BusyBox", re.compile(r"\bBusyBox\s+v?([0-9][A-Za-z0-9.+~:_-]*)\b", re.I)),
    ("zlib", re.compile(r"\bzlib(?:\s+version)?[ /_-]+([0-9][A-Za-z0-9.+~:_-]*)\b", re.I)),
    ("Dropbear SSH", re.compile(r"\bDropbear(?:\s+sshd)?\s+v?([0-9][A-Za-z0-9.+~:_-]*)\b", re.I)),
    ("curl", re.compile(r"\b(?:libcurl|curl)[ /]([0-9][A-Za-z0-9.+~:_-]*)\b", re.I)),
    ("OpenSSH", re.compile(r"\bOpenSSH[_ /-]+([0-9][A-Za-z0-9.+~:_-]*)\b", re.I)),
    ("nginx", re.compile(r"\bnginx/([0-9][A-Za-z0-9.+~:_-]*)\b", re.I)),
    ("lighttpd", re.compile(r"\blighttpd/([0-9][A-Za-z0-9.+~:_-]*)\b", re.I)),
    ("mbedTLS", re.compile(r"\bmbed\s*TLS[ /_-]+([0-9][A-Za-z0-9.+~:_-]*)\b", re.I)),
    ("SQLite", re.compile(r"\bSQLite\s+version\s+([0-9][A-Za-z0-9.+~:_-]*)\b", re.I)),
    ("uClibc", re.compile(r"\buClibc[ /_-]+([0-9][A-Za-z0-9.+~:_-]*)\b", re.I)),
    ("dnsmasq", re.compile(r"\bdnsmasq(?:\s+version\s+|[ /_-]+)v?([0-9][A-Za-z0-9.+~:_-]*)\b", re.I)),
    ("hostapd", re.compile(r"\bhostapd(?:\s+v|[ /_-]+v?)([0-9][A-Za-z0-9.+~:_-]*)\b", re.I)),
    (
        "wpa_supplicant",
        re.compile(r"\bwpa_supplicant(?:\s+v|[ /_-]+v?)([0-9][A-Za-z0-9.+~:_-]*)\b", re.I),
    ),
    ("iptables", re.compile(r"\biptables\s+v?([0-9][A-Za-z0-9.+~:_-]*)\b", re.I)),
    ("PPP", re.compile(r"\bpppd(?:\s+version\s+|[ /_-]+)v?([0-9][A-Za-z0-9.+~:_-]*)\b", re.I)),
    ("miniupnpd", re.compile(r"\bminiupnpd(?:\s+version\s+|[ /_-]+)v?([0-9][A-Za-z0-9.+~:_-]*)\b", re.I)),
    ("libxml2", re.compile(r"\blibxml2(?:\s+version\s+|[ /_-]+)([0-9][A-Za-z0-9.+~:_-]*)\b", re.I)),
    ("Expat", re.compile(r"\b(?:XML[-_ ])?Expat(?:\s+version\s+|[ /_-]+)([0-9][A-Za-z0-9.+~:_-]*)\b", re.I)),
    ("Linux kernel", re.compile(r"\bLinux\s+version\s+([0-9][A-Za-z0-9.+~:_-]*)\b", re.I)),
    ("libpcap", re.compile(r"\blibpcap(?:\s+version\s+|[ /_-]+)([0-9][A-Za-z0-9.+~:_-]*)\b", re.I)),
    ("wolfSSL", re.compile(r"\b(?:wolfSSL|CyaSSL)[ /_-]+([0-9][A-Za-z0-9.+~:_-]*)\b", re.I)),
    ("Samba", re.compile(r"\bSamba\s+version\s+([0-9][A-Za-z0-9.+~:_-]*)\b", re.I)),
    ("Avahi", re.compile(r"\bavahi(?:-daemon)?[ /_-]+([0-9][A-Za-z0-9.+~:_-]*)\b", re.I)),
    ("NTP", re.compile(r"\b(?:ntpd|ntp)[ /_-]+(?:version[ /_-]+)?([0-9][A-Za-z0-9.+~:_-]*)\b", re.I)),
    ("OpenVPN", re.compile(r"\bOpenVPN[ /_-]+([0-9][A-Za-z0-9.+~:_-]*)\b", re.I)),
]

PATH_COMPONENT_PATTERNS = [
    ("OpenSSL", re.compile(r"(?:^|/)(?:libssl|libcrypto)\.so(?:\.([0-9][A-Za-z0-9._-]*))?", re.I)),
    ("BusyBox", re.compile(r"(?:^|/)busybox(?:$|[._-])", re.I)),
    ("zlib", re.compile(r"(?:^|/)libz\.so(?:\.([0-9][A-Za-z0-9._-]*))?", re.I)),
    ("Dropbear SSH", re.compile(r"(?:^|/)(?:dropbear|dropbearkey)(?:$|[._-])", re.I)),
    ("curl", re.compile(r"(?:^|/)libcurl\.so(?:\.([0-9][A-Za-z0-9._-]*))?", re.I)),
    ("OpenSSH", re.compile(r"(?:^|/)(?:sshd|ssh|scp|sftp-server)(?:$|[._-])", re.I)),
    ("nginx", re.compile(r"(?:^|/)nginx(?:$|[._-])", re.I)),
    ("lighttpd", re.compile(r"(?:^|/)lighttpd(?:$|[._-])", re.I)),
    ("mbedTLS", re.compile(r"(?:^|/)libmbed(?:tls|crypto|x509)\.so(?:\.([0-9][A-Za-z0-9._-]*))?", re.I)),
    ("SQLite", re.compile(r"(?:^|/)libsqlite3?\.so(?:\.([0-9][A-Za-z0-9._-]*))?", re.I)),
    ("dnsmasq", re.compile(r"(?:^|/)dnsmasq(?:$|[._-])", re.I)),
    ("hostapd", re.compile(r"(?:^|/)hostapd(?:$|[._-])", re.I)),
    ("wpa_supplicant", re.compile(r"(?:^|/)wpa_supplicant(?:$|[._-])", re.I)),
    ("iptables", re.compile(r"(?:^|/)(?:iptables|ip6tables)(?:$|[._-])", re.I)),
    ("PPP", re.compile(r"(?:^|/)pppd(?:$|[._-])", re.I)),
    ("miniupnpd", re.compile(r"(?:^|/)miniupnpd(?:$|[._-])", re.I)),
    ("libxml2", re.compile(r"(?:^|/)libxml2\.so(?:\.([0-9][A-Za-z0-9._-]*))?", re.I)),
    ("Expat", re.compile(r"(?:^|/)libexpat\.so(?:\.([0-9][A-Za-z0-9._-]*))?", re.I)),
    ("Linux kernel", re.compile(r"(?:^|/)lib/modules/([0-9][A-Za-z0-9._+-]*)/", re.I)),
    ("libpcap", re.compile(r"(?:^|/)libpcap\.so(?:\.([0-9][A-Za-z0-9._-]*))?", re.I)),
    ("wolfSSL", re.compile(r"(?:^|/)lib(?:wolfssl|cyassl)\.so(?:\.([0-9][A-Za-z0-9._-]*))?", re.I)),
    (
        "Samba",
        re.compile(
            r"(?:^|/)(?:smbd|nmbd|samba|libsmbclient|libwbclient)\b"
            r"(?:$|[._-]|\.so(?:\.([0-9][A-Za-z0-9._-]*))?)",
            re.I,
        ),
    ),
    ("Avahi", re.compile(r"(?:^|/)avahi-daemon(?:$|[._-])", re.I)),
    ("NTP", re.compile(r"(?:^|/)(?:ntpd|ntpdate)(?:$|[._-])", re.I)),
    ("OpenVPN", re.compile(r"(?:^|/)openvpn(?:$|[._-])", re.I)),
]

SYMBOL_SIGNATURES: Dict[str, Tuple[str, Tuple[str, ...]]] = {
    "openssl-core": (
        "OpenSSL",
        (
            "SSL_library_init",
            "OPENSSL_init_ssl",
            "EVP_EncryptInit_ex",
            "X509_get_subject_name",
        ),
    ),
    "zlib-core": (
        "zlib",
        (
            "inflateInit_",
            "deflateInit_",
            "zlibVersion",
        ),
    ),
    "dropbear-core": (
        "Dropbear SSH",
        (
            "dropbear_exit",
            "svr_session",
            "dropbearkey",
        ),
    ),
    "curl-core": (
        "curl",
        (
            "curl_easy_perform",
            "curl_easy_setopt",
            "curl_version_info",
        ),
    ),
    "mbedtls-core": (
        "mbedTLS",
        (
            "mbedtls_ssl_init",
            "mbedtls_x509_crt_parse",
        ),
    ),
    "uclibc-core": (
        "uClibc",
        (
            "__uClibc_main",
            "__uClibc_start_main",
        ),
    ),
    "dnsmasq-core": (
        "dnsmasq",
        (
            "lease_init",
            "dhcp_reply",
            "dnsmasq_version",
        ),
    ),
    "hostapd-core": (
        "hostapd",
        (
            "hostapd_cli",
            "hostapd_config_read",
            "wpa_auth_sm_event",
        ),
    ),
    "wpa-supplicant-core": (
        "wpa_supplicant",
        (
            "wpa_supplicant_init",
            "wpa_supplicant_add_iface",
            "wpa_ctrl_request",
        ),
    ),
    "iptables-core": (
        "iptables",
        (
            "iptables_globals",
            "do_command4",
            "xtables_find_match",
        ),
    ),
    "libxml2-core": (
        "libxml2",
        (
            "xmlReadMemory",
            "xmlParseDoc",
            "xmlFreeDoc",
        ),
    ),
    "expat-core": (
        "Expat",
        (
            "XML_ParserCreate",
            "XML_Parse",
            "XML_ExpatVersion",
        ),
    ),
    "wolfssl-core": (
        "wolfSSL",
        (
            "wolfSSL_Init",
            "wolfSSL_CTX_new",
            "CyaSSL_Init",
        ),
    ),
    "samba-core": (
        "Samba",
        (
            "smbd_process",
            "smb_register_auth",
            "samba_version_string",
        ),
    ),
}


PRINTABLE_BYTES_RE = re.compile(rb"[\x09\x20-\x7e]{4,}")
SHORT_NUMERIC_VERSION_RE = re.compile(r"^\d{1,2}$")
UCLIBC_TOOLCHAIN_VERSION_RE = re.compile(r"\buclibc-[34]\.\d+\.\d+\b", re.I)
UCLIBC_COMPOSITE_TOOLCHAIN_SUFFIX_RE = re.compile(r"-(?:glibc|gcc|binutils)-\d", re.I)
OPENSSL_ABI_SYMBOL_VERSION_RE = re.compile(r"^OPENSSL_\d+_\d+_\d+[a-z]?$", re.I)

PACKAGE_FILENAME_SUFFIX_RE = re.compile(
    r"\.(?:tar(?:\.(?:gz|bz2|xz))?|tgz|tbz2?|zip|ipk|deb|rpm|apk|pkg)\b",
    re.I,
)


PACKAGE_ALIASES = {
    "openssl": "OpenSSL",
    "libopenssl": "OpenSSL",
    "libssl": "OpenSSL",
    "libcrypto": "OpenSSL",
    "busybox": "BusyBox",
    "zlib": "zlib",
    "libz": "zlib",
    "dropbear": "Dropbear SSH",
    "libcurl": "curl",
    "curl": "curl",
    "openssh": "OpenSSH",
    "openssh-server": "OpenSSH",
    "nginx": "nginx",
    "lighttpd": "lighttpd",
    "mbedtls": "mbedTLS",
    "libmbedtls": "mbedTLS",
    "sqlite": "SQLite",
    "sqlite3": "SQLite",
    "libsqlite3": "SQLite",
    "uclibc": "uClibc",
    "dnsmasq": "dnsmasq",
    "hostapd": "hostapd",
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
    "linux-kernel": "Linux kernel",
    "kernel": "Linux kernel",
    "libpcap": "libpcap",
    "wolfssl": "wolfSSL",
    "libwolfssl": "wolfSSL",
    "cyassl": "wolfSSL",
    "samba": "Samba",
    "samba4": "Samba",
    "smbd": "Samba",
    "libsmbclient": "Samba",
    "libwbclient": "Samba",
    "avahi": "Avahi",
    "avahi-daemon": "Avahi",
    "ntp": "NTP",
    "ntpd": "NTP",
    "openvpn": "OpenVPN",
}


def normalize_package_name(name: str) -> Optional[str]:
    key = name.strip().casefold().replace("_", "-")
    if key in PACKAGE_ALIASES:
        return PACKAGE_ALIASES[key]
    compact = key.replace("-", "")
    for alias, component in PACKAGE_ALIASES.items():
        if compact == alias.replace("-", ""):
            return component
    canonical = canonical_component_name(name)
    return canonical if canonical != name.strip() else None


def normalize_version(version: Optional[str]) -> Optional[str]:
    if not version:
        return None
    value = version.strip()
    value = re.sub(r"^\d+:", "", value)
    value = re.split(r"\s+", value, maxsplit=1)[0]
    value = value.strip(" ,;:()[]")
    value = re.sub(r"\.(?:cnf|conf|cfg|ini|html?|txt|pdf)$", "", value, flags=re.I)
    value = re.sub(r"\.so$", "", value, flags=re.I)
    value = re.sub(r"[-_]?devel[-_][A-Fa-f0-9]{7,}$", "", value)
    value = re.sub(r"-(?:r|rev)?\d+$", "", value, flags=re.I)
    if re.fullmatch(r"\d+(?:_\d+)+[A-Za-z]?", value):
        value = value.replace("_", ".")
    else:
        value = re.sub(r"_[A-Za-z0-9]+$", "", value)
    if re.fullmatch(r"[A-Fa-f0-9]{12,}", value):
        return None
    if re.fullmatch(r"\d{6,}", value):
        return None
    return value or None


def normalize_component_version(component: str, version: Optional[str]) -> Optional[str]:
    value = normalize_version(version)
    if component == "uClibc" and value:
        value = UCLIBC_COMPOSITE_TOOLCHAIN_SUFFIX_RE.split(value, maxsplit=1)[0]
    return value


def find_component_versions(text: str) -> Iterator[Tuple[str, str, str]]:
    for component, version, matched, _ in find_component_versions_with_context(text):
        yield component, version, matched


def find_component_versions_with_context(text: str) -> Iterator[Tuple[str, str, str, str]]:
    """Yield a bounded source-string context alongside each version match."""
    for component, pattern in COMPONENT_VERSION_PATTERNS:
        for match in pattern.finditer(text):
            matched = match.group(0)
            if component == "OpenSSL" and re.search(r"\.cnf\b", matched, re.I):
                continue
            if component == "OpenSSL" and OPENSSL_ABI_SYMBOL_VERSION_RE.fullmatch(matched):
                continue
            if PACKAGE_FILENAME_SUFFIX_RE.search(matched):
                continue
            if component == "zlib" and re.match(r"\bZLIB_[0-9]", matched):
                continue
            version = normalize_component_version(component, match.group(1))
            if version:
                line_start = text.rfind("\n", 0, match.start()) + 1
                line_end = text.find("\n", match.end())
                if line_end < 0:
                    line_end = len(text)
                context_start = max(line_start, match.start() - 80)
                context_end = min(line_end, match.end() + 80)
                yield component, version, matched, text[context_start:context_end]


def is_precision_version_claim(
    component: str,
    version: Optional[str],
    matched_text: str,
    file_path: Optional[str] = None,
    *,
    string_context: Optional[str] = None,
) -> bool:
    """Return whether a string-derived version is precise enough to keep."""

    if not version:
        return False
    if "\n" in matched_text or "\r" in matched_text:
        return False
    if "." not in version:
        return False
    if SHORT_NUMERIC_VERSION_RE.fullmatch(version):
        return False
    if component == "OpenSSL" and string_context:
        if re.search(r"\bpart of\s+OpenSSL\b", string_context, re.I):
            return False
    if component == "uClibc" and UCLIBC_TOOLCHAIN_VERSION_RE.search(matched_text):
        return _is_uclibc_runtime_path(file_path or "")
    if component == "uClibc" and not version.startswith(("0.", "1.")):
        return False
    return True


def _is_uclibc_runtime_path(file_path: str) -> bool:
    normalized = file_path.replace("\\", "/").casefold()
    filename = normalized.rsplit("/", maxsplit=1)[-1]
    return filename.startswith("libc.so") or "uclibc" in filename


def find_path_component(path: str) -> Optional[Tuple[str, Optional[str], str]]:
    normalized_path = path.replace("\\", "/")
    for component, pattern in PATH_COMPONENT_PATTERNS:
        match = pattern.search(normalized_path)
        if match:
            version = normalize_version(match.group(1) if match.groups() else None)
            if ".so." in match.group(0).casefold():
                version = None
            return component, version, match.group(0)
    return None


def printable_strings(data: bytes, min_length: int = 4) -> Iterable[str]:
    if min_length != 4:
        pattern = re.compile(rb"[\x09\x20-\x7e]{" + str(min_length).encode("ascii") + rb",}")
    else:
        pattern = PRINTABLE_BYTES_RE
    for match in pattern.finditer(data):
        yield match.group(0).decode("ascii", errors="ignore")
