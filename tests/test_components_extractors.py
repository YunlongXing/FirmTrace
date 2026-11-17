from firmtrace.components.extractors import ComponentEvidenceExtractor
from firmtrace.components.records import (
    EVIDENCE_BINARY_STRING,
    EVIDENCE_FILE_PATH,
    EVIDENCE_PACKAGE_METADATA,
    EVIDENCE_SYMBOL_SIGNATURE,
)


def test_extracts_package_binary_path_and_symbol_evidence(tmp_path):
    status = tmp_path / "usr/lib/opkg/status"
    status.parent.mkdir(parents=True)
    status.write_text(
        "Package: openssl\n"
        "Version: 1.0.1u-r0\n"
        "Architecture: mips\n\n"
        "Package: busybox\n"
        "Version: 1.31.1-r2\n",
        encoding="utf-8",
    )
    libssl = tmp_path / "usr/lib/libssl.so"
    libssl.parent.mkdir(parents=True, exist_ok=True)
    libssl.write_bytes(
        b"\x00OpenSSL 1.0.1u 22 Sep 2016\x00"
        b"SSL_library_init\x00EVP_EncryptInit_ex\x00"
    )

    evidence = ComponentEvidenceExtractor().extract(tmp_path)
    by_type = {(item.component_name, item.version, item.source_type) for item in evidence}

    assert ("OpenSSL", "1.0.1u", EVIDENCE_PACKAGE_METADATA) in by_type
    assert ("BusyBox", "1.31.1", EVIDENCE_PACKAGE_METADATA) in by_type
    assert ("OpenSSL", "1.0.1u", EVIDENCE_BINARY_STRING) in by_type
    assert ("OpenSSL", None, EVIDENCE_FILE_PATH) in by_type
    assert ("OpenSSL", None, EVIDENCE_SYMBOL_SIGNATURE) in by_type


def test_extracts_apk_package_metadata(tmp_path):
    installed = tmp_path / "lib/apk/db/installed"
    installed.parent.mkdir(parents=True)
    installed.write_text("P:zlib\nV:1.2.11-r3\n\nP:libcurl\nV:7.66.0-r0\n", encoding="utf-8")

    evidence = ComponentEvidenceExtractor().extract_package_metadata(tmp_path)

    assert {(item.component_name, item.version) for item in evidence} == {
        ("zlib", "1.2.11"),
        ("curl", "7.66.0"),
    }


def test_nested_deb_control_and_combined_binary_context(tmp_path):
    package = tmp_path / "recursive/openssl_1.0.2t_all.deb_nested"
    control = package / "control.tar.gz_nested/control"
    control.parent.mkdir(parents=True)
    control.write_text("Package: openssl-1.0.2-apollolake-bin\nVersion: 1.0.2t-25556-s2\n", encoding="utf-8")
    library = package / "data.tar.gz_nested/usr/lib/libcrypto.so"
    library.parent.mkdir(parents=True)
    library.write_bytes(
        b"\x7fELF\x00OpenSSL 1.0.2u-fips 20 Dec 2019\x00"
        b"MD4 part of OpenSSL 1.0.2u 20 Dec 2019\x00"
    )

    evidence = ComponentEvidenceExtractor().extract(tmp_path)
    versions = {(item.source_type, item.version) for item in evidence if item.component_name == "OpenSSL" and item.version}
    assert (EVIDENCE_PACKAGE_METADATA, "1.0.2t-25556-s2") in versions
    assert (EVIDENCE_BINARY_STRING, "1.0.2u-fips") in versions
    assert (EVIDENCE_BINARY_STRING, "1.0.2u") not in versions
    assert (EVIDENCE_BINARY_STRING, "1.0.2-apollolake-bin") not in versions
    assert any(item.metadata.get("string_context") for item in evidence if item.source_type == EVIDENCE_BINARY_STRING)


def test_extracts_elf_metadata_from_elf_file(tmp_path):
    elf = tmp_path / "usr/lib/libcrypto.so.1.0.1u"
    elf.parent.mkdir(parents=True)
    elf.write_bytes(b"\x7fELF\x00\x00OpenSSL 1.0.1u\x00")

    evidence = ComponentEvidenceExtractor().extract_elf_metadata(tmp_path)

    assert any(item.component_name == "OpenSSL" and item.version == "1.0.1u" for item in evidence)


def test_openssl_module_strings_do_not_create_upstream_version_claims(tmp_path):
    library = tmp_path / "usr/lib/libcrypto.so.1.0.0"
    library.parent.mkdir(parents=True)
    library.write_bytes(
        b"\x7fELF\x00OpenSSL 1.0.2u-fips  20 Dec 2019\x00"
        b"MD4 part of OpenSSL 1.0.2u  20 Dec 2019\x00"
    )

    binary = ComponentEvidenceExtractor().extract_binary_string_evidence(tmp_path)
    elf = ComponentEvidenceExtractor().extract_elf_metadata(tmp_path)
    for evidence in (binary, elf):
        openssl = [item for item in evidence if item.component_name == "OpenSSL" and item.version]
        assert not any(item.version == "1.0.2u" for item in openssl)
        assert any(item.version == "1.0.2u-fips" for item in openssl)
        assert any("OpenSSL 1.0.2u-fips" in item.metadata.get("string_context", "") for item in openssl)


def test_binary_version_parser_ignores_config_suffixes_and_zlib_abi_symbols(tmp_path):
    blob = tmp_path / "usr/bin/app"
    blob.parent.mkdir(parents=True)
    blob.write_bytes(
        b"\x00OpenSSL 0.9.8.cnf\x00"
        b"ZLIB_1.2.5.1\x00"
        b"zlib/1.2.7\x00"
    )

    evidence = ComponentEvidenceExtractor().extract_binary_string_evidence(tmp_path)
    versions = {(item.component_name, item.version, item.matched_text) for item in evidence}

    assert ("zlib", "1.2.7", "zlib/1.2.7") in versions
    assert not any(item.component_name == "OpenSSL" and item.version == "0.9.8" for item in evidence)
    assert not any(item.component_name == "zlib" and item.version == "1.2.5.1" for item in evidence)


def test_shared_library_soname_path_versions_are_not_treated_as_component_versions(tmp_path):
    libz = tmp_path / "usr/lib/libz.so.1"
    libcurl = tmp_path / "usr/lib/libcurl.so.4"
    sqlite = tmp_path / "usr/lib/libsqlite3.so.0"
    libz.parent.mkdir(parents=True)
    libz.write_bytes(b"\x00")
    libcurl.write_bytes(b"\x00")
    sqlite.write_bytes(b"\x00")

    evidence = ComponentEvidenceExtractor().extract_file_path_evidence(tmp_path)
    by_component = {item.component_name: item.version for item in evidence}

    assert by_component["zlib"] is None
    assert by_component["curl"] is None
    assert by_component["SQLite"] is None


def test_binary_string_extractor_skips_archive_and_firmware_blob_wrappers(tmp_path):
    archive = tmp_path / "src" / "openssl-0.9.8v.tar.gz"
    firmware_blob = tmp_path / "image.trx"
    ubifs_blob = tmp_path / "recovery.ubi"
    release_notes = tmp_path / "release_notes.doc"
    xlsx_strings = tmp_path / "release.xlsx_nested" / "release.xlsx" / "xl" / "sharedStrings.xml"
    package_list = tmp_path / "rom/optware.asus"
    binary = tmp_path / "usr/bin/app"
    archive.parent.mkdir(parents=True)
    xlsx_strings.parent.mkdir(parents=True)
    package_list.parent.mkdir(parents=True)
    binary.parent.mkdir(parents=True)
    archive.write_bytes(b"\x00OpenSSL 0.9.8v.tar.gz\x00zlib 1.09.tar.gz\x00")
    firmware_blob.write_bytes(b"\x00OpenSSH_5.9p1-1_arm.ipk\x00")
    ubifs_blob.write_bytes(b"\x00BusyBox v1.23.2\x00")
    release_notes.write_bytes(b"\x00OpenSSH 7.6\x00")
    xlsx_strings.write_text("<t>nginx/1.18.0</t>", encoding="utf-8")
    package_list.write_bytes(b"\x00openssh-5.9p1.tar.gz\x00openssl_0.9.8v-2_mipsbig.ipk\x00")
    binary.write_bytes(b"\x00OpenSSL 1.0.2u\x00")

    evidence = ComponentEvidenceExtractor().extract_binary_string_evidence(tmp_path)
    versions = {(item.component_name, item.version) for item in evidence}

    assert ("OpenSSL", "1.0.2u") in versions
    assert ("OpenSSL", "0.9.8v.tar.gz") not in versions
    assert not any(version and version.endswith(".tar.gz") for _, version in versions)
    assert not any(version and version.endswith(".ipk") for _, version in versions)
    assert ("BusyBox", "1.23.2") not in versions
    assert ("OpenSSH", "7.6") not in versions
    assert ("nginx", "1.18.0") not in versions


def test_version_normalization_filters_hashes_and_large_numeric_build_ids(tmp_path):
    blob = tmp_path / "usr/bin/web"
    blob.parent.mkdir(parents=True)
    blob.write_bytes(
        b"\x00SQLite version 3071201\x00"
        b"lighttpd/b9c46a97e2c77d287955582aa559651c2b4ae340\x00"
        b"lighttpd/1.4.25-devel-0c27aaa\x00"
        b"OPENSSL_1_1_0\x00"
        b"OpenSSL 1.1.0\x00"
    )

    evidence = ComponentEvidenceExtractor().extract_binary_string_evidence(tmp_path)
    versions = {(item.component_name, item.version) for item in evidence}
    matched_versions = {(item.component_name, item.version, item.matched_text) for item in evidence}

    assert ("lighttpd", "1.4.25") in versions
    assert ("OpenSSL", "1.1.0") in versions
    assert ("OpenSSL", "1.1.0", "OPENSSL_1_1_0") not in matched_versions
    assert not any(item.component_name == "SQLite" and item.version == "3071201" for item in evidence)
    assert not any(
        item.component_name == "lighttpd" and item.version == "b9c46a97e2c77d287955582aa559651c2b4ae340"
        for item in evidence
    )


def test_string_precision_filters_short_versions_and_toolchain_uclibc(tmp_path):
    sshd = tmp_path / "usr/sbin/sshd"
    busybox_postinst = tmp_path / "usr/lib/opkg/info/busybox.postinst"
    toolchain_lib = tmp_path / "usr/lib/libstdc++.so.6"
    toolchain_pppoe = tmp_path / "usr/sbin/pppoe-relay"
    composite_toolchain = tmp_path / "lib/libutil.so.1"
    runtime_lib = tmp_path / "lib/libc.so.0"
    sshd.parent.mkdir(parents=True)
    busybox_postinst.parent.mkdir(parents=True)
    toolchain_lib.parent.mkdir(parents=True, exist_ok=True)
    toolchain_pppoe.parent.mkdir(parents=True, exist_ok=True)
    composite_toolchain.parent.mkdir(parents=True, exist_ok=True)
    runtime_lib.parent.mkdir(parents=True, exist_ok=True)
    sshd.write_bytes(b"\x00OpenSSH_2\x00OpenSSH_5.9p1\x00")
    busybox_postinst.write_bytes(b"\x00busybox 50\x00busybox 410x\x00busybox\n6IC3\x00BusyBox v1.35.0\x00")
    toolchain_lib.write_bytes(b"\x7fELF\x00uclibc-4.5.3\x00")
    toolchain_pppoe.write_bytes(b"\x7fELF\x00uclibc/4.3.4\x00")
    composite_toolchain.write_bytes(b"\x7fELF\x00uclibc-1.0.26-glibc-2.26-binutils-2.28.1\x00")
    runtime_lib.write_bytes(b"\x7fELF\x00uClibc 0.9.33.2\x00__uClibc_main\x00")

    evidence = ComponentEvidenceExtractor().extract_binary_string_evidence(tmp_path)
    versions = {(item.component_name, item.version) for item in evidence}

    assert ("OpenSSH", "5.9p1") in versions
    assert ("BusyBox", "1.35.0") in versions
    assert ("uClibc", "0.9.33.2") in versions
    assert ("uClibc", "1.0.26") in versions
    assert ("OpenSSH", "2") not in versions
    assert ("BusyBox", "50") not in versions
    assert ("BusyBox", "410x") not in versions
    assert ("BusyBox", "6IC3") not in versions
    assert ("uClibc", "4.5.3") not in versions
    assert ("uClibc", "4.3.4") not in versions
    assert ("uClibc", "1.0.26-glibc-2.26-binutils-2.28.1") not in versions


def test_extracts_common_iot_network_component_versions(tmp_path):
    blob = tmp_path / "usr/bin/network-stack"
    blob.parent.mkdir(parents=True)
    blob.write_bytes(
        b"\x00dnsmasq version 2.86\x00"
        b"hostapd v2.10\x00"
        b"wpa_supplicant v2.9\x00"
        b"iptables v1.8.7\x00"
        b"pppd version 2.4.9\x00"
        b"miniupnpd/2.3.3\x00"
        b"OpenVPN 2.5.7\x00"
    )

    evidence = ComponentEvidenceExtractor().extract_binary_string_evidence(tmp_path)
    versions = {(item.component_name, item.version) for item in evidence}

    assert ("dnsmasq", "2.86") in versions
    assert ("hostapd", "2.10") in versions
    assert ("wpa_supplicant", "2.9") in versions
    assert ("iptables", "1.8.7") in versions
    assert ("PPP", "2.4.9") in versions
    assert ("miniupnpd", "2.3.3") in versions
    assert ("OpenVPN", "2.5.7") in versions


def test_extracts_common_iot_library_and_kernel_versions(tmp_path):
    blob = tmp_path / "usr/lib/libbundle.so"
    modules = tmp_path / "lib/modules/4.4.60/kernel/net/ipv4/tcp.ko"
    blob.parent.mkdir(parents=True)
    modules.parent.mkdir(parents=True)
    blob.write_bytes(
        b"\x7fELF\x00"
        b"libxml2 version 2.9.14\x00"
        b"XML Expat 2.4.8\x00"
        b"Linux version 4.4.60\x00"
        b"libpcap version 1.10.1\x00"
        b"wolfSSL 5.5.4\x00"
        b"Samba version 4.13.17\x00"
        b"avahi-daemon 0.6.32\x00"
        b"ntpd 4.2.8p15\x00"
        b"xmlReadMemory\x00XML_ParserCreate\x00wolfSSL_Init\x00"
    )
    modules.write_bytes(b"\x7fELF\x00")

    evidence = ComponentEvidenceExtractor().extract(tmp_path)
    versions = {(item.component_name, item.version) for item in evidence}
    by_type = {(item.component_name, item.source_type) for item in evidence}

    assert ("libxml2", "2.9.14") in versions
    assert ("Expat", "2.4.8") in versions
    assert ("Linux kernel", "4.4.60") in versions
    assert ("libpcap", "1.10.1") in versions
    assert ("wolfSSL", "5.5.4") in versions
    assert ("Samba", "4.13.17") in versions
    assert ("Avahi", "0.6.32") in versions
    assert ("NTP", "4.2.8p15") in versions
    assert ("libxml2", EVIDENCE_SYMBOL_SIGNATURE) in by_type
    assert ("Expat", EVIDENCE_SYMBOL_SIGNATURE) in by_type
    assert ("wolfSSL", EVIDENCE_SYMBOL_SIGNATURE) in by_type


def test_extracts_extended_package_metadata_aliases(tmp_path):
    status = tmp_path / "usr/lib/opkg/status"
    status.parent.mkdir(parents=True)
    status.write_text(
        "Package: dnsmasq\nVersion: 2.85-r1\n\n"
        "Package: wpa-supplicant\nVersion: 2.10-r0\n\n"
        "Package: libxml2\nVersion: 2.9.14-r2\n\n"
        "Package: libwolfssl\nVersion: 5.6.3-r0\n",
        encoding="utf-8",
    )

    evidence = ComponentEvidenceExtractor().extract_package_metadata(tmp_path)
    versions = {(item.component_name, item.version) for item in evidence}

    assert ("dnsmasq", "2.85") in versions
    assert ("wpa_supplicant", "2.10") in versions
    assert ("libxml2", "2.9.14") in versions
    assert ("wolfSSL", "5.6.3") in versions


def test_extracts_qnap_qpkg_metadata(tmp_path):
    qpkg = tmp_path / "update_pkg" / "Samba4.qpkg.extracted" / "qpkg.cfg"
    qpkg.parent.mkdir(parents=True)
    qpkg.write_text('QPKG_NAME="Samba4"\nQPKG_VER="4.13.17"\n', encoding="utf-8")

    evidence = ComponentEvidenceExtractor().extract(tmp_path)
    versions = {(item.component_name, item.version, item.extractor) for item in evidence}

    assert ("Samba", "4.13.17", "qnap_qpkg_metadata") in versions


def test_extracts_qnap_package_path_evidence(tmp_path):
    package = tmp_path / "update_pkg" / "Samba4_4.13.17_x86_64.tgz.extracted" / "lib" / "libsmbclient.so"
    package.parent.mkdir(parents=True)
    package.write_bytes(b"\x7fELF")
    curl_package = tmp_path / "update_pkg" / "libcurl_7.76.1_arm.tbz.extracted" / "libcurl.so"
    curl_package.parent.mkdir(parents=True)
    curl_package.write_bytes(b"\x7fELF")

    evidence = ComponentEvidenceExtractor().extract(tmp_path)
    qnap_evidence = {
        (item.component_name, item.version, item.extractor)
        for item in evidence
        if item.extractor == "qnap_package_path"
    }

    assert ("Samba", "4.13.17", "qnap_package_path") in qnap_evidence
    assert ("curl", "7.76.1", "qnap_package_path") in qnap_evidence


def test_extractor_skips_symlink_permission_edges(tmp_path):
    root = tmp_path / "root"
    root.mkdir()
    (root / "openssl.txt").write_text("OpenSSL 1.1.1w", encoding="utf-8")
    (root / "dangling").symlink_to("/root/firmtrace-unreadable-target")

    evidence = ComponentEvidenceExtractor().extract(root)

    assert any(item.component_name == "OpenSSL" and item.version == "1.1.1w" for item in evidence)
