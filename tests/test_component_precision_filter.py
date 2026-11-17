import json

from firmtrace.cli import main
from firmtrace.evaluation.component_precision_filter import filter_component_normalization_run


def test_component_precision_filter_demotes_abi_tags_and_drops_reference_rows(tmp_path):
    normalized_dir = tmp_path / "normalized"
    component_dir = tmp_path / "components"
    normalized_dir.mkdir()
    component_dir.mkdir()

    rows = [
        _normalized_row(1, "ASUS", "libxml2", "2.5.0", "pkg:generic/libxml2@2.5.0", "cpe:2.3:a:xmlsoft:libxml2:2.5.0:*:*:*:*:*:*:*"),
        _normalized_row(2, "ASUS", "OpenSSH", "3.0", "pkg:generic/openssh@3.0", "cpe:2.3:a:openbsd:openssh:3.0:*:*:*:*:*:*:*"),
        _normalized_row(3, "ASUS", "OpenSSL", "1.0.2u", "pkg:generic/openssl@1.0.2u", "cpe:2.3:a:openssl:openssl:1.0.2u:*:*:*:*:*:*:*"),
    ]
    _write_jsonl(normalized_dir / "normalized_components.jsonl", rows)
    _write_jsonl(normalized_dir / "normalized_top1_components.jsonl", rows)
    _write_jsonl(
        component_dir / "component_identifications.jsonl",
        [
            _identification_row(1, "ASUS", "libxml2", "2.5.0", [_evidence("elf_metadata", "libxml2", "2.5.0", "usr/lib/libxml2.so", "LIBXML2_2.5.0")]),
            _identification_row(2, "ASUS", "OpenSSH", "3.0", [_evidence("binary_string", "OpenSSH", "3.0", "usr/share/nmap/nmap-os-db", "OpenSSH 3.0")]),
            _identification_row(3, "ASUS", "OpenSSL", "1.0.2u", [_evidence("binary_string", "OpenSSL", "1.0.2u", "usr/lib/libssl.so", "OpenSSL 1.0.2u")]),
        ],
    )

    summary = filter_component_normalization_run(
        normalized_run_dir=str(normalized_dir),
        component_run_dir=str(component_dir),
        output_dir=str(tmp_path / "filtered"),
        name="filtered",
    )

    assert summary["actions"] == {"demote_version": 1, "drop": 1}
    top1 = _read_jsonl(tmp_path / "filtered" / "normalized_top1_components.jsonl")
    by_index = {row["identification_index"]: row for row in top1}
    assert set(by_index) == {"1", "3"}
    assert by_index["1"]["raw_version"] == "unknown"
    assert by_index["1"]["purl"] == "pkg:generic/libxml2"
    assert by_index["1"]["cpe"] == "cpe:2.3:a:xmlsoft:libxml2:*:*:*:*:*:*:*:*"
    assert by_index["3"]["raw_version"] == "1.0.2u"


def test_component_precision_filter_keeps_package_metadata_version(tmp_path):
    normalized_dir = tmp_path / "normalized"
    component_dir = tmp_path / "components"
    normalized_dir.mkdir()
    component_dir.mkdir()

    rows = [_normalized_row(1, "NETGEAR", "libxml2", "2.9.14", "pkg:generic/libxml2@2.9.14", "cpe:2.3:a:xmlsoft:libxml2:2.9.14:*:*:*:*:*:*:*")]
    _write_jsonl(normalized_dir / "normalized_components.jsonl", rows)
    _write_jsonl(normalized_dir / "normalized_top1_components.jsonl", rows)
    _write_jsonl(
        component_dir / "component_identifications.jsonl",
        [
            _identification_row(
                1,
                "NETGEAR",
                "libxml2",
                "2.9.14",
                [_evidence("package_metadata", "libxml2", "2.9.14", "usr/lib/opkg/status", "Package: libxml2; Version: 2.9.14")],
            )
        ],
    )

    summary = filter_component_normalization_run(
        normalized_run_dir=str(normalized_dir),
        component_run_dir=str(component_dir),
        output_dir=str(tmp_path / "filtered"),
    )

    assert summary["actions"] == {}
    top1 = _read_jsonl(tmp_path / "filtered" / "normalized_top1_components.jsonl")
    assert top1[0]["raw_version"] == "2.9.14"


def test_component_precision_filter_demotes_package_binary_conflict(tmp_path):
    normalized_dir = tmp_path / "normalized"
    component_dir = tmp_path / "components"
    normalized_dir.mkdir()
    component_dir.mkdir()
    row = _normalized_row(1, "Synology", "OpenSSL", "1.0.2u-fips", "pkg:generic/openssl@1.0.2u-fips", "cpe:2.3:a:openssl:openssl:1.0.2u-fips:*:*:*:*:*:*:*")
    _write_jsonl(normalized_dir / "normalized_components.jsonl", [row])
    _write_jsonl(normalized_dir / "normalized_top1_components.jsonl", [row])
    identification = _identification_row(1, "Synology", "OpenSSL", "1.0.2u-fips", [_evidence("binary_string", "OpenSSL", "1.0.2u-fips", "openssl.deb_nested/usr/lib/libcrypto.so", "OpenSSL 1.0.2u-fips")])
    identification["metadata_json"] = json.dumps({"version_status": "package_binary_conflict"})
    _write_jsonl(component_dir / "component_identifications.jsonl", [identification])

    summary = filter_component_normalization_run(
        normalized_run_dir=str(normalized_dir),
        component_run_dir=str(component_dir),
        output_dir=str(tmp_path / "filtered"),
    )

    assert summary["reason_counts"] == {"package_binary_version_conflict": 1}
    result = _read_jsonl(tmp_path / "filtered" / "normalized_top1_components.jsonl")[0]
    assert result["raw_version"] == "unknown"
    assert result["purl"] == "pkg:generic/openssl"


def test_component_precision_filter_demotes_multi_version_weak_fanout(tmp_path):
    normalized_dir = tmp_path / "normalized"
    component_dir = tmp_path / "components"
    normalized_dir.mkdir()
    component_dir.mkdir()

    rows = [
        _normalized_row(1, "TP-Link", "OpenVPN", "2.1", "pkg:generic/openvpn@2.1", "cpe:2.3:a:openvpn:openvpn:2.1:*:*:*:*:*:*:*"),
        _normalized_row(2, "TP-Link", "OpenVPN", "2.2", "pkg:generic/openvpn@2.2", "cpe:2.3:a:openvpn:openvpn:2.2:*:*:*:*:*:*:*"),
        _normalized_row(3, "TP-Link", "OpenVPN", "2.3", "pkg:generic/openvpn@2.3", "cpe:2.3:a:openvpn:openvpn:2.3:*:*:*:*:*:*:*"),
        _normalized_row(4, "TP-Link", "OpenVPN", "2.4", "pkg:generic/openvpn@2.4", "cpe:2.3:a:openvpn:openvpn:2.4:*:*:*:*:*:*:*"),
    ]
    _write_jsonl(normalized_dir / "normalized_components.jsonl", rows)
    _write_jsonl(normalized_dir / "normalized_top1_components.jsonl", rows)
    _write_jsonl(
        component_dir / "component_identifications.jsonl",
        [
            _identification_row(index, "TP-Link", "OpenVPN", version, [_evidence("binary_string", "OpenVPN", version, "usr/sbin/openvpn", f"OpenVPN {version}")], record_id="fw_shared")
            for index, version in enumerate(("2.1", "2.2", "2.3", "2.4"), start=1)
        ],
    )

    summary = filter_component_normalization_run(
        normalized_run_dir=str(normalized_dir),
        component_run_dir=str(component_dir),
        output_dir=str(tmp_path / "filtered"),
        fanout_version_threshold=3,
    )

    assert summary["actions"] == {"demote_version": 4}
    assert summary["reason_counts"] == {"multi_version_weak_evidence": 4}
    top1 = _read_jsonl(tmp_path / "filtered" / "normalized_top1_components.jsonl")
    assert {row["raw_version"] for row in top1} == {"unknown"}


def test_component_precision_filter_does_not_fanout_demote_openssl_by_default(tmp_path):
    normalized_dir = tmp_path / "normalized"
    component_dir = tmp_path / "components"
    normalized_dir.mkdir()
    component_dir.mkdir()

    versions = ("1.0.1", "1.0.2u", "1.1.1", "1.0.0")
    rows = [
        _normalized_row(
            index,
            "ASUS",
            "OpenSSL",
            version,
            f"pkg:generic/openssl@{version}",
            f"cpe:2.3:a:openssl:openssl:{version}:*:*:*:*:*:*:*",
        )
        for index, version in enumerate(versions, start=1)
    ]
    for row in rows:
        row["record_id"] = "fw_shared"
    _write_jsonl(normalized_dir / "normalized_components.jsonl", rows)
    _write_jsonl(normalized_dir / "normalized_top1_components.jsonl", rows)
    _write_jsonl(
        component_dir / "component_identifications.jsonl",
        [
            _identification_row(index, "ASUS", "OpenSSL", version, [_evidence("binary_string", "OpenSSL", version, "usr/lib/libcrypto.so", f"OpenSSL {version}")], record_id="fw_shared")
            for index, version in enumerate(versions, start=1)
        ],
    )

    summary = filter_component_normalization_run(
        normalized_run_dir=str(normalized_dir),
        component_run_dir=str(component_dir),
        output_dir=str(tmp_path / "filtered"),
        fanout_version_threshold=3,
    )

    assert summary["actions"] == {}
    top1 = _read_jsonl(tmp_path / "filtered" / "normalized_top1_components.jsonl")
    assert {row["raw_version"] for row in top1} == set(versions)


def test_component_precision_filter_demotes_security_advisory_suffix_versions(tmp_path):
    normalized_dir = tmp_path / "normalized"
    component_dir = tmp_path / "components"
    normalized_dir.mkdir()
    component_dir.mkdir()

    rows = [
        _normalized_row(
            1,
            "NETGEAR",
            "OpenSSL",
            "1.1.1b-CVE-2022",
            "pkg:generic/openssl@1.1.1b-CVE-2022",
            "cpe:2.3:a:openssl:openssl:1.1.1b-CVE-2022:*:*:*:*:*:*:*",
        )
    ]
    _write_jsonl(normalized_dir / "normalized_components.jsonl", rows)
    _write_jsonl(normalized_dir / "normalized_top1_components.jsonl", rows)
    _write_jsonl(
        component_dir / "component_identifications.jsonl",
        [
            _identification_row(
                1,
                "NETGEAR",
                "OpenSSL",
                "1.1.1b-CVE-2022",
                [_evidence("binary_string", "OpenSSL", "1.1.1b-CVE-2022", "usr/lib/libssl.so", "OpenSSL 1.1.1b-CVE-2022")],
            )
        ],
    )

    summary = filter_component_normalization_run(
        normalized_run_dir=str(normalized_dir),
        component_run_dir=str(component_dir),
        output_dir=str(tmp_path / "filtered"),
    )

    assert summary["reason_counts"] == {"security_advisory_suffix": 1}
    top1 = _read_jsonl(tmp_path / "filtered" / "normalized_top1_components.jsonl")
    assert top1[0]["raw_version"] == "unknown"
    assert top1[0]["purl"] == "pkg:generic/openssl"


def test_component_precision_filter_demotes_malformed_version_tokens(tmp_path):
    normalized_dir = tmp_path / "normalized"
    component_dir = tmp_path / "components"
    normalized_dir.mkdir()
    component_dir.mkdir()

    rows = [
        _normalized_row(
            1,
            "Belkin",
            "NTP",
            "1.mcs.anl.gov",
            "pkg:generic/ntp@1.mcs.anl.gov",
            "cpe:2.3:a:ntp:ntp:1.mcs.anl.gov:*:*:*:*:*:*:*",
        )
    ]
    _write_jsonl(normalized_dir / "normalized_components.jsonl", rows)
    _write_jsonl(normalized_dir / "normalized_top1_components.jsonl", rows)
    _write_jsonl(
        component_dir / "component_identifications.jsonl",
        [
            _identification_row(
                1,
                "Belkin",
                "NTP",
                "1.mcs.anl.gov",
                [_evidence("binary_string", "NTP", "1.mcs.anl.gov", "usr/sbin/ntpd", "ntp 1.mcs.anl.gov")],
            )
        ],
    )

    summary = filter_component_normalization_run(
        normalized_run_dir=str(normalized_dir),
        component_run_dir=str(component_dir),
        output_dir=str(tmp_path / "filtered"),
    )

    assert summary["reason_counts"] == {"malformed_version_token": 1}
    top1 = _read_jsonl(tmp_path / "filtered" / "normalized_top1_components.jsonl")
    assert top1[0]["raw_version"] == "unknown"


def test_component_precision_filter_demotes_soname_version_conflicts(tmp_path):
    normalized_dir = tmp_path / "normalized"
    component_dir = tmp_path / "components"
    normalized_dir.mkdir()
    component_dir.mkdir()

    rows = [
        _normalized_row(
            1,
            "Ubiquiti",
            "OpenSSL",
            "1.0.1f",
            "pkg:generic/openssl@1.0.1f",
            "cpe:2.3:a:openssl:openssl:1.0.1f:*:*:*:*:*:*:*",
        )
    ]
    _write_jsonl(normalized_dir / "normalized_components.jsonl", rows)
    _write_jsonl(normalized_dir / "normalized_top1_components.jsonl", rows)
    _write_jsonl(
        component_dir / "component_identifications.jsonl",
        [
            _identification_row(
                1,
                "Ubiquiti",
                "OpenSSL",
                "1.0.1f",
                [
                    _evidence("binary_string", "OpenSSL", "1.0.1f", "usr/lib/libssl.so.1.1", "OpenSSL 1.0.1f"),
                    _evidence("elf_metadata", "OpenSSL", "1.1", "usr/lib/libcrypto.so.1.1", "libcrypto.so.1.1"),
                ],
            )
        ],
    )

    summary = filter_component_normalization_run(
        normalized_run_dir=str(normalized_dir),
        component_run_dir=str(component_dir),
        output_dir=str(tmp_path / "filtered"),
    )

    assert summary["reason_counts"] == {"soname_version_conflict": 1}
    top1 = _read_jsonl(tmp_path / "filtered" / "normalized_top1_components.jsonl")
    assert top1[0]["raw_version"] == "unknown"


def test_cli_component_precision_filter_run(tmp_path, capsys):
    normalized_dir = tmp_path / "normalized"
    component_dir = tmp_path / "components"
    normalized_dir.mkdir()
    component_dir.mkdir()
    rows = [_normalized_row(1, "ASUS", "OpenSSL", "1.0.2u", "pkg:generic/openssl@1.0.2u", "cpe:2.3:a:openssl:openssl:1.0.2u:*:*:*:*:*:*:*")]
    _write_jsonl(normalized_dir / "normalized_components.jsonl", rows)
    _write_jsonl(normalized_dir / "normalized_top1_components.jsonl", rows)
    _write_jsonl(
        component_dir / "component_identifications.jsonl",
        [_identification_row(1, "ASUS", "OpenSSL", "1.0.2u", [_evidence("binary_string", "OpenSSL", "1.0.2u", "usr/lib/libssl.so", "OpenSSL 1.0.2u")])],
    )

    assert (
        main(
            [
                "component-precision-filter-run",
                "--normalized-run-dir",
                str(normalized_dir),
                "--component-run-dir",
                str(component_dir),
                "--output-dir",
                str(tmp_path / "filtered"),
                "--name",
                "cli_precision_filter",
            ]
        )
        == 0
    )
    outputs = json.loads(capsys.readouterr().out)
    assert outputs["filtered_top1_jsonl"].endswith("normalized_top1_components.jsonl")


def _normalized_row(index, vendor, component, version, purl, cpe):
    canonical_ids = {
        "libxml2": "component:libxml2",
        "OpenSSH": "component:openssh",
        "OpenSSL": "component:openssl",
        "OpenVPN": "component:openvpn",
        "NTP": "component:ntp",
    }
    return {
        "normalization_index": index,
        "identification_index": str(index),
        "identification_id": f"cid_{index}",
        "record_id": "fw_shared" if component == "OpenVPN" else f"fw_{index}",
        "extraction_id": f"ex_{index}",
        "vendor": vendor,
        "product": "router",
        "model": "router-1",
        "firmware_version": "1.0",
        "extraction_status": "FULL",
        "filesystem_type": "SQUASHFS",
        "raw_name": component,
        "raw_version": version,
        "source_component_confidence": 0.96,
        "canonical_component": component,
        "canonical_id": canonical_ids[component],
        "purl": purl,
        "cpe": cpe,
        "confidence": 0.995,
        "rank": 1,
        "match_type": "exact_alias",
        "match_score": 1.0,
        "aliases_json": "[]",
        "metadata_json": "{}",
        "normalized_at": "2026-06-14T00:00:00Z",
    }


def _identification_row(index, vendor, component, version, evidence, record_id=None):
    return {
        "identification_index": str(index),
        "identification_id": f"cid_{index}",
        "record_id": record_id or f"fw_{index}",
        "extraction_id": f"ex_{index}",
        "vendor": vendor,
        "product": "router",
        "model": "router-1",
        "firmware_version": "1.0",
        "extraction_status": "FULL",
        "filesystem_type": "SQUASHFS",
        "component_name": component,
        "version": version,
        "confidence": 0.96,
        "evidence_json": json.dumps(evidence, sort_keys=True),
    }


def _evidence(source_type, component, version, file_path, matched_text):
    return {
        "source_type": source_type,
        "component_name": component,
        "version": version,
        "confidence": 0.96,
        "file_path": file_path,
        "extractor": source_type,
        "matched_text": matched_text,
    }


def _write_jsonl(path, rows):
    path.write_text("".join(json.dumps(row, sort_keys=True) + "\n" for row in rows), encoding="utf-8")


def _read_jsonl(path):
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def test_openssl_102_banner_alone_does_not_restore_version():
    from firmtrace.evaluation.component_precision_filter import _soname_version_conflict

    evidence = [{
        "source_type": "binary_string",
        "version": "1.0.2u",
        "file_path": "usr/lib/libcrypto.so.1.0.0",
        "matched_text": "OpenSSL 1.0.2u",
    }]
    assert _soname_version_conflict("OpenSSL", "1.0.2u", evidence)
    assert _soname_version_conflict("OpenSSL", "1.1.0", evidence)
    assert _soname_version_conflict("OpenSSL", "1.0.2u-fips", evidence)

    path_only = [{
        "source_type": "binary_string",
        "version": "1.0.2",
        "file_path": "DSM-Security.json",
        "matched_text": "openssl-1.0.2",
    }, {"source_type": "file_path", "version": None,
        "file_path": "usr/lib/libcrypto.so.1.0.0", "matched_text": "libcrypto.so.1.0.0"}]
    assert _soname_version_conflict("OpenSSL", "1.0.2", path_only)


def test_openssl_101_still_conflicts_with_soname_11():
    from firmtrace.evaluation.component_precision_filter import _soname_version_conflict

    evidence = [{
        "source_type": "binary_string",
        "version": "1.0.1f",
        "file_path": "usr/lib/libssl.so.1.1",
        "matched_text": "OpenSSL 1.0.1f",
    }]
    assert _soname_version_conflict("OpenSSL", "1.0.1f", evidence)
