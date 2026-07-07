import io
import json
import lzma
import tarfile
from pathlib import Path

import pytest

from scripts.run_qnap_ubi_payload_second_stage import process_row, safe_extract_tar


def _tar_bytes(files):
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as archive:
        for name, data in files.items():
            payload = data.encode()
            info = tarfile.TarInfo(name)
            info.size = len(payload)
            archive.addfile(info, io.BytesIO(payload))
    return buffer.getvalue()


def _write_tar(path: Path, files, mode="w"):
    with tarfile.open(path, mode=mode) as archive:
        for name, data in files.items():
            payload = data.encode()
            info = tarfile.TarInfo(name)
            info.size = len(payload)
            archive.addfile(info, io.BytesIO(payload))


def test_qnap_ubi_second_stage_expands_lzma_rootfs_and_nested_qpkg(tmp_path):
    source = tmp_path / "ubi"
    boot = source / "volume" / "rootfs2" / "boot"
    boot.mkdir(parents=True)
    (boot / "rootfs2.tgz").write_bytes(lzma.compress(_tar_bytes({"usr/bin/openssl": "OpenSSL 1.1.1w"})))
    _write_tar(boot / "rootfs_ext.tgz", {"rootfs_ext.img": "not an ext image"}, mode="w:gz")

    package = tmp_path / "pkg.tgz"
    _write_tar(package, {"lib/libssl.so": "OpenSSL 1.1.1w"}, mode="w:gz")
    with tarfile.open(boot / "qpkg.tar", mode="w") as archive:
        archive.add(package, arcname="openssl.tgz")

    row = {
        "ubi_index": 1,
        "record_id": "fw_qnap",
        "output_dir": str(source),
        "vendor": "QNAP",
        "product": "QTS",
    }
    result = process_row(row, tmp_path / "out", timeout=1, nested_qpkg=True)

    assert result["extraction_status"] in {"FULL", "PARTIAL"}
    if result["failure_reason"]:
        assert "rootfs_ext_" in result["failure_reason"]
    assert Path(result["output_dir"], "rootfs2/usr/bin/openssl").exists()
    assert Path(result["output_dir"], "qpkg_packages/openssl/lib/libssl.so").exists()
    assert result["number_of_files"] >= 3


def test_qnap_ubi_second_stage_accepts_gzip_rootfs2(tmp_path):
    source = tmp_path / "ubi"
    boot = source / "volume" / "rootfs2" / "boot"
    boot.mkdir(parents=True)
    _write_tar(boot / "rootfs2.tgz", {"usr/bin/busybox": "BusyBox v1.36.1"}, mode="w:gz")

    row = {"ubi_index": 2, "record_id": "fw_qnap_gz", "output_dir": str(source)}
    result = process_row(row, tmp_path / "out", timeout=1, nested_qpkg=False)

    assert result["extraction_status"] == "FULL"
    assert Path(result["output_dir"], "rootfs2/usr/bin/busybox").exists()


def test_safe_extract_tar_rejects_path_traversal(tmp_path):
    payload = io.BytesIO()
    with tarfile.open(fileobj=payload, mode="w") as archive:
        info = tarfile.TarInfo("../escape")
        data = b"bad"
        info.size = len(data)
        archive.addfile(info, io.BytesIO(data))
    payload.seek(0)

    with tarfile.open(fileobj=payload, mode="r:") as archive:
        with pytest.raises(ValueError):
            safe_extract_tar(archive, tmp_path / "out")
