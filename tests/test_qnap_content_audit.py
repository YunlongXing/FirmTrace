import importlib.util
from pathlib import Path


def _load_module():
    path = Path(__file__).resolve().parents[1] / "scripts" / "qnap_content_audit.py"
    spec = importlib.util.spec_from_file_location("qnap_content_audit", path)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


def test_qnap_content_audit_classifies_userspace_rootfs(tmp_path):
    audit = _load_module()
    root = tmp_path / "rootfs"
    for relative in [
        "etc/passwd",
        "etc/init.d/rcS",
        "bin/sh",
        "bin/busybox",
        "sbin/init",
        "usr/bin/curl",
        "usr/lib/libssl.so",
    ]:
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b"\x7fELF" if relative != "etc/passwd" else b"root:x:0:0")

    row = {"record_id": "fw1", "output_dir": str(root), "filesystem_type": "SQUASHFS"}
    result = audit.audit_manifest_row(row)

    assert result["classification"] == "userspace_rootfs"
    assert result["elf_count"] >= 5
    assert result["userspace_landmark_count"] >= 3


def test_qnap_content_audit_classifies_qnap_package_payload(tmp_path):
    audit = _load_module()
    root = tmp_path / "payload"
    for relative in [
        "update_pkg/Samba4.tgz",
        "update_pkg/OpenSSL.qfix",
        "update_pkg/curl.tbz",
        "qpkg.cfg",
    ]:
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("QPKG_NAME=Samba4\n", encoding="utf-8")

    row = {"record_id": "fw2", "output_dir": str(root), "filesystem_type": "ZIP"}
    result = audit.audit_manifest_row(row)

    assert result["classification"] == "qnap_package_payload"
    assert result["qnap_marker_count"] >= 3
