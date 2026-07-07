import gzip
import tarfile
from io import BytesIO

from firmtrace.extraction.detection import detect_binwalk_signatures, detect_filesystem


def test_detects_magic_filesystems(tmp_path):
    samples = {
        "squashfs.bin": b"hsqs" + b"\x00" * 32,
        "cramfs.bin": bytes.fromhex("453dcd28") + b"\x00" * 32,
        "ubifs.bin": bytes.fromhex("31181006") + b"\x00" * 32,
        "jffs2.bin": bytes.fromhex("1985") + b"\x00" * 32,
        "cpio.bin": b"070701" + b"0" * 104,
        "ar.bin": b"!<arch>\n" + b"\x00" * 32,
    }
    expected = {
        "squashfs.bin": "SQUASHFS",
        "cramfs.bin": "CRAMFS",
        "ubifs.bin": "UBIFS",
        "jffs2.bin": "JFFS2",
        "cpio.bin": "CPIO",
        "ar.bin": "AR",
    }

    for name, data in samples.items():
        path = tmp_path / name
        path.write_bytes(data)
        assert detect_filesystem(path, use_file_command=False).filesystem_type == expected[name]


def test_detects_ext_superblock_magic(tmp_path):
    path = tmp_path / "ext.img"
    data = bytearray(2048)
    data[1080:1082] = bytes.fromhex("53ef")
    path.write_bytes(data)

    assert detect_filesystem(path, use_file_command=False).filesystem_type == "EXT"


def test_detects_synology_pat_packed_header(tmp_path):
    path = tmp_path / "DSM_DS116_42661.pat"
    path.write_bytes(bytes.fromhex("6eadbeefd706000095c42069b1356356") + b"\x00" * 32)

    detection = detect_filesystem(path, use_file_command=False)

    assert detection.filesystem_type == "SYNOLOGY_PAT"
    assert detection.metadata["magic_prefix"].startswith("6eadbeef")


def test_detects_tar_and_gzip(tmp_path):
    tar_path = tmp_path / "firmware.tar"
    payload = b"hello firmware"
    info = tarfile.TarInfo("etc/version")
    info.size = len(payload)
    with tarfile.open(tar_path, "w") as archive:
        archive.addfile(info, BytesIO(payload))

    gz_path = tmp_path / "firmware.gz"
    with gzip.open(gz_path, "wb") as handle:
        handle.write(payload)

    assert detect_filesystem(tar_path, use_file_command=False).filesystem_type == "TAR"
    assert detect_filesystem(gz_path, use_file_command=False).filesystem_type == "GZIP"


def test_detects_jboot_from_binwalk_signature():
    stdout = """
DECIMAL       HEXADECIMAL     DESCRIPTION
--------------------------------------------------------------------------------
2151325       0x20D39D        JBOOT STAG header, image id: 6, timestamp 0x5DFDE8CA
"""

    detections = detect_binwalk_signatures(stdout)

    assert len(detections) == 1
    assert detections[0].filesystem_type == "JBOOT"
    assert detections[0].offset == 2151325
    assert "JBOOT STAG header" in detections[0].metadata["binwalk_line"]


def test_detects_vendor_container_signatures_from_binwalk():
    stdout = """
DECIMAL       HEXADECIMAL     DESCRIPTION
--------------------------------------------------------------------------------
518           0x206           Sercomm firmware signature, version control: 256
1109427       0x10EDB3        COBALT boot rom data (Flat boot rom or file system)
"""

    detections = detect_binwalk_signatures(stdout)

    assert [detection.filesystem_type for detection in detections] == ["SERCOMM", "COBALT"]
    assert detections[0].offset == 518
    assert detections[1].offset == 1109427
