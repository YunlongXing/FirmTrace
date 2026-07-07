import gzip
import tarfile
from io import BytesIO

from firmtrace.extraction.archives import RecursiveArchiveExtractor
from firmtrace.extraction.pipeline import FirmwareExtractionPipeline
from firmtrace.extraction.records import EXTRACTION_FAILED, EXTRACTION_FULL


def make_tar(path, members):
    with tarfile.open(path, "w") as archive:
        for name, payload in members.items():
            data = payload if isinstance(payload, bytes) else payload.encode("utf-8")
            info = tarfile.TarInfo(name)
            info.size = len(data)
            archive.addfile(info, BytesIO(data))


def make_tar_bytes(members):
    buffer = BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as archive:
        for name, payload in members.items():
            data = payload if isinstance(payload, bytes) else payload.encode("utf-8")
            info = tarfile.TarInfo(name)
            info.size = len(data)
            archive.addfile(info, BytesIO(data))
    return buffer.getvalue()


def make_ar(path, members):
    with path.open("wb") as handle:
        handle.write(b"!<arch>\n")
        for name, payload in members.items():
            data = payload if isinstance(payload, bytes) else payload.encode("utf-8")
            header = (
                f"{(name + '/')[:16]:<16}"
                f"{0:<12}"
                f"{0:<6}"
                f"{0:<6}"
                f"{0o100644:<8}"
                f"{len(data):<10}"
            ).encode("ascii")
            handle.write(header + b"`\n")
            handle.write(data)
            if len(data) % 2:
                handle.write(b"\n")


def test_recursive_archive_extractor_extracts_tar_and_nested_gzip(tmp_path):
    nested_gz = tmp_path / "nested.txt.gz"
    with gzip.open(nested_gz, "wb") as handle:
        handle.write(b"nested payload")
    tar_path = tmp_path / "firmware.tar"
    make_tar(tar_path, {"etc/version": "1.0.0", "nested.txt.gz": nested_gz.read_bytes()})

    output_dir = tmp_path / "out"
    summary = RecursiveArchiveExtractor(max_depth=3).extract(tar_path, output_dir)

    assert summary.archives_processed >= 2
    assert summary.extracted_files >= 3
    assert (output_dir / "firmware.tar" / "etc" / "version").read_text() == "1.0.0"


def test_recursive_archive_extractor_extracts_ar_and_nested_tar_gzip(tmp_path):
    tar_payload = make_tar_bytes({"etc/version": "2.0.0"})
    ar_path = tmp_path / "firmware.ar"
    make_ar(ar_path, {"control.tar.gz": gzip.compress(tar_payload)})

    output_dir = tmp_path / "out"
    summary = RecursiveArchiveExtractor(max_depth=4).extract(ar_path, output_dir)

    assert summary.archives_processed >= 2
    assert summary.extracted_files >= 2
    assert any(path.name == "version" and path.read_text() == "2.0.0" for path in output_dir.rglob("version"))


def test_pipeline_reports_full_for_extractable_ar_container(tmp_path):
    tar_payload = make_tar_bytes({"etc/version": "3.0.0"})
    ar_path = tmp_path / "firmware.ar"
    make_ar(ar_path, {"data.tar.gz": gzip.compress(tar_payload)})

    result = FirmwareExtractionPipeline(
        output_root=tmp_path / "extract",
        run_binwalk=False,
        max_depth=4,
    ).extract(ar_path, record_id="fw_ar")

    assert result.extraction_status == EXTRACTION_FULL
    assert result.metadata["initial_detection"]["filesystem_type"] == "AR"
    assert any(path.endswith("etc/version") for path in result.extracted_files_sample)


def test_pipeline_reports_full_for_extractable_tar(tmp_path):
    tar_path = tmp_path / "firmware.tar"
    make_tar(tar_path, {"bin/app": "binary", "etc/version": "1.2.3"})

    result = FirmwareExtractionPipeline(
        output_root=tmp_path / "extract",
        run_binwalk=False,
    ).extract(tar_path, record_id="fw_test")

    assert result.extraction_status == EXTRACTION_FULL
    assert result.filesystem_type == "TAR"
    assert result.number_of_files == 2
    assert result.extracted_size == len("binary") + len("1.2.3")
    assert result.failure_reason is None


def test_pipeline_never_discards_failed_firmware(tmp_path):
    firmware_path = tmp_path / "opaque.bin"
    firmware_path.write_bytes(b"\x00\x01not an archive")

    result = FirmwareExtractionPipeline(
        output_root=tmp_path / "extract",
        run_binwalk=False,
    ).extract(firmware_path, record_id="fw_failed")

    assert result.extraction_status == EXTRACTION_FAILED
    assert result.filesystem_type == "UNKNOWN"
    assert result.number_of_files == 0
    assert "no extractor handled" in result.failure_reason


def test_pipeline_classifies_binwalk_jboot_signature(tmp_path, monkeypatch):
    tool_dir = tmp_path / "tools"
    tool_dir.mkdir()
    binwalk = tool_dir / "binwalk"
    binwalk.write_text(
        "#!/bin/sh\n"
        "if [ \"$1\" = \"--version\" ]; then echo 'binwalk fixture'; exit 0; fi\n"
        "if [ \"$1\" = \"-Me\" ]; then exit 0; fi\n"
        "cat <<'OUT'\n"
        "DECIMAL       HEXADECIMAL     DESCRIPTION\n"
        "--------------------------------------------------------------------------------\n"
        "2151325       0x20D39D        JBOOT STAG header, image id: 6\n"
        "OUT\n"
    )
    binwalk.chmod(0o755)
    monkeypatch.setenv("PATH", f"{tool_dir}:/usr/bin:/bin")

    firmware_path = tmp_path / "linksys.bin"
    firmware_path.write_bytes(b"\x00\x01opaque-linksys")

    result = FirmwareExtractionPipeline(
        output_root=tmp_path / "extract",
        run_binwalk=True,
    ).extract(firmware_path, record_id="fw_linksys_jboot")

    assert result.extraction_status == EXTRACTION_FAILED
    assert result.filesystem_type == "JBOOT"
    assert result.failure_reason == "no extractor handled filesystem type JBOOT"
    assert result.metadata["binwalk"]["detections"] == []
    assert result.metadata["binwalk_signature_scan"]["detections"][0]["filesystem_type"] == "JBOOT"


def test_pipeline_classifies_binwalk_unknown_no_signature(tmp_path, monkeypatch):
    tool_dir = tmp_path / "tools"
    tool_dir.mkdir()
    binwalk = tool_dir / "binwalk"
    binwalk.write_text(
        "#!/bin/sh\n"
        "if [ \"$1\" = \"--version\" ]; then echo 'binwalk fixture'; fi\n"
    )
    binwalk.chmod(0o755)
    monkeypatch.setenv("PATH", f"{tool_dir}:/usr/bin:/bin")

    firmware_path = tmp_path / "opaque.img"
    firmware_path.write_bytes(b"\x00\x01opaque-linksys")

    result = FirmwareExtractionPipeline(
        output_root=tmp_path / "extract",
        run_binwalk=True,
    ).extract(firmware_path, record_id="fw_linksys_unknown")

    assert result.extraction_status == EXTRACTION_FAILED
    assert result.filesystem_type == "UNKNOWN"
    assert "no known magic or binwalk signature" in result.failure_reason


def test_pipeline_extracts_embedded_squashfs_with_unsquashfs_fallback(tmp_path, monkeypatch):
    tool_dir = tmp_path / "tools"
    tool_dir.mkdir()
    unsquashfs = tool_dir / "unsquashfs"
    unsquashfs.write_text(
        "#!/bin/sh\n"
        "if [ \"$1\" = \"-version\" ]; then echo 'unsquashfs test'; exit 0; fi\n"
        "dest=''\n"
        "while [ \"$#\" -gt 0 ]; do\n"
        "  if [ \"$1\" = \"-d\" ]; then dest=\"$2\"; shift 2; else shift; fi\n"
        "done\n"
        "mkdir -p \"$dest/etc\"\n"
        "printf '1.0.0' > \"$dest/etc/version\"\n"
    )
    unsquashfs.chmod(0o755)
    monkeypatch.setenv("PATH", f"{tool_dir}:/usr/bin:/bin")

    firmware_path = tmp_path / "firmware.bin"
    firmware_path.write_bytes(b"vendor-header" + b"hsqs" + b"\x00" * 64)

    result = FirmwareExtractionPipeline(
        output_root=tmp_path / "extract",
        run_binwalk=False,
    ).extract(firmware_path, record_id="fw_embedded")

    assert result.extraction_status == EXTRACTION_FULL
    assert result.filesystem_type == "SQUASHFS"
    assert result.number_of_files == 1
    assert result.metadata["embedded_filesystem_extraction"]["filesystems_extracted"] == 1
    assert result.tool_versions["unsquashfs"] == "unsquashfs test"


def test_pipeline_tolerates_unsquashfs_device_node_warnings(tmp_path, monkeypatch):
    tool_dir = tmp_path / "tools"
    tool_dir.mkdir()
    unsquashfs = tool_dir / "unsquashfs"
    unsquashfs.write_text(
        "#!/bin/sh\n"
        "if [ \"$1\" = \"-version\" ]; then echo 'unsquashfs test'; exit 0; fi\n"
        "dest=''\n"
        "while [ \"$#\" -gt 0 ]; do\n"
        "  if [ \"$1\" = \"-d\" ]; then dest=\"$2\"; shift 2; else shift; fi\n"
        "done\n"
        "mkdir -p \"$dest/etc\"\n"
        "printf '1.0.0' > \"$dest/etc/version\"\n"
        "echo \"create_inode: could not create character device $dest/dev/console, because you're not superuser!\" >&2\n"
        "exit 2\n"
    )
    unsquashfs.chmod(0o755)
    monkeypatch.setenv("PATH", f"{tool_dir}:/usr/bin:/bin")

    firmware_path = tmp_path / "firmware.bin"
    firmware_path.write_bytes(b"vendor-header" + b"hsqs" + b"\x00" * 64)

    result = FirmwareExtractionPipeline(
        output_root=tmp_path / "extract",
        run_binwalk=False,
    ).extract(firmware_path, record_id="fw_embedded_device_nodes")

    assert result.extraction_status == EXTRACTION_FULL
    assert result.filesystem_type == "SQUASHFS"
    assert result.number_of_files == 1
    assert result.failure_reason is None
