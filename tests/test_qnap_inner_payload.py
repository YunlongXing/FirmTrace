import gzip
import json
import struct
import tarfile
import zipfile
from io import BytesIO

from firmtrace.extraction.pipeline import FirmwareExtractionPipeline
from firmtrace.extraction.qnap import (
    QnapInnerPayloadExtractor,
    parse_qnap_footer,
    run_qnap_inner_manifest,
)
from firmtrace.extraction.records import EXTRACTION_FULL


def make_tar_gz_bytes(members):
    raw = BytesIO()
    with tarfile.open(fileobj=raw, mode="w") as archive:
        for name, payload in members.items():
            data = payload if isinstance(payload, bytes) else payload.encode("utf-8")
            info = tarfile.TarInfo(name)
            info.size = len(data)
            archive.addfile(info, BytesIO(data))
    return gzip.compress(raw.getvalue())


def make_qfix_payload(members):
    payload = make_tar_gz_bytes(members)
    script = b"#!/bin/sh\n/bin/dd if=${0} bs=512 skip=1 | /bin/tar zxv -C /tmp\n"
    return script + (b" " * (512 - len(script))) + payload


def qnap_footer(encrypted_len=1048576, model=b"TS-X31X", version=b"4.5.4", date=b"20230416", build=b"2374"):
    def fixed(value):
        return value + (b"\0" * (16 - len(value)))

    return b"icpnas" + struct.pack("<i", encrypted_len) + fixed(model) + fixed(version) + fixed(date) + fixed(build)


def test_qfix_second_stage_extracts_embedded_tar(tmp_path):
    firmware = tmp_path / "qfix.zip"
    with zipfile.ZipFile(firmware, "w") as archive:
        archive.writestr("Kerberos_Patch_QTS_1.0_x86.qfix", make_qfix_payload({"lib/libssl.so": "openssl"}))

    summary = QnapInnerPayloadExtractor().extract(firmware, tmp_path / "out")

    assert summary.candidates_found == 1
    assert summary.qfix_payloads == 1
    assert any(path.name == "libssl.so" and path.read_text() == "openssl" for path in (tmp_path / "out").rglob("*"))


def test_qnap_img_footer_and_fake_pc1_decrypt(tmp_path):
    tgz = tmp_path / "fixture.tgz"
    tgz.write_bytes(make_tar_gz_bytes({"lib/libcrypto.so.1.0.0": "crypto"}))
    pc1 = tmp_path / "PC1"
    pc1.write_text(
        "#!/bin/sh\n"
        "if [ \"$2\" = \"QNAPNASVERSION4\" ]; then cp \"$FAKE_TGZ\" \"$4\"; exit 0; fi\n"
        "printf 'not-gzip' > \"$4\"\n"
    )
    pc1.chmod(0o755)

    firmware = tmp_path / "qnap.zip"
    img = b"encrypted-bytes" + qnap_footer(version=b"4.5.4")
    with zipfile.ZipFile(firmware, "w") as archive:
        archive.writestr("TS-X31X_20230416-4.5.4.2374.img", img)

    with zipfile.ZipFile(firmware) as archive:
        extracted_img = tmp_path / "payload.img"
        extracted_img.write_bytes(archive.read("TS-X31X_20230416-4.5.4.2374.img"))
    footer = parse_qnap_footer(extracted_img)
    assert footer is not None
    assert footer.model == "TS-X31X"
    assert footer.version == "4.5.4"

    import os

    old = os.environ.get("FAKE_TGZ")
    os.environ["FAKE_TGZ"] = str(tgz)
    try:
        summary = QnapInnerPayloadExtractor(pc1_path=pc1).extract(firmware, tmp_path / "out")
    finally:
        if old is None:
            os.environ.pop("FAKE_TGZ", None)
        else:
            os.environ["FAKE_TGZ"] = old

    assert summary.encrypted_images == 1
    assert summary.decrypted_images == 1
    assert any(path.name == "libcrypto.so.1.0.0" for path in (tmp_path / "out").rglob("*"))


def test_pipeline_records_qnap_inner_metadata(tmp_path):
    firmware = tmp_path / "qfix.zip"
    with zipfile.ZipFile(firmware, "w") as archive:
        archive.writestr("patch.qfix", make_qfix_payload({"etc/version": "4.2.6"}))

    result = FirmwareExtractionPipeline(
        output_root=tmp_path / "extract",
        run_binwalk=False,
    ).extract(firmware, record_id="fw_qnap")

    assert result.extraction_status == EXTRACTION_FULL
    qnap_meta = result.metadata["qnap_inner_payload_extraction"]
    assert qnap_meta["qfix_payloads"] == 1
    assert any(path.endswith("etc/version") for path in result.extracted_files_sample)


def test_qnap_inner_manifest_writes_standard_extraction_results(tmp_path, monkeypatch):
    firmware = tmp_path / "qfix.zip"
    with zipfile.ZipFile(firmware, "w") as archive:
        archive.writestr("patch.qfix", make_qfix_payload({"usr/bin/app": "payload"}))
    manifest = tmp_path / "manifest.jsonl"
    manifest.write_text(
        json.dumps(
            {
                "record_id": "fw_qnap_manifest",
                "job_id": "job1",
                "vendor": "QNAP",
                "product": "QTS",
                "model": "TS-1",
                "firmware_version": "1.0",
                "release_date": "2024-01-01",
                "target_path": str(firmware),
                "materialization_status": "DOWNLOADED",
            }
        )
        + "\n"
    )

    report = run_qnap_inner_manifest(
        manifest_path=str(manifest),
        output_dir=str(tmp_path / "run"),
        extraction_root=str(tmp_path / "qnap_extract"),
    )

    assert report["full"] == 1
    rows = (tmp_path / "run" / "extraction_results.jsonl").read_text().splitlines()
    row = json.loads(rows[0])
    assert row["extraction_status"] == EXTRACTION_FULL
    assert row["output_dir"].endswith("fw_qnap_manifest")
