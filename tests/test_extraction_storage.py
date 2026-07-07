import tarfile
from io import BytesIO

from firmtrace.collection.records import FirmwareRecord
from firmtrace.extraction.pipeline import FirmwareExtractionPipeline
from firmtrace.storage import FirmwareRepository


def make_tar(path, members):
    with tarfile.open(path, "w") as archive:
        for name, payload in members.items():
            data = payload.encode("utf-8")
            info = tarfile.TarInfo(name)
            info.size = len(data)
            archive.addfile(info, BytesIO(data))


def test_repository_stores_extraction_and_rates_by_vendor_and_filesystem(tmp_path):
    repository = FirmwareRepository(str(tmp_path / "firmtrace.sqlite"))
    repository.init_schema()
    record = FirmwareRecord(
        vendor="D-Link",
        product="DIR-868L",
        model="DIR-868L",
        firmware_version="1.0.0",
        download_url="https://downloads.example.test/dir868l.tar",
        sha256="d" * 64,
        collected_at="2026-06-01T12:00:00+00:00",
    )
    repository.ingest_records("fixture", "D-Link", [record])

    tar_path = tmp_path / "firmware.tar"
    make_tar(tar_path, {"etc/version": "1.0.0"})
    result = FirmwareExtractionPipeline(
        output_root=tmp_path / "extract",
        run_binwalk=False,
    ).extract(tar_path, record_id=record.record_id)

    extraction_id = repository.store_extraction(result)
    rows = repository.list_extractions(limit=10)

    assert rows[0]["extraction_id"] == extraction_id
    assert rows[0]["record_id"] == record.record_id
    assert rows[0]["extraction_status"] == "FULL"
    assert repository.stats()["extractions"] == 1

    by_vendor = repository.extraction_success_rates("vendor")
    assert by_vendor == [
        {
            "vendor": "D-Link",
            "total": 1,
            "full": 1,
            "partial": 0,
            "failed": 0,
            "success_rate": 1.0,
            "full_rate": 1.0,
        }
    ]

    by_filesystem = repository.extraction_success_rates("filesystem_type")
    assert by_filesystem[0]["filesystem_type"] == "TAR"
    assert by_filesystem[0]["success_rate"] == 1.0
