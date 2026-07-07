import pytest

from firmtrace.collection.hashing import hash_bytes
from firmtrace.collection.records import FirmwareRecord, RecordValidationError


def test_firmware_record_normalizes_sha_and_has_stable_id():
    record = FirmwareRecord(
        vendor="TP-Link",
        product="Archer C7",
        model="Archer C7 v2",
        firmware_version="1.2.3",
        release_date="2024-01-02",
        download_url="https://static.tp-link.com/fw.zip",
        sha256="A" * 64,
        file_size=123,
    )

    record.validate()
    assert record.normalized_sha256 == "a" * 64
    assert record.record_id == FirmwareRecord(
        vendor="tp-link",
        product="archer c7",
        model="Archer C7 v2",
        firmware_version="1.2.3",
        download_url="https://static.tp-link.com/fw.zip",
        sha256="b" * 64,
    ).record_id


def test_firmware_record_validation_rejects_bad_fields():
    record = FirmwareRecord(
        vendor="",
        product="Router",
        model="Router",
        firmware_version="1",
        release_date="2024/01/02",
        download_url="/relative.bin",
        file_size=-1,
    )

    with pytest.raises(RecordValidationError) as excinfo:
        record.validate()

    message = str(excinfo.value)
    assert "vendor is required" in message
    assert "download_url must be an absolute URL" in message
    assert "release_date must use YYYY-MM-DD" in message
    assert "file_size must be a non-negative integer" in message


def test_hash_bytes_returns_sha256_and_size():
    result = hash_bytes(b"firmtrace")
    assert result.file_size == 9
    assert result.sha256 == "c440f84717e0f5febad1e0c9c2f3cf611bae61909a994c5155f8fc499d5afa53"
