"""Firmware collection infrastructure."""

from firmtrace.collection.records import (
    CollectionBatch,
    CollectionSource,
    FirmwareRecord,
    RecordValidationError,
)

__all__ = [
    "CollectionBatch",
    "CollectionSource",
    "FirmwareRecord",
    "RecordValidationError",
]
