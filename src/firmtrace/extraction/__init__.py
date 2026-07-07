"""Firmware extraction pipeline."""

from firmtrace.extraction.detection import FileSystemDetection, detect_filesystem
from firmtrace.extraction.pipeline import FirmwareExtractionPipeline
from firmtrace.extraction.records import (
    EXTRACTION_FAILED,
    EXTRACTION_FULL,
    EXTRACTION_PARTIAL,
    ExtractionResult,
)

__all__ = [
    "EXTRACTION_FAILED",
    "EXTRACTION_FULL",
    "EXTRACTION_PARTIAL",
    "ExtractionResult",
    "FileSystemDetection",
    "FirmwareExtractionPipeline",
    "detect_filesystem",
]
