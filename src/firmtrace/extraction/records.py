"""Extraction result records."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional

from firmtrace.collection.records import utc_now_iso

EXTRACTION_FULL = "FULL"
EXTRACTION_PARTIAL = "PARTIAL"
EXTRACTION_FAILED = "FAILED"

EXTRACTION_STATUSES = {
    EXTRACTION_FULL,
    EXTRACTION_PARTIAL,
    EXTRACTION_FAILED,
}

FILESYSTEM_TYPES = {
    "SQUASHFS",
    "CRAMFS",
    "UBIFS",
    "JFFS2",
    "EXT",
    "CPIO",
    "TAR",
    "GZIP",
    "ZIP",
    "AR",
    "JBOOT",
    "SERCOMM",
    "COBALT",
    "SYNOLOGY_PAT",
    "UNKNOWN",
    "MIXED",
}


@dataclass(frozen=True)
class ExtractionResult:
    """One extraction attempt for a firmware image."""

    firmware_path: str
    extraction_status: str
    filesystem_type: str
    number_of_files: int
    extracted_size: int
    failure_reason: Optional[str] = None
    record_id: Optional[str] = None
    firmware_sha256: Optional[str] = None
    output_dir: Optional[str] = None
    started_at: str = field(default_factory=utc_now_iso)
    finished_at: str = field(default_factory=utc_now_iso)
    binwalk_used: bool = False
    recursive_depth: int = 0
    tool_versions: Dict[str, str] = field(default_factory=dict)
    extracted_files_sample: List[str] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)
