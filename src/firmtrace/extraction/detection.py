"""Filesystem and archive type detection for firmware blobs."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
import re
import subprocess
from typing import Dict, Iterable, List, Optional

from firmtrace.extraction.records import FILESYSTEM_TYPES


@dataclass(frozen=True)
class FileSystemDetection:
    filesystem_type: str
    confidence: float
    evidence: str
    offset: int = 0
    metadata: Dict[str, str] = field(default_factory=dict)


def detect_filesystem(path: Path, use_file_command: bool = True) -> FileSystemDetection:
    """Detect the dominant filesystem/archive type of a firmware artifact."""
    path = Path(path)
    data = _read_prefix(path, 4096)
    detection = _detect_from_magic(data)
    if detection.filesystem_type != "UNKNOWN":
        return detection

    if use_file_command:
        file_detection = _detect_with_file(path)
        if file_detection:
            return file_detection
    return detection


def detect_filesystems_in_paths(paths: Iterable[Path]) -> List[FileSystemDetection]:
    detections: List[FileSystemDetection] = []
    for path in paths:
        if path.is_file():
            detection = detect_filesystem(path)
            if detection.filesystem_type != "UNKNOWN":
                detections.append(detection)
    return detections


def detect_binwalk_signatures(stdout: str = "", stderr: str = "") -> List[FileSystemDetection]:
    """Convert high-signal binwalk signatures into extraction detections."""

    detections: List[FileSystemDetection] = []
    text = "\n".join(part for part in (stdout, stderr) if part)
    for line in text.splitlines():
        lowered = line.casefold()
        if "jboot stag header" in lowered:
            detections.append(
                FileSystemDetection(
                    "JBOOT",
                    0.92,
                    "binwalk JBOOT STAG header",
                    offset=_binwalk_offset(line),
                    metadata={"binwalk_line": line.strip()},
                )
            )
        elif "sercomm firmware signature" in lowered:
            detections.append(
                FileSystemDetection(
                    "SERCOMM",
                    0.9,
                    "binwalk Sercomm firmware signature",
                    offset=_binwalk_offset(line),
                    metadata={"binwalk_line": line.strip()},
                )
            )
        elif "cobalt boot rom data" in lowered:
            detections.append(
                FileSystemDetection(
                    "COBALT",
                    0.82,
                    "binwalk COBALT boot rom data",
                    offset=_binwalk_offset(line),
                    metadata={"binwalk_line": line.strip()},
                )
            )
    return detections


def dominant_filesystem(detections: Iterable[FileSystemDetection]) -> str:
    counts: Dict[str, int] = {}
    for detection in detections:
        counts[detection.filesystem_type] = counts.get(detection.filesystem_type, 0) + 1
    if not counts:
        return "UNKNOWN"
    if len(counts) > 1:
        return "MIXED"
    return next(iter(counts))


def _read_prefix(path: Path, size: int) -> bytes:
    try:
        with path.open("rb") as handle:
            return handle.read(size)
    except OSError:
        return b""


def _detect_from_magic(data: bytes) -> FileSystemDetection:
    if len(data) >= 4 and data[1:4] == bytes.fromhex("adbeef"):
        return FileSystemDetection(
            "SYNOLOGY_PAT",
            0.9,
            "synology PAT packed header",
            metadata={"magic_prefix": data[:16].hex()},
        )
    if data.startswith((b"hsqs", b"sqsh", b"qshs", b"shsq")):
        return FileSystemDetection("SQUASHFS", 0.99, "squashfs magic")
    if data.startswith((bytes.fromhex("453dcd28"), bytes.fromhex("28cd3d45"))):
        return FileSystemDetection("CRAMFS", 0.99, "cramfs magic")
    if data.startswith(bytes.fromhex("31181006")):
        return FileSystemDetection("UBIFS", 0.99, "ubifs node magic")
    if data.startswith((bytes.fromhex("1985"), bytes.fromhex("8519"))):
        return FileSystemDetection("JFFS2", 0.95, "jffs2 magic")
    if len(data) >= 1082 and data[1080:1082] == bytes.fromhex("53ef"):
        return FileSystemDetection("EXT", 0.99, "ext superblock magic", offset=1080)
    if data.startswith((b"070701", b"070702", b"070707")):
        return FileSystemDetection("CPIO", 0.99, "cpio magic")
    if len(data) >= 262 and data[257:262] == b"ustar":
        return FileSystemDetection("TAR", 0.99, "tar ustar magic", offset=257)
    if data.startswith(bytes.fromhex("1f8b")):
        return FileSystemDetection("GZIP", 0.99, "gzip magic")
    if data.startswith(b"PK\x03\x04"):
        return FileSystemDetection("ZIP", 0.99, "zip magic")
    if data.startswith(b"!<arch>\n"):
        return FileSystemDetection("AR", 0.99, "ar archive magic")
    return FileSystemDetection("UNKNOWN", 0.0, "no known filesystem magic")


def _binwalk_offset(line: str) -> int:
    match = re.match(r"\s*(\d+)\s+", line)
    if not match:
        return 0
    return int(match.group(1))


def _detect_with_file(path: Path) -> Optional[FileSystemDetection]:
    try:
        completed = subprocess.run(
            ["file", "-b", str(path)],
            check=False,
            capture_output=True,
            text=True,
            timeout=10,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if completed.returncode != 0:
        return None
    output = completed.stdout.strip()
    lowered = output.casefold()
    mapping = {
        "squashfs": "SQUASHFS",
        "cramfs": "CRAMFS",
        "ubifs": "UBIFS",
        "jffs2": "JFFS2",
        "ext2": "EXT",
        "ext3": "EXT",
        "ext4": "EXT",
        "cpio": "CPIO",
        "tar archive": "TAR",
        "gzip compressed": "GZIP",
        "zip archive": "ZIP",
        "current ar archive": "AR",
        "ar archive": "AR",
    }
    for needle, filesystem_type in mapping.items():
        if needle in lowered and filesystem_type in FILESYSTEM_TYPES:
            return FileSystemDetection(
                filesystem_type,
                0.75,
                "file command",
                metadata={"file_output": output},
            )
    return None
