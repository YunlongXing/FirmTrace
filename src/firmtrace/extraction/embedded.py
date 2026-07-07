"""Embedded filesystem carving helpers used when binwalk is unavailable."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
import re
import shutil
import subprocess
from typing import Dict, Iterable, List

from firmtrace.extraction.detection import FileSystemDetection


SQUASHFS_MAGICS = (b"hsqs", b"sqsh", b"qshs", b"shsq")


@dataclass(frozen=True)
class EmbeddedExtractionSummary:
    filesystems_found: int = 0
    filesystems_extracted: int = 0
    extracted_files: int = 0
    failures: List[str] = field(default_factory=list)
    detections: List[FileSystemDetection] = field(default_factory=list)
    tool_versions: Dict[str, str] = field(default_factory=dict)


class EmbeddedFilesystemExtractor:
    """Extract embedded filesystems using lightweight magic scanning."""

    def __init__(
        self,
        unsquashfs_executable: str = "unsquashfs",
        timeout: int = 900,
        max_scan_bytes: int = 512 * 1024 * 1024,
        max_offsets_per_file: int = 8,
    ) -> None:
        self.unsquashfs_executable = unsquashfs_executable
        self.timeout = timeout
        self.max_scan_bytes = max_scan_bytes
        self.max_offsets_per_file = max_offsets_per_file

    def extract_from_paths(self, paths: Iterable[Path], output_dir: Path) -> EmbeddedExtractionSummary:
        output_dir.mkdir(parents=True, exist_ok=True)
        failures: List[str] = []
        detections: List[FileSystemDetection] = []
        found = 0
        extracted = 0
        extracted_files = 0

        for path in paths:
            path = Path(path)
            if not path.is_file() or not self._is_scan_candidate(path):
                continue
            offsets = _find_squashfs_offsets(path, self.max_offsets_per_file)
            found += len(offsets)
            for offset in offsets:
                detections.append(
                    FileSystemDetection(
                        "SQUASHFS",
                        0.96,
                        "embedded squashfs magic",
                        offset=offset,
                        metadata={"source_path": str(path)},
                    )
                )
                result = self._extract_squashfs(path, offset, output_dir)
                if result.success:
                    extracted += 1
                    extracted_files += result.extracted_files
                else:
                    failures.append(result.failure_reason)

        return EmbeddedExtractionSummary(
            filesystems_found=found,
            filesystems_extracted=extracted,
            extracted_files=extracted_files,
            failures=failures,
            detections=detections,
            tool_versions={"unsquashfs": self.version()},
        )

    def _is_scan_candidate(self, path: Path) -> bool:
        try:
            return path.stat().st_size <= self.max_scan_bytes
        except OSError:
            return False

    def _extract_squashfs(self, path: Path, offset: int, output_dir: Path) -> "_EmbeddedToolResult":
        binary = shutil.which(self.unsquashfs_executable)
        if not binary:
            return _EmbeddedToolResult(
                success=False,
                extracted_files=0,
                failure_reason="unsquashfs unavailable for embedded SQUASHFS",
            )

        target_dir = output_dir / f"{_safe_name(path.name)}_squashfs_{offset}"
        if target_dir.exists():
            shutil.rmtree(target_dir)
        command = [
            binary,
            "-q",
            "-no-progress",
            "-no-xattrs",
            "-o",
            str(offset),
            "-d",
            str(target_dir),
            str(path),
        ]
        try:
            completed = subprocess.run(
                command,
                check=False,
                capture_output=True,
                text=True,
                timeout=self.timeout,
            )
        except subprocess.TimeoutExpired as exc:
            return _EmbeddedToolResult(
                success=False,
                extracted_files=0,
                failure_reason=f"unsquashfs timed out after {self.timeout}s at offset {offset}: {path}",
                stderr=exc.stderr or "",
            )
        except OSError as exc:
            return _EmbeddedToolResult(
                success=False,
                extracted_files=0,
                failure_reason=f"unsquashfs execution failed at offset {offset}: {exc}",
            )

        file_count = _count_files(target_dir)
        if file_count > 0 and (
            completed.returncode == 0 or _only_special_file_warnings(completed.stderr)
        ):
            return _EmbeddedToolResult(success=True, extracted_files=file_count)
        return _EmbeddedToolResult(
            success=False,
            extracted_files=file_count,
            failure_reason=(
                f"unsquashfs failed at offset {offset} for {path}: "
                f"exit={completed.returncode} stderr={completed.stderr.strip()[:300]}"
            ),
            stderr=completed.stderr,
        )

    def version(self) -> str:
        binary = shutil.which(self.unsquashfs_executable)
        if not binary:
            return "unavailable"
        try:
            completed = subprocess.run(
                [binary, "-version"],
                check=False,
                capture_output=True,
                text=True,
                timeout=10,
            )
        except (OSError, subprocess.SubprocessError):
            return "unknown"
        text = (completed.stdout or completed.stderr).strip()
        return text.splitlines()[0] if text else "unknown"


@dataclass(frozen=True)
class _EmbeddedToolResult:
    success: bool
    extracted_files: int
    failure_reason: str = ""
    stderr: str = ""


def _find_squashfs_offsets(path: Path, limit: int) -> List[int]:
    try:
        data = path.read_bytes()
    except OSError:
        return []
    offsets = set()
    for magic in SQUASHFS_MAGICS:
        start = 0
        while len(offsets) < limit:
            index = data.find(magic, start)
            if index < 0:
                break
            offsets.add(index)
            start = index + 1
    return sorted(offsets)[:limit]


def _count_files(path: Path) -> int:
    if not path.exists():
        return 0
    return sum(1 for item in path.rglob("*") if item.is_file())


def _only_special_file_warnings(stderr: str) -> bool:
    lowered = (stderr or "").casefold()
    if not lowered:
        return False
    special_file_markers = (
        "could not create character device",
        "could not create block device",
        "because you're not superuser",
        "operation not permitted",
    )
    hard_failure_markers = (
        "failed to read",
        "read failed",
        "can't find a valid",
        "corrupted",
        "fragment",
        "different endian squashfs",
        "decompressor failed",
        "write failed",
        "failed to create directory",
    )
    return any(marker in lowered for marker in special_file_markers) and not any(
        marker in lowered for marker in hard_failure_markers
    )


def _safe_name(name: str) -> str:
    safe = re.sub(r"[^A-Za-z0-9_.-]+", "_", name).strip("._")
    return safe or "embedded"
