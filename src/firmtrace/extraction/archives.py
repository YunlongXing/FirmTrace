"""Recursive archive extraction helpers."""

from __future__ import annotations

from dataclasses import dataclass, field
import gzip
from pathlib import Path
import re
import tarfile
from typing import Iterable, List, Optional
import zipfile

from firmtrace.extraction.detection import detect_filesystem


@dataclass(frozen=True)
class ArchiveExtractionSummary:
    archives_processed: int = 0
    extracted_files: int = 0
    failures: List[str] = field(default_factory=list)
    max_depth_reached: int = 0


class RecursiveArchiveExtractor:
    """Extract common firmware archive/container formats recursively."""

    def __init__(self, max_depth: int = 4, max_members: int = 100000) -> None:
        self.max_depth = max_depth
        self.max_members = max_members

    def extract(self, firmware_path: Path, output_dir: Path) -> ArchiveExtractionSummary:
        output_dir.mkdir(parents=True, exist_ok=True)
        state = _ArchiveState()
        self._extract_one(Path(firmware_path), output_dir, depth=0, state=state)
        return ArchiveExtractionSummary(
            archives_processed=state.archives_processed,
            extracted_files=state.extracted_files,
            failures=state.failures,
            max_depth_reached=state.max_depth_reached,
        )

    def _extract_one(self, path: Path, output_dir: Path, depth: int, state: "_ArchiveState") -> None:
        state.max_depth_reached = max(state.max_depth_reached, depth)
        if depth > self.max_depth:
            state.failures.append(f"max recursion depth reached: {path}")
            return
        if not path.is_file():
            return

        filesystem_type = detect_filesystem(path).filesystem_type
        target_dir = output_dir / _safe_name(path.name, fallback=f"archive_{state.archives_processed}")

        before_count = state.extracted_files
        if filesystem_type == "TAR" or tarfile.is_tarfile(path):
            self._extract_tar(path, target_dir, state)
        elif filesystem_type == "GZIP":
            self._extract_gzip(path, target_dir, state)
        elif filesystem_type == "ZIP" or zipfile.is_zipfile(path):
            self._extract_zip(path, target_dir, state)
        elif filesystem_type == "AR":
            self._extract_ar(path, target_dir, state)
        elif filesystem_type == "CPIO":
            self._extract_cpio_newc(path, target_dir, state)

        if state.extracted_files > before_count:
            for child in list(_iter_files(target_dir)):
                child_type = detect_filesystem(child).filesystem_type
                if child_type in {"TAR", "GZIP", "ZIP", "AR", "CPIO"} or tarfile.is_tarfile(child) or zipfile.is_zipfile(child):
                    nested_dir = output_dir / f"{_safe_name(child.name)}_nested"
                    self._extract_one(child, nested_dir, depth + 1, state)

    def _extract_tar(self, path: Path, target_dir: Path, state: "_ArchiveState") -> None:
        state.archives_processed += 1
        target_dir.mkdir(parents=True, exist_ok=True)
        try:
            with tarfile.open(path) as archive:
                for index, member in enumerate(archive.getmembers()):
                    if index >= self.max_members:
                        state.failures.append(f"tar member limit reached: {path}")
                        break
                    target = _safe_target(target_dir, member.name)
                    if target is None:
                        state.failures.append(f"unsafe tar member skipped: {member.name}")
                        continue
                    if member.isdir():
                        target.mkdir(parents=True, exist_ok=True)
                        continue
                    if not member.isfile():
                        continue
                    target.parent.mkdir(parents=True, exist_ok=True)
                    source = archive.extractfile(member)
                    if source is None:
                        continue
                    target.write_bytes(source.read())
                    state.extracted_files += 1
        except (tarfile.TarError, OSError) as exc:
            state.failures.append(f"tar extraction failed for {path}: {exc}")

    def _extract_zip(self, path: Path, target_dir: Path, state: "_ArchiveState") -> None:
        state.archives_processed += 1
        target_dir.mkdir(parents=True, exist_ok=True)
        try:
            with zipfile.ZipFile(path) as archive:
                for index, member in enumerate(archive.infolist()):
                    if index >= self.max_members:
                        state.failures.append(f"zip member limit reached: {path}")
                        break
                    target = _safe_target(target_dir, member.filename)
                    if target is None:
                        state.failures.append(f"unsafe zip member skipped: {member.filename}")
                        continue
                    if member.is_dir():
                        target.mkdir(parents=True, exist_ok=True)
                        continue
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_bytes(archive.read(member))
                    state.extracted_files += 1
        except (zipfile.BadZipFile, OSError) as exc:
            state.failures.append(f"zip extraction failed for {path}: {exc}")

    def _extract_gzip(self, path: Path, target_dir: Path, state: "_ArchiveState") -> None:
        state.archives_processed += 1
        target_dir.mkdir(parents=True, exist_ok=True)
        output_name = path.name
        if output_name.endswith(".gz"):
            output_name = output_name[:-3] or "gzip.out"
        else:
            output_name = f"{output_name}.out"
        target = _safe_target(target_dir, output_name)
        if target is None:
            state.failures.append(f"unsafe gzip output skipped: {output_name}")
            return
        try:
            with gzip.open(path, "rb") as source:
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(source.read())
                state.extracted_files += 1
        except OSError as exc:
            state.failures.append(f"gzip extraction failed for {path}: {exc}")

    def _extract_cpio_newc(self, path: Path, target_dir: Path, state: "_ArchiveState") -> None:
        state.archives_processed += 1
        target_dir.mkdir(parents=True, exist_ok=True)
        try:
            data = path.read_bytes()
            offset = 0
            members = 0
            while offset + 110 <= len(data):
                magic = data[offset : offset + 6]
                if magic not in {b"070701", b"070702"}:
                    break
                fields = _parse_newc_fields(data[offset + 6 : offset + 110])
                if fields is None:
                    state.failures.append(f"invalid cpio header: {path}")
                    break
                mode, filesize, namesize = fields
                offset += 110
                name_bytes = data[offset : offset + namesize]
                offset = _align4(offset + namesize)
                name = name_bytes.rstrip(b"\x00").decode("utf-8", errors="replace")
                if name == "TRAILER!!!":
                    break
                file_data = data[offset : offset + filesize]
                offset = _align4(offset + filesize)
                members += 1
                if members > self.max_members:
                    state.failures.append(f"cpio member limit reached: {path}")
                    break
                if not _is_regular_file(mode) or filesize == 0:
                    continue
                target = _safe_target(target_dir, name)
                if target is None:
                    state.failures.append(f"unsafe cpio member skipped: {name}")
                    continue
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(file_data)
                state.extracted_files += 1
        except OSError as exc:
            state.failures.append(f"cpio extraction failed for {path}: {exc}")

    def _extract_ar(self, path: Path, target_dir: Path, state: "_ArchiveState") -> None:
        state.archives_processed += 1
        target_dir.mkdir(parents=True, exist_ok=True)
        try:
            with path.open("rb") as handle:
                if handle.read(8) != b"!<arch>\n":
                    state.failures.append(f"invalid ar archive magic: {path}")
                    return
                members = 0
                string_table = b""
                while True:
                    header = handle.read(60)
                    if not header:
                        break
                    if len(header) != 60 or header[58:60] != b"`\n":
                        state.failures.append(f"invalid ar member header: {path}")
                        break
                    size = _parse_ar_size(header[48:58])
                    if size is None:
                        state.failures.append(f"invalid ar member size: {path}")
                        break
                    member_data = handle.read(size)
                    if len(member_data) != size:
                        state.failures.append(f"truncated ar member: {path}")
                        break
                    if size % 2:
                        handle.read(1)

                    members += 1
                    if members > self.max_members:
                        state.failures.append(f"ar member limit reached: {path}")
                        break

                    raw_name = header[:16].decode("utf-8", errors="replace").strip()
                    name, file_data = _ar_member_name_and_data(raw_name, member_data, string_table)
                    if raw_name == "//":
                        string_table = member_data
                        continue
                    if not name or raw_name == "/" or name == "__.SYMDEF":
                        continue

                    target = _safe_target(target_dir, name)
                    if target is None:
                        state.failures.append(f"unsafe ar member skipped: {name}")
                        continue
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_bytes(file_data)
                    state.extracted_files += 1
        except OSError as exc:
            state.failures.append(f"ar extraction failed for {path}: {exc}")


@dataclass
class _ArchiveState:
    archives_processed: int = 0
    extracted_files: int = 0
    failures: List[str] = field(default_factory=list)
    max_depth_reached: int = 0


def _iter_files(path: Path) -> Iterable[Path]:
    if not path.exists():
        return []
    return [item for item in path.rglob("*") if item.is_file()]


def _safe_target(base_dir: Path, member_name: str) -> Optional[Path]:
    normalized = member_name.replace("\\", "/").lstrip("/")
    target = (base_dir / normalized).resolve()
    base = base_dir.resolve()
    if target == base or base in target.parents:
        return target
    return None


def _safe_name(name: str, fallback: str = "archive") -> str:
    safe = re.sub(r"[^A-Za-z0-9_.-]+", "_", name).strip("._")
    return safe or fallback


def _parse_newc_fields(header: bytes) -> Optional[tuple]:
    if len(header) != 104:
        return None
    try:
        values = [int(header[index : index + 8], 16) for index in range(0, 104, 8)]
    except ValueError:
        return None
    mode = values[1]
    filesize = values[6]
    namesize = values[11]
    return mode, filesize, namesize


def _is_regular_file(mode: int) -> bool:
    return (mode & 0o170000) == 0o100000


def _align4(value: int) -> int:
    return (value + 3) & ~3


def _parse_ar_size(raw: bytes) -> Optional[int]:
    try:
        return int(raw.decode("ascii", errors="replace").strip())
    except ValueError:
        return None


def _ar_member_name_and_data(raw_name: str, data: bytes, string_table: bytes) -> tuple[str, bytes]:
    name = raw_name
    file_data = data
    if raw_name.startswith("#1/"):
        try:
            name_size = int(raw_name[3:])
        except ValueError:
            name_size = 0
        name = data[:name_size].decode("utf-8", errors="replace")
        file_data = data[name_size:]
    elif raw_name.startswith("/") and raw_name[1:].isdigit() and string_table:
        offset = int(raw_name[1:])
        name = _ar_string_table_name(string_table, offset)
    else:
        name = raw_name.rstrip("/")
    return name.strip(), file_data


def _ar_string_table_name(string_table: bytes, offset: int) -> str:
    if offset < 0 or offset >= len(string_table):
        return ""
    end = string_table.find(b"\n", offset)
    if end == -1:
        end = len(string_table)
    return string_table[offset:end].decode("utf-8", errors="replace").rstrip("/")
