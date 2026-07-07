"""Hashing helpers for firmware metadata collection."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
from pathlib import Path
from typing import Iterable, Optional


@dataclass(frozen=True)
class HashResult:
    sha256: str
    file_size: int


def hash_bytes(data: bytes) -> HashResult:
    digest = hashlib.sha256(data).hexdigest()
    return HashResult(sha256=digest, file_size=len(data))


def hash_file(path: Path) -> HashResult:
    sha256 = hashlib.sha256()
    size = 0
    with Path(path).open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            size += len(chunk)
            sha256.update(chunk)
    return HashResult(sha256=sha256.hexdigest(), file_size=size)


def hash_chunks(chunks: Iterable[bytes], max_bytes: Optional[int] = None) -> HashResult:
    sha256 = hashlib.sha256()
    size = 0
    for chunk in chunks:
        if not chunk:
            continue
        if max_bytes is not None and size + len(chunk) > max_bytes:
            chunk = chunk[: max_bytes - size]
        size += len(chunk)
        sha256.update(chunk)
        if max_bytes is not None and size >= max_bytes:
            break
    return HashResult(sha256=sha256.hexdigest(), file_size=size)
