"""Small version comparison helpers for advisory range checks."""

from __future__ import annotations

import re
from typing import Iterable, Optional, Tuple


def is_unknown_version(version: Optional[str]) -> bool:
    if version is None:
        return True
    value = str(version).strip().casefold()
    return value in {"", "unknown", "*", "-", "n/a", "none", "null"}


def version_in_range(
    version: str,
    start_including: Optional[str] = None,
    start_excluding: Optional[str] = None,
    end_including: Optional[str] = None,
    end_excluding: Optional[str] = None,
) -> bool:
    if start_including and compare_versions(version, start_including) < 0:
        return False
    if start_excluding and compare_versions(version, start_excluding) <= 0:
        return False
    if end_including and compare_versions(version, end_including) > 0:
        return False
    if end_excluding and compare_versions(version, end_excluding) >= 0:
        return False
    return True


def compare_versions(left: str, right: str) -> int:
    left_parts = _tokenize(left)
    right_parts = _tokenize(right)
    for index in range(max(len(left_parts), len(right_parts))):
        left_value = left_parts[index] if index < len(left_parts) else 0
        right_value = right_parts[index] if index < len(right_parts) else 0
        if left_value == right_value:
            continue
        if isinstance(left_value, int) and isinstance(right_value, int):
            return -1 if left_value < right_value else 1
        left_text = str(left_value)
        right_text = str(right_value)
        if left_text == right_text:
            continue
        return -1 if left_text < right_text else 1
    return 0


def _tokenize(version: str) -> Tuple[object, ...]:
    text = str(version).strip().lower()
    text = re.sub(r"^[a-z]+[-_]", "", text)
    parts = []
    for token in re.findall(r"\d+|[a-z]+", text):
        if token.isdigit():
            parts.append(int(token))
        else:
            parts.append(token)
    return tuple(parts)
