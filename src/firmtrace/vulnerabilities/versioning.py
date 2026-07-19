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
        left_missing = index >= len(left_parts)
        right_missing = index >= len(right_parts)
        left_value = left_parts[index] if not left_missing else 0
        right_value = right_parts[index] if not right_missing else 0
        if left_value == right_value:
            continue
        if left_missing or right_missing:
            if _is_prerelease_token(left_value):
                return -1
            if _is_prerelease_token(right_value):
                return 1
            if left_missing:
                return -1 if right_value != 0 else 0
            return 1 if left_value != 0 else 0
        if isinstance(left_value, int) and isinstance(right_value, int):
            return -1 if left_value < right_value else 1
        left_text = str(left_value)
        right_text = str(right_value)
        if left_text == right_text:
            continue
        if _is_prerelease_token(left_text) or _is_prerelease_token(right_text):
            return _prerelease_rank(left_text) - _prerelease_rank(right_text)
        return -1 if left_text < right_text else 1
    return 0


def _tokenize(version: str) -> Tuple[object, ...]:
    text = _normalize(version)
    epoch = 0
    epoch_match = re.match(r"^(\d+):(.+)$", text)
    if epoch_match:
        epoch = int(epoch_match.group(1))
        text = epoch_match.group(2)
    text = re.sub(r"^[a-z]+[-_]", "", text)
    parts: list[object] = [epoch]
    for token in re.findall(r"\d+|[a-z]+", text):
        if token.isdigit():
            parts.append(int(token))
        else:
            parts.append(token)
    return tuple(parts)


def _normalize(version: str) -> str:
    text = str(version).strip().lower()
    text = text.split("+", 1)[0]
    text = re.sub(r"[-_](?:r|rev|release)?\d+$", "", text)
    text = re.sub(r"[-_](?:build|ubuntu|debian|openwrt|generic)\d*$", "", text)
    return text


def _is_prerelease_token(value: object) -> bool:
    return str(value) in {"a", "alpha", "b", "beta", "pre", "preview", "rc"}


def _prerelease_rank(value: str) -> int:
    ranks = {"a": -50, "alpha": -50, "b": -40, "beta": -40, "pre": -30, "preview": -30, "rc": -20}
    return ranks.get(value, 0)
