"""Component normalizer with exact and fuzzy matching."""

from __future__ import annotations

from dataclasses import replace
from difflib import SequenceMatcher
from typing import Iterable, List, Optional, Tuple

from firmtrace.normalization.aliases import (
    AliasDatabase,
    ComponentAliasEntry,
    builtin_alias_database,
    normalize_alias,
    unknown_component,
)
from firmtrace.normalization.records import NormalizedComponent


class ComponentNormalizer:
    """Normalize raw component names into canonical IDs, PURLs, and CPEs."""

    def __init__(
        self,
        alias_database: Optional[AliasDatabase] = None,
        fuzzy_threshold: float = 0.72,
    ) -> None:
        self.alias_database = alias_database or builtin_alias_database()
        self.fuzzy_threshold = fuzzy_threshold

    def normalize(
        self,
        raw_name: str,
        raw_version: Optional[str] = None,
        top_k: int = 5,
        min_confidence: float = 0.0,
        identification_id: Optional[str] = None,
        record_id: Optional[str] = None,
        extraction_id: Optional[str] = None,
    ) -> List[NormalizedComponent]:
        exact_entries = self.alias_database.exact(raw_name)
        candidates: List[Tuple[ComponentAliasEntry, str, float, str]] = []
        for entry in exact_entries:
            candidates.append((entry, "exact_alias", 1.0, raw_name))

        if not candidates:
            candidates.extend(self._fuzzy_candidates(raw_name))

        normalized = []
        for rank, (entry, match_type, match_score, matched_alias) in enumerate(candidates[:top_k], start=1):
            confidence = self._confidence(match_type, match_score, raw_version)
            if confidence < min_confidence:
                continue
            normalized.append(
                NormalizedComponent(
                    raw_name=raw_name,
                    raw_version=raw_version,
                    canonical_component=entry.canonical_component,
                    canonical_id=entry.canonical_id,
                    purl=entry.purl(raw_version),
                    cpe=entry.cpe(raw_version),
                    aliases=entry.all_aliases(),
                    confidence=confidence,
                    rank=rank,
                    match_type=match_type,
                    match_score=round(match_score, 4),
                    identification_id=identification_id,
                    record_id=record_id,
                    extraction_id=extraction_id,
                    metadata={
                        "matched_alias": matched_alias,
                        "ecosystem": entry.ecosystem,
                    },
                )
            )

        if not normalized and min_confidence <= 0.0:
            normalized.append(
                replace(
                    unknown_component(raw_name, raw_version),
                    identification_id=identification_id,
                    record_id=record_id,
                    extraction_id=extraction_id,
                )
            )
        return normalized

    def normalize_many(
        self,
        rows: Iterable[dict],
        top_k: int = 5,
        min_confidence: float = 0.0,
    ) -> List[NormalizedComponent]:
        results: List[NormalizedComponent] = []
        for row in rows:
            raw_name = row.get("component_name") or row.get("raw_name")
            if not raw_name:
                continue
            results.extend(
                self.normalize(
                    raw_name=str(raw_name),
                    raw_version=row.get("version") or row.get("raw_version"),
                    top_k=top_k,
                    min_confidence=min_confidence,
                    identification_id=row.get("identification_id"),
                    record_id=row.get("record_id"),
                    extraction_id=row.get("extraction_id"),
                )
            )
        return results

    def _fuzzy_candidates(self, raw_name: str) -> List[Tuple[ComponentAliasEntry, str, float, str]]:
        raw_key = normalize_alias(raw_name)
        best_by_entry = {}
        for entry in self.alias_database.candidates():
            for alias in entry.all_aliases():
                alias_key = normalize_alias(alias)
                score = _similarity(raw_key, alias_key)
                if raw_key in alias_key or alias_key in raw_key:
                    score = max(score, 0.88 if min(len(raw_key), len(alias_key)) >= 4 else score)
                if score < self.fuzzy_threshold:
                    continue
                current = best_by_entry.get(entry.canonical_id)
                if current is None or score > current[1]:
                    best_by_entry[entry.canonical_id] = (entry, score, alias)
        ranked = sorted(best_by_entry.values(), key=lambda item: (-item[1], item[0].canonical_component.casefold()))
        return [(entry, "fuzzy_alias", score, alias) for entry, score, alias in ranked]

    def _confidence(self, match_type: str, match_score: float, raw_version: Optional[str]) -> float:
        if match_type == "exact_alias":
            base = 0.99
        else:
            base = 0.88 * match_score
        if raw_version:
            base = min(0.995, base + 0.02)
        return round(max(0.0, min(0.995, base)), 4)


def _similarity(left: str, right: str) -> float:
    if not left or not right:
        return 0.0
    return SequenceMatcher(None, left, right).ratio()
