"""Confidence scoring for fused component evidence."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, Iterable, List

from firmtrace.components.records import (
    ComponentEvidence,
    EVIDENCE_BINARY_STRING,
    EVIDENCE_ELF_METADATA,
    EVIDENCE_FILE_PATH,
    EVIDENCE_PACKAGE_METADATA,
    EVIDENCE_SYMBOL_SIGNATURE,
)


@dataclass(frozen=True)
class ConfidenceScorer:
    """Fuse independent evidence sources into a calibrated confidence score."""

    source_weights: Dict[str, float] = field(
        default_factory=lambda: {
            EVIDENCE_PACKAGE_METADATA: 0.85,
            EVIDENCE_BINARY_STRING: 0.72,
            EVIDENCE_ELF_METADATA: 0.70,
            EVIDENCE_SYMBOL_SIGNATURE: 0.62,
            EVIDENCE_FILE_PATH: 0.35,
        }
    )
    min_signal: float = 0.05

    def score(self, evidence: Iterable[ComponentEvidence]) -> float:
        items = list(evidence)
        if not items:
            return 0.0

        by_type: Dict[str, List[ComponentEvidence]] = {}
        for item in items:
            by_type.setdefault(item.source_type, []).append(item)

        miss_probability = 1.0
        for source_type, source_items in by_type.items():
            source_score = max(self._weighted_signal(item) for item in source_items)
            miss_probability *= 1.0 - source_score

        fused = 1.0 - miss_probability
        fused *= self._version_agreement_factor(items)
        return round(max(0.0, min(0.999, fused)), 4)

    def _weighted_signal(self, item: ComponentEvidence) -> float:
        weight = self.source_weights.get(item.source_type, self.min_signal)
        confidence = max(0.0, min(1.0, item.confidence))
        return max(0.0, min(0.999, weight * confidence))

    def _version_agreement_factor(self, items: List[ComponentEvidence]) -> float:
        versioned = [item.version for item in items if item.version]
        if not versioned:
            return 0.72
        unique_versions = set(versioned)
        if len(unique_versions) == 1:
            return 1.0
        dominant = max(versioned.count(version) for version in unique_versions)
        return max(0.60, dominant / len(versioned))
