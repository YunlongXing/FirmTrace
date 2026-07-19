"""Evaluation metrics for vulnerability mapping."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, Iterable, List, Tuple

from firmtrace.vulnerabilities.records import ADVISORY_ASSOCIATION_STATUSES, normalize_mapping_status


@dataclass(frozen=True)
class VulnerabilityMappingMetrics:
    mapping_precision: float
    mapping_recall: float
    confirmed_precision: float
    confirmed_recall: float
    potential_recall: float
    true_positives: int
    false_positives: int
    false_negatives: int
    evaluated_pairs: int

    def to_dict(self) -> Dict[str, float]:
        return {
            "mapping_precision": self.mapping_precision,
            "mapping_recall": self.mapping_recall,
            "confirmed_precision": self.confirmed_precision,
            "confirmed_recall": self.confirmed_recall,
            "potential_recall": self.potential_recall,
            "true_positives": self.true_positives,
            "false_positives": self.false_positives,
            "false_negatives": self.false_negatives,
            "evaluated_pairs": self.evaluated_pairs,
        }


def evaluate_vulnerability_mappings(
    predictions: Iterable[dict],
    gold: Iterable[dict],
    confidence_threshold: float = 0.0,
) -> VulnerabilityMappingMetrics:
    gold_pairs = {_pair(row) for row in gold}
    predicted_pairs = set()
    confirmed_pairs = set()
    for row in predictions:
        if float(row.get("confidence", 0.0)) < confidence_threshold:
            continue
        pair = _pair(row)
        predicted_pairs.add(pair)
        if normalize_mapping_status(row.get("mapping_status")) in ADVISORY_ASSOCIATION_STATUSES:
            confirmed_pairs.add(pair)

    true_positives = len(predicted_pairs & gold_pairs)
    false_positives = len(predicted_pairs - gold_pairs)
    false_negatives = len(gold_pairs - predicted_pairs)
    confirmed_true = len(confirmed_pairs & gold_pairs)
    confirmed_false = len(confirmed_pairs - gold_pairs)

    return VulnerabilityMappingMetrics(
        mapping_precision=round(_safe_div(true_positives, true_positives + false_positives), 4),
        mapping_recall=round(_safe_div(true_positives, true_positives + false_negatives), 4),
        confirmed_precision=round(_safe_div(confirmed_true, confirmed_true + confirmed_false), 4),
        confirmed_recall=round(_safe_div(confirmed_true, len(gold_pairs)), 4),
        potential_recall=round(_safe_div(true_positives, len(gold_pairs)), 4),
        true_positives=true_positives,
        false_positives=false_positives,
        false_negatives=false_negatives,
        evaluated_pairs=len(gold_pairs),
    )


def _pair(row: dict) -> Tuple[str, str]:
    sample_id = row.get("sample_id") or row.get("normalized_id") or row.get("canonical_id") or row.get("component")
    vulnerability_id = row.get("vulnerability_id") or row.get("cve_id")
    return str(sample_id), str(vulnerability_id)


def _safe_div(numerator: int, denominator: int) -> float:
    return numerator / denominator if denominator else 0.0
