"""Evaluation metrics for component normalization."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, Iterable, List, Optional


@dataclass(frozen=True)
class NormalizationMetrics:
    normalization_precision: float
    normalization_recall: float
    top1_precision: float
    top1_recall: float
    topk_recall: float
    true_positives: int
    false_positives: int
    false_negatives: int
    evaluated_samples: int

    def to_dict(self) -> Dict[str, float]:
        return {
            "normalization_precision": self.normalization_precision,
            "normalization_recall": self.normalization_recall,
            "top1_precision": self.top1_precision,
            "top1_recall": self.top1_recall,
            "topk_recall": self.topk_recall,
            "true_positives": self.true_positives,
            "false_positives": self.false_positives,
            "false_negatives": self.false_negatives,
            "evaluated_samples": self.evaluated_samples,
        }


def evaluate_normalization(
    predictions: Iterable[dict],
    gold: Iterable[dict],
    confidence_threshold: float = 0.0,
) -> NormalizationMetrics:
    """Evaluate normalization candidates against gold canonical IDs.

    Expected rows contain `sample_id` and `canonical_id`. Prediction rows may
    include `confidence` and `rank`.
    """
    gold_by_sample = {str(row["sample_id"]): str(row["canonical_id"]) for row in gold}
    predictions_by_sample: Dict[str, List[dict]] = {}
    for row in predictions:
        sample_id = row.get("sample_id")
        if sample_id is None:
            sample_id = row.get("identification_id") or row.get("raw_name")
        if sample_id is None:
            continue
        confidence = float(row.get("confidence", 0.0))
        if confidence < confidence_threshold:
            continue
        predictions_by_sample.setdefault(str(sample_id), []).append(row)

    true_positives = 0
    false_positives = 0
    false_negatives = 0
    top1_true = 0
    top1_predicted = 0
    topk_true = 0

    for sample_id, gold_canonical_id in gold_by_sample.items():
        candidates = sorted(
            predictions_by_sample.get(sample_id, []),
            key=lambda row: (int(row.get("rank", 999999)), -float(row.get("confidence", 0.0))),
        )
        if candidates:
            top1_predicted += 1
            if str(candidates[0].get("canonical_id")) == gold_canonical_id:
                top1_true += 1
        if any(str(candidate.get("canonical_id")) == gold_canonical_id for candidate in candidates):
            topk_true += 1
            true_positives += 1
            false_positives += max(0, len(candidates) - 1)
        else:
            false_negatives += 1
            false_positives += len(candidates)

    precision = _safe_div(true_positives, true_positives + false_positives)
    recall = _safe_div(true_positives, true_positives + false_negatives)
    top1_precision = _safe_div(top1_true, top1_predicted)
    top1_recall = _safe_div(top1_true, len(gold_by_sample))
    topk_recall = _safe_div(topk_true, len(gold_by_sample))

    return NormalizationMetrics(
        normalization_precision=round(precision, 4),
        normalization_recall=round(recall, 4),
        top1_precision=round(top1_precision, 4),
        top1_recall=round(top1_recall, 4),
        topk_recall=round(topk_recall, 4),
        true_positives=true_positives,
        false_positives=false_positives,
        false_negatives=false_negatives,
        evaluated_samples=len(gold_by_sample),
    )


def _safe_div(numerator: int, denominator: int) -> float:
    return numerator / denominator if denominator else 0.0
