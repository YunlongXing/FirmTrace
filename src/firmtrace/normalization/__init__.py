"""Component normalization."""

from firmtrace.normalization.aliases import AliasDatabase, ComponentAliasEntry, builtin_alias_database
from firmtrace.normalization.gold_sampling import generate_normalization_gold_sample
from firmtrace.normalization.llm_annotation import run_normalization_llm_annotation
from firmtrace.normalization.metrics import NormalizationMetrics, evaluate_normalization
from firmtrace.normalization.normalizer import ComponentNormalizer
from firmtrace.normalization.records import NormalizedComponent
from firmtrace.normalization.run_normalizer import normalize_component_identification_run

__all__ = [
    "AliasDatabase",
    "ComponentAliasEntry",
    "ComponentNormalizer",
    "NormalizationMetrics",
    "NormalizedComponent",
    "builtin_alias_database",
    "evaluate_normalization",
    "generate_normalization_gold_sample",
    "normalize_component_identification_run",
    "run_normalization_llm_annotation",
]
