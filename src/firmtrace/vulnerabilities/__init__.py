"""Confidence-aware vulnerability mapping."""

from firmtrace.vulnerabilities.clients import (
    EPSSClient,
    KEVClient,
    NVDClient,
    OSVClient,
    VulnerabilitySourceBundle,
)
from firmtrace.vulnerabilities.batch_runner import map_vulnerability_component_vendor_batches
from firmtrace.vulnerabilities.gold_review import generate_vulnerability_review_packet
from firmtrace.vulnerabilities.gold_sampling import generate_vulnerability_gold_sample
from firmtrace.vulnerabilities.llm_annotation import run_vulnerability_llm_annotation
from firmtrace.vulnerabilities.mapper import VulnerabilityMapper
from firmtrace.vulnerabilities.metrics import VulnerabilityMappingMetrics, evaluate_vulnerability_mappings
from firmtrace.vulnerabilities.records import (
    MAPPING_AMBIGUOUS,
    MAPPING_CONFIGURATION_RELATED,
    MAPPING_CONTEXT_COMPATIBLE,
    MAPPING_CONTEXT_INCOMPATIBLE,
    MAPPING_CONTEXT_UNKNOWN,
    MAPPING_SKIPPED,
    MAPPING_VALIDATED_EXPOSURE,
    MAPPING_VALIDATED_NOT_AFFECTED,
    MAPPING_VERSION_RANGE_MATCH,
    VULNERABILITY_CONFIRMED,
    VULNERABILITY_POTENTIAL,
    VulnerabilityEvidence,
    VulnerabilityMapping,
    mapping_status_set,
    normalize_mapping_status,
)
from firmtrace.vulnerabilities.run_mapper import map_vulnerability_run

__all__ = [
    "EPSSClient",
    "KEVClient",
    "NVDClient",
    "OSVClient",
    "MAPPING_AMBIGUOUS",
    "MAPPING_CONFIGURATION_RELATED",
    "MAPPING_CONTEXT_COMPATIBLE",
    "MAPPING_CONTEXT_INCOMPATIBLE",
    "MAPPING_CONTEXT_UNKNOWN",
    "MAPPING_SKIPPED",
    "MAPPING_VALIDATED_EXPOSURE",
    "MAPPING_VALIDATED_NOT_AFFECTED",
    "MAPPING_VERSION_RANGE_MATCH",
    "VULNERABILITY_CONFIRMED",
    "VULNERABILITY_POTENTIAL",
    "VulnerabilityEvidence",
    "VulnerabilityMapper",
    "VulnerabilityMapping",
    "VulnerabilityMappingMetrics",
    "VulnerabilitySourceBundle",
    "evaluate_vulnerability_mappings",
    "generate_vulnerability_gold_sample",
    "generate_vulnerability_review_packet",
    "map_vulnerability_component_vendor_batches",
    "map_vulnerability_run",
    "mapping_status_set",
    "normalize_mapping_status",
    "run_vulnerability_llm_annotation",
]
