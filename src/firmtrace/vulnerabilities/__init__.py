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
    VULNERABILITY_CONFIRMED,
    VULNERABILITY_POTENTIAL,
    VulnerabilityEvidence,
    VulnerabilityMapping,
)
from firmtrace.vulnerabilities.run_mapper import map_vulnerability_run

__all__ = [
    "EPSSClient",
    "KEVClient",
    "NVDClient",
    "OSVClient",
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
    "run_vulnerability_llm_annotation",
]
