"""Confidence-aware component identification."""

from firmtrace.components.audit import audit_component_run
from firmtrace.components.extractors import ComponentEvidenceExtractor
from firmtrace.components.graph import EvidenceGraph
from firmtrace.components.identifier import ComponentIdentifier
from firmtrace.components.manifest import generate_component_identification_manifest
from firmtrace.components.manifest_runner import run_component_identification_manifest
from firmtrace.components.merge_runs import merge_component_identification_runs
from firmtrace.components.records import (
    ComponentEvidence,
    ComponentIdentification,
    EVIDENCE_BINARY_STRING,
    EVIDENCE_ELF_METADATA,
    EVIDENCE_FILE_PATH,
    EVIDENCE_PACKAGE_METADATA,
    EVIDENCE_SYMBOL_SIGNATURE,
)
from firmtrace.components.scoring import ConfidenceScorer

__all__ = [
    "ComponentEvidence",
    "ComponentEvidenceExtractor",
    "ComponentIdentification",
    "ComponentIdentifier",
    "ConfidenceScorer",
    "EVIDENCE_BINARY_STRING",
    "EVIDENCE_ELF_METADATA",
    "EVIDENCE_FILE_PATH",
    "EVIDENCE_PACKAGE_METADATA",
    "EVIDENCE_SYMBOL_SIGNATURE",
    "EvidenceGraph",
    "audit_component_run",
    "generate_component_identification_manifest",
    "merge_component_identification_runs",
    "run_component_identification_manifest",
]
