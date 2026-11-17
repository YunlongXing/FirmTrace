"""Evidence graph for component/version hypotheses."""

from __future__ import annotations

from dataclasses import dataclass, field
import re
from typing import Dict, Iterable, List, Optional, Tuple

from firmtrace.components.records import (
    ComponentEvidence,
    ComponentIdentification,
    EVIDENCE_BINARY_STRING,
    EVIDENCE_ELF_METADATA,
    EVIDENCE_PACKAGE_METADATA,
    canonical_component_name,
)
from firmtrace.components.scoring import ConfidenceScorer


HypothesisKey = Tuple[str, str]
_PACKAGE_SCOPE_RE = re.compile(r"^(.+?\.(?:deb|ipk)_nested)(?:/|$)", re.I)
_UPSTREAM_VERSION_RE = re.compile(r"^\d+(?:\.\d+)*[a-z]?", re.I)


def _package_scope(path: Optional[str]) -> Optional[str]:
    match = _PACKAGE_SCOPE_RE.match(path or "")
    return match.group(1) if match else None


def _upstream_version(version: str) -> str:
    match = _UPSTREAM_VERSION_RE.match(version)
    return match.group(0).casefold() if match else version.casefold()


@dataclass
class EvidenceGraph:
    """A small bipartite graph from evidence nodes to component hypotheses."""

    evidence_nodes: Dict[str, ComponentEvidence] = field(default_factory=dict)
    hypothesis_edges: Dict[HypothesisKey, List[str]] = field(default_factory=dict)

    def add_evidence(self, evidence: ComponentEvidence) -> None:
        normalized = ComponentEvidence(
            source_type=evidence.source_type,
            component_name=canonical_component_name(evidence.component_name),
            version=evidence.version,
            confidence=evidence.confidence,
            file_path=evidence.file_path,
            extractor=evidence.extractor,
            matched_text=evidence.matched_text,
            signature_id=evidence.signature_id,
            metadata=evidence.metadata,
        )
        self.evidence_nodes[normalized.evidence_id] = normalized
        version = normalized.version or "unknown"
        key = (normalized.component_name, version)
        self.hypothesis_edges.setdefault(key, [])
        if normalized.evidence_id not in self.hypothesis_edges[key]:
            self.hypothesis_edges[key].append(normalized.evidence_id)

    @classmethod
    def from_evidence(cls, evidence: Iterable[ComponentEvidence]) -> "EvidenceGraph":
        graph = cls()
        for item in evidence:
            graph.add_evidence(item)
        graph.attach_unversioned_evidence()
        return graph

    def attach_unversioned_evidence(self) -> None:
        versioned_keys_by_component: Dict[str, List[HypothesisKey]] = {}
        unknown_edges: Dict[str, List[str]] = {}
        for key, evidence_ids in self.hypothesis_edges.items():
            component, version = key
            if version == "unknown":
                unknown_edges.setdefault(component, []).extend(evidence_ids)
            else:
                versioned_keys_by_component.setdefault(component, []).append(key)

        for component, evidence_ids in unknown_edges.items():
            for key in versioned_keys_by_component.get(component, []):
                for evidence_id in evidence_ids:
                    if evidence_id not in self.hypothesis_edges[key]:
                        self.hypothesis_edges[key].append(evidence_id)

    def identify(
        self,
        scorer: Optional[ConfidenceScorer] = None,
        min_confidence: float = 0.0,
        record_id: Optional[str] = None,
        extraction_id: Optional[str] = None,
        source_root: Optional[str] = None,
    ) -> List[ComponentIdentification]:
        scorer = scorer or ConfidenceScorer()
        identifications: List[ComponentIdentification] = []
        versioned_components = {
            component
            for component, version in self.hypothesis_edges
            if version != "unknown"
        }
        conflicts: Dict[str, Dict[str, object]] = {}
        by_scope: Dict[Tuple[str, str], Dict[str, set[str]]] = {}
        for item in self.evidence_nodes.values():
            scope = _package_scope(item.file_path)
            if not scope or not item.version:
                continue
            sources = by_scope.setdefault((item.normalized_component, scope), {"package": set(), "binary": set()})
            if item.source_type == EVIDENCE_PACKAGE_METADATA:
                sources["package"].add(item.version)
            elif item.source_type in {EVIDENCE_BINARY_STRING, EVIDENCE_ELF_METADATA}:
                sources["binary"].add(item.version)
        for (component, scope), versions in by_scope.items():
            package_upstream = {_upstream_version(version) for version in versions["package"]}
            binary_upstream = {_upstream_version(version) for version in versions["binary"]}
            if package_upstream and binary_upstream and package_upstream.isdisjoint(binary_upstream):
                conflicts[component] = {
                    "version_status": "package_binary_conflict",
                    "conflict_scope": scope,
                    "package_versions": sorted(versions["package"]),
                    "binary_versions": sorted(versions["binary"]),
                }
        for (component_name, version), evidence_ids in self.hypothesis_edges.items():
            if version == "unknown" and component_name in versioned_components:
                continue
            evidence = [self.evidence_nodes[evidence_id] for evidence_id in evidence_ids]
            confidence = scorer.score(evidence)
            if confidence < min_confidence:
                continue
            identifications.append(
                ComponentIdentification(
                    component_name=component_name,
                    version=version,
                    confidence=confidence,
                    evidence=evidence,
                    record_id=record_id,
                    extraction_id=extraction_id,
                    source_root=source_root,
                    metadata={
                        "evidence_count": len(evidence),
                        "evidence_types": sorted({item.source_type for item in evidence}),
                        **conflicts.get(component_name, {}),
                    },
                )
            )
        return sorted(
            identifications,
            key=lambda item: (-item.confidence, item.component_name.casefold(), item.version),
        )
