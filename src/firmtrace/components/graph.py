"""Evidence graph for component/version hypotheses."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional, Tuple

from firmtrace.components.records import (
    ComponentEvidence,
    ComponentIdentification,
    canonical_component_name,
)
from firmtrace.components.scoring import ConfidenceScorer


HypothesisKey = Tuple[str, str]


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
                    },
                )
            )
        return sorted(
            identifications,
            key=lambda item: (-item.confidence, item.component_name.casefold(), item.version),
        )
