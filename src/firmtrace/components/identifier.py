"""High-level component identification pipeline."""

from __future__ import annotations

from pathlib import Path
from typing import List, Optional

from firmtrace.components.extractors import ComponentEvidenceExtractor
from firmtrace.components.graph import EvidenceGraph
from firmtrace.components.records import ComponentIdentification
from firmtrace.components.scoring import ConfidenceScorer


class ComponentIdentifier:
    """Identify components by fusing package, binary, symbol, ELF, and path evidence."""

    def __init__(
        self,
        extractor: Optional[ComponentEvidenceExtractor] = None,
        scorer: Optional[ConfidenceScorer] = None,
    ) -> None:
        self.extractor = extractor or ComponentEvidenceExtractor()
        self.scorer = scorer or ConfidenceScorer()

    def identify(
        self,
        source_root: Path,
        record_id: Optional[str] = None,
        extraction_id: Optional[str] = None,
        min_confidence: float = 0.0,
    ) -> List[ComponentIdentification]:
        evidence = self.extractor.extract(Path(source_root))
        graph = EvidenceGraph.from_evidence(evidence)
        return graph.identify(
            scorer=self.scorer,
            min_confidence=min_confidence,
            record_id=record_id,
            extraction_id=extraction_id,
            source_root=str(source_root),
        )
