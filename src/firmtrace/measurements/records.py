"""Records for measurement report generation."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List


@dataclass(frozen=True)
class MeasurementResult:
    rq: str
    name: str
    title: str
    caption: str
    label: str
    columns: List[str]
    rows: List[Dict[str, object]]
    figure_x: str
    figure_y: str
    figure_title: str


@dataclass(frozen=True)
class ReportBundle:
    output_dir: Path
    csv_paths: Dict[str, Path] = field(default_factory=dict)
    latex_paths: Dict[str, Path] = field(default_factory=dict)
    figure_paths: Dict[str, Path] = field(default_factory=dict)
    summary_path: Path = Path()
