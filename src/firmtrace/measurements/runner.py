"""Measurement report runner."""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING, Optional

from firmtrace.measurements.analysis import MeasurementAnalyzer
from firmtrace.measurements.figures import write_bar_chart_svg
from firmtrace.measurements.io import write_csv_report, write_latex_table, write_summary
from firmtrace.measurements.records import ReportBundle
from firmtrace.propagation.api import PropagationGraphAPI

if TYPE_CHECKING:
    from firmtrace.storage import FirmwareRepository


class MeasurementRunner:
    """Generate CSV, LaTeX, and SVG reports for all research questions."""

    def __init__(self, repository: FirmwareRepository) -> None:
        self.repository = repository

    def run(
        self,
        output_dir: Path,
        top_n: int = 20,
        vendor: Optional[str] = None,
        product: Optional[str] = None,
        min_component_confidence: float = 0.0,
        min_mapping_confidence: float = 0.0,
        mapping_status: Optional[str] = "VERSION_RANGE_MATCH",
    ) -> ReportBundle:
        output_dir = Path(output_dir)
        graph = PropagationGraphAPI(self.repository).build_graph(
            vendor=vendor,
            product=product,
            min_component_confidence=min_component_confidence,
            min_mapping_confidence=min_mapping_confidence,
            mapping_status=mapping_status,
        )
        firmware_rows = self.repository.graph_firmware_rows(vendor=vendor, product=product)
        vulnerability_rows = self.repository.graph_vulnerability_rows(
            vendor=vendor,
            product=product,
            min_confidence=min_mapping_confidence,
            mapping_status=mapping_status,
        )
        analyzer = MeasurementAnalyzer(graph, firmware_rows, vulnerability_rows)
        results = analyzer.run_all(top_n=top_n)

        bundle = ReportBundle(output_dir=output_dir)
        csv_dir = output_dir / "csv"
        latex_dir = output_dir / "latex"
        figure_dir = output_dir / "figures"
        for result in results:
            bundle.csv_paths[result.name] = write_csv_report(result, csv_dir / f"{result.name}.csv")
            bundle.latex_paths[result.name] = write_latex_table(result, latex_dir / f"{result.name}.tex")
            bundle.figure_paths[result.name] = write_bar_chart_svg(result, figure_dir / f"{result.name}.svg")
        summary_path = write_summary(bundle, results)
        return ReportBundle(
            output_dir=output_dir,
            csv_paths=bundle.csv_paths,
            latex_paths=bundle.latex_paths,
            figure_paths=bundle.figure_paths,
            summary_path=summary_path,
        )
