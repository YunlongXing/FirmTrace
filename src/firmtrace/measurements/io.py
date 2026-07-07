"""CSV, LaTeX, and summary writers for measurement reports."""

from __future__ import annotations

import csv
import json
from pathlib import Path
from typing import Dict, Iterable, List

from firmtrace.measurements.records import MeasurementResult, ReportBundle


def write_csv_report(result: MeasurementResult, path: Path) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=result.columns)
        writer.writeheader()
        for row in result.rows:
            writer.writerow({column: _format_cell(row.get(column)) for column in result.columns})
    return path


def write_latex_table(result: MeasurementResult, path: Path, max_rows: int = 20) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    align = "".join("r" if _numeric_column(column) else "l" for column in result.columns)
    header = " & ".join(_latex_escape(_heading(column)) for column in result.columns)
    lines = [
        "\\begin{table}[t]",
        "\\centering",
        "\\small",
        f"\\caption{{{_latex_escape(result.caption)}}}",
        f"\\label{{{_latex_escape(result.label)}}}",
        f"\\begin{{tabular}}{{{align}}}",
        "\\toprule",
        header + " \\\\",
        "\\midrule",
    ]
    for row in result.rows[:max_rows]:
        values = [_latex_escape(_format_cell(row.get(column))) for column in result.columns]
        lines.append(" & ".join(values) + " \\\\")
    lines.extend(["\\bottomrule", "\\end{tabular}", "\\end{table}", ""])
    path.write_text("\n".join(lines), encoding="utf-8")
    return path


def write_summary(bundle: ReportBundle, results: Iterable[MeasurementResult]) -> Path:
    bundle.output_dir.mkdir(parents=True, exist_ok=True)
    path = bundle.output_dir / "summary.json"
    data = {
        "output_dir": str(bundle.output_dir),
        "reports": {
            result.name: {
                "rq": result.rq,
                "title": result.title,
                "rows": len(result.rows),
                "csv": str(bundle.csv_paths.get(result.name, "")),
                "latex": str(bundle.latex_paths.get(result.name, "")),
                "figure": str(bundle.figure_paths.get(result.name, "")),
            }
            for result in results
        },
    }
    path.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return path


def _format_cell(value: object) -> str:
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (list, tuple, set)):
        return "; ".join(str(item) for item in value)
    return str(value)


def _latex_escape(value: str) -> str:
    replacements: Dict[str, str] = {
        "\\": r"\textbackslash{}",
        "&": r"\&",
        "%": r"\%",
        "$": r"\$",
        "#": r"\#",
        "_": r"\_",
        "{": r"\{",
        "}": r"\}",
        "~": r"\textasciitilde{}",
        "^": r"\textasciicircum{}",
    }
    return "".join(replacements.get(character, character) for character in value)


def _heading(column: str) -> str:
    return column.replace("_", " ").title()


def _numeric_column(column: str) -> bool:
    markers = ["count", "days", "rank", "score", "confidence", "span"]
    return any(marker in column for marker in markers)
