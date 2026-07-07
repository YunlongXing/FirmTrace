#!/usr/bin/env python3
"""Summarize expanded FIRMTRACE validation and error-taxonomy artifacts."""

from __future__ import annotations

import argparse
import csv
import json
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence


def generate_validation_expansion_summary(
    *,
    output_dir: Path,
    name: str,
    component_metrics: Path,
    normalization_summary: Path,
    normalization_gold: Path,
    normalization_predictions: Path,
    vulnerability_summary: Path,
    vulnerability_gold: Path,
    vulnerability_predictions: Path,
    error_reason_counts: Path,
) -> Dict[str, Any]:
    output = Path(output_dir)
    output.mkdir(parents=True, exist_ok=True)

    component = _load_json(component_metrics)
    norm_summary = _load_json(normalization_summary)
    vuln_summary = _load_json(vulnerability_summary)
    vuln_counts = _vulnerability_counts(vuln_summary)
    norm_eval = _pair_eval(normalization_gold, normalization_predictions, key="canonical_id")
    vuln_eval = _pair_eval(vulnerability_gold, vulnerability_predictions, key="vulnerability_id")
    reason_rows = _load_csv(error_reason_counts)

    rows = [
        {
            "stage": "Phase 3 component identification",
            "sample_rows": str(component.get("evaluated_samples", "")),
            "accepted": str(component.get("accepted_samples", "")),
            "rejected": str(component.get("rejected_samples", "")),
            "uncertain": str(component.get("uncertain_samples", "")),
            "precision": _fmt_float(component.get("component_identification_precision")),
            "recall": "",
            "notes": "LLM review of component name/version evidence.",
        },
        {
            "stage": "Phase 4 normalization",
            "sample_rows": str(norm_summary.get("annotation_rows", "")),
            "accepted": str(norm_summary.get("accepted_rows", "")),
            "rejected": str(_decision_count(norm_summary, "reject_normalization")),
            "uncertain": str(_decision_count(norm_summary, "uncertain")),
            "precision": _fmt_float(norm_eval["precision"]),
            "recall": _fmt_float(norm_eval["recall"]),
            "notes": "Top-1 canonical component/PURL/CPE normalization.",
        },
        {
            "stage": "Phase 5 vulnerability mapping",
            "sample_rows": str(vuln_summary.get("annotation_rows", "")),
            "accepted": str(vuln_counts["accepted"]),
            "rejected": str(vuln_counts["rejected"]),
            "uncertain": str(vuln_counts["uncertain"]),
            "precision": _fmt_float(vuln_eval["precision"]),
            "recall": _fmt_float(vuln_eval["recall"]),
            "notes": "CVE affectedness mapping review; uncertain rows reported separately.",
        },
    ]
    reason_summary = [
        {
            "stage": row.get("stage", ""),
            "error_category": row.get("error_category", ""),
            "rows": row.get("rows", ""),
        }
        for row in reason_rows
    ]

    outputs = {
        "validation_csv": output / "validation_expansion_summary.csv",
        "validation_tex": output / "validation_expansion_summary.tex",
        "validation_md": output / "validation_expansion_summary.md",
        "reason_csv": output / "validation_error_reason_counts.csv",
        "summary_json": output / "validation_expansion_summary.json",
    }
    _write_csv(outputs["validation_csv"], rows, ["stage", "sample_rows", "accepted", "rejected", "uncertain", "precision", "recall", "notes"])
    _write_csv(outputs["reason_csv"], reason_summary, ["stage", "error_category", "rows"])
    _write_latex(outputs["validation_tex"], rows)
    outputs["validation_md"].write_text(_markdown(rows, reason_summary, name), encoding="utf-8")
    summary = {
        "name": name,
        "output_dir": str(output),
        "validation_rows": rows,
        "error_reason_counts": reason_summary,
        "metrics": {
            "component_identification_precision": component.get("component_identification_precision"),
            "normalization_precision": norm_eval["precision"],
            "normalization_recall": norm_eval["recall"],
            "vulnerability_mapping_precision": vuln_eval["precision"],
            "vulnerability_mapping_recall": vuln_eval["recall"],
            "vulnerability_uncertain_rows": vuln_counts["uncertain"],
        },
        "inputs": {
            "component_metrics": str(component_metrics),
            "normalization_summary": str(normalization_summary),
            "normalization_gold": str(normalization_gold),
            "normalization_predictions": str(normalization_predictions),
            "vulnerability_summary": str(vulnerability_summary),
            "vulnerability_gold": str(vulnerability_gold),
            "vulnerability_predictions": str(vulnerability_predictions),
            "error_reason_counts": str(error_reason_counts),
        },
        "outputs": {key: str(path) for key, path in outputs.items()},
    }
    outputs["summary_json"].write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return summary


def _pair_eval(gold_path: Path, prediction_path: Path, *, key: str) -> Dict[str, float]:
    gold_rows = _load_csv(gold_path)
    prediction_rows = _load_csv(prediction_path)
    gold = {row.get("sample_id", ""): row.get(key, "") for row in gold_rows}
    predictions = {row.get("sample_id", ""): row.get(key, "") for row in prediction_rows}
    tp = sum(1 for sample_id, value in predictions.items() if value and gold.get(sample_id) == value)
    fp = sum(1 for sample_id, value in predictions.items() if value and gold.get(sample_id) != value)
    fn = sum(1 for sample_id, value in gold.items() if value and predictions.get(sample_id) != value)
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    return {"true_positives": tp, "false_positives": fp, "false_negatives": fn, "precision": precision, "recall": recall}


def _decision_count(summary: Mapping[str, Any], decision: str) -> int:
    return int((summary.get("decision_counts") or {}).get(decision, 0))


def _vulnerability_counts(summary: Mapping[str, Any]) -> Dict[str, int]:
    metrics = summary.get("metrics") or {}
    if any(key in metrics for key in ("accepted_samples", "rejected_samples", "uncertain_samples")):
        return {
            "accepted": int(metrics.get("accepted_samples") or 0),
            "rejected": int(metrics.get("rejected_samples") or 0),
            "uncertain": int(metrics.get("uncertain_samples") or 0),
        }
    return {
        "accepted": _decision_count(summary, "accept_mapping"),
        "rejected": _decision_count(summary, "reject_mapping"),
        "uncertain": _decision_count(summary, "uncertain"),
    }


def _load_json(path: Path) -> Dict[str, Any]:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def _load_csv(path: Path) -> List[Dict[str, str]]:
    with Path(path).open(newline="", encoding="utf-8") as handle:
        return [dict(row) for row in csv.DictReader(handle)]


def _write_csv(path: Path, rows: Sequence[Mapping[str, str]], columns: Sequence[str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(columns))
        writer.writeheader()
        writer.writerows(rows)


def _write_latex(path: Path, rows: Sequence[Mapping[str, str]]) -> None:
    columns = ["stage", "sample_rows", "accepted", "rejected", "uncertain", "precision", "recall"]
    lines = [
        r"\begin{table}[t]",
        r"\centering",
        r"\small",
        r"\caption{Validation summary for component identification, normalization, and vulnerability mapping.}",
        r"\label{tab:validation-summary}",
        r"\begin{tabular}{lrrrrrr}",
        r"\toprule",
        r"Stage & Samples & Accept & Reject & Uncertain & Precision & Recall \\",
        r"\midrule",
    ]
    for row in rows:
        lines.append(" & ".join(_latex_escape(row[column]) for column in columns) + r" \\")
    lines.extend([r"\bottomrule", r"\end{tabular}", r"\end{table}", ""])
    path.write_text("\n".join(lines), encoding="utf-8")


def _markdown(rows: Sequence[Mapping[str, str]], reasons: Sequence[Mapping[str, str]], name: str) -> str:
    lines = [
        f"# {name}",
        "",
        "| Stage | Samples | Accept | Reject | Uncertain | Precision | Recall | Notes |",
        "|---|---:|---:|---:|---:|---:|---:|---|",
    ]
    for row in rows:
        lines.append(
            "| "
            + " | ".join(row[key] for key in ["stage", "sample_rows", "accepted", "rejected", "uncertain", "precision", "recall", "notes"])
            + " |"
        )
    lines.extend(["", "## Error Reason Counts", "", "| Stage | Category | Rows |", "|---|---|---:|"])
    for row in reasons:
        lines.append(f"| {row['stage']} | {row['error_category']} | {row['rows']} |")
    lines.append("")
    return "\n".join(lines)


def _fmt_float(value: Any) -> str:
    if value in (None, ""):
        return ""
    return f"{float(value):.4f}"


def _latex_escape(value: str) -> str:
    replacements = {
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
    return "".join(replacements.get(character, character) for character in str(value))


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", required=True, type=Path)
    parser.add_argument("--name", default="validation_expansion_summary")
    parser.add_argument("--component-metrics", required=True, type=Path)
    parser.add_argument("--normalization-summary", required=True, type=Path)
    parser.add_argument("--normalization-gold", required=True, type=Path)
    parser.add_argument("--normalization-predictions", required=True, type=Path)
    parser.add_argument("--vulnerability-summary", required=True, type=Path)
    parser.add_argument("--vulnerability-gold", required=True, type=Path)
    parser.add_argument("--vulnerability-predictions", required=True, type=Path)
    parser.add_argument("--error-reason-counts", required=True, type=Path)
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    summary = generate_validation_expansion_summary(
        output_dir=args.output_dir,
        name=args.name,
        component_metrics=args.component_metrics,
        normalization_summary=args.normalization_summary,
        normalization_gold=args.normalization_gold,
        normalization_predictions=args.normalization_predictions,
        vulnerability_summary=args.vulnerability_summary,
        vulnerability_gold=args.vulnerability_gold,
        vulnerability_predictions=args.vulnerability_predictions,
        error_reason_counts=args.error_reason_counts,
    )
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
