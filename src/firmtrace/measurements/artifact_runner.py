"""Artifact-backed measurement reports for Phase 8."""

from __future__ import annotations

import csv
import json
from datetime import date
from pathlib import Path
import sys
from typing import Any, Dict, Iterable, List, Optional, Sequence

from firmtrace.measurements.figures import write_bar_chart_svg
from firmtrace.measurements.io import write_csv_report, write_latex_table, write_summary
from firmtrace.measurements.records import MeasurementResult, ReportBundle


class ArtifactMeasurementRunner:
    """Generate RQ1-RQ5 reports from frozen Phase 6/7 artifacts."""

    def run(
        self,
        *,
        graph_run_dir: str,
        timeline_run_dir: str,
        output_dir: Path,
        top_n: int = 20,
        name: str = "artifact_measurement_run",
    ) -> ReportBundle:
        if top_n < 0:
            raise ValueError("top_n must be non-negative")

        graph_dir = Path(graph_run_dir)
        timeline_dir = Path(timeline_run_dir)
        output_dir = Path(output_dir)
        inputs = _load_inputs(graph_dir, timeline_dir)
        results = self._results(inputs, top_n=top_n)

        bundle = ReportBundle(output_dir=output_dir)
        csv_dir = output_dir / "csv"
        latex_dir = output_dir / "latex"
        figure_dir = output_dir / "figures"
        for result in results:
            bundle.csv_paths[result.name] = write_csv_report(result, csv_dir / f"{result.name}.csv")
            bundle.latex_paths[result.name] = write_latex_table(result, latex_dir / f"{result.name}.tex")
            bundle.figure_paths[result.name] = write_bar_chart_svg(result, figure_dir / f"{result.name}.svg")
        summary_path = write_summary(bundle, results)
        _augment_summary(
            summary_path,
            name=name,
            graph_run_dir=str(graph_dir),
            timeline_run_dir=str(timeline_dir),
            top_n=top_n,
            input_counts={key: len(value) for key, value in inputs.items()},
        )
        return ReportBundle(
            output_dir=output_dir,
            csv_paths=bundle.csv_paths,
            latex_paths=bundle.latex_paths,
            figure_paths=bundle.figure_paths,
            summary_path=summary_path,
        )

    def _results(self, inputs: Dict[str, List[Dict[str, Any]]], *, top_n: int) -> List[MeasurementResult]:
        return [
            _rq1_component_reuse(inputs["component_reuse"], top_n),
            _rq2_vulnerability_propagation(inputs["vulnerability_propagation"], inputs["firmware_cve_index"], top_n),
            _rq3_vulnerability_survival(inputs["vulnerability_survival"], top_n),
            _rq4_vendor_patch_delay(inputs["vendor_patch_delay"], top_n),
            _rq5_dominant_components(inputs["component_reuse"], top_n),
        ]


def run_artifact_measurements(
    *,
    graph_run_dir: str,
    timeline_run_dir: str,
    output_dir: str,
    top_n: int = 20,
    name: str = "artifact_measurement_run",
) -> ReportBundle:
    """Convenience wrapper for CLI and standalone scripts."""

    return ArtifactMeasurementRunner().run(
        graph_run_dir=graph_run_dir,
        timeline_run_dir=timeline_run_dir,
        output_dir=Path(output_dir),
        top_n=top_n,
        name=name,
    )


def _load_inputs(graph_dir: Path, timeline_dir: Path) -> Dict[str, List[Dict[str, Any]]]:
    paths = {
        "component_reuse": graph_dir / "component_reuse_summary.csv",
        "vulnerability_propagation": graph_dir / "vulnerability_propagation_summary.csv",
        "firmware_cve_index": graph_dir / "firmware_cve_index.csv",
        "vulnerability_survival": timeline_dir / "vulnerability_survival.csv",
        "vendor_patch_delay": timeline_dir / "vendor_patch_delay_summary.csv",
    }
    missing = [str(path) for path in paths.values() if not path.exists()]
    if missing:
        raise FileNotFoundError("missing measurement inputs: " + ", ".join(missing))
    return {name: _load_csv(path) for name, path in paths.items()}


def _rq1_component_reuse(rows: Sequence[Dict[str, Any]], top_n: int) -> MeasurementResult:
    ranked = sorted(
        rows,
        key=lambda row: (
            -_int(row.get("vendor_count")),
            -_int(row.get("firmware_count")),
            str(row.get("canonical_component") or "").casefold(),
        ),
    )[:top_n]
    output = [
        {
            "canonical_component": row.get("canonical_component") or "",
            "canonical_id": row.get("canonical_id") or "",
            "vendor_count": _int(row.get("vendor_count")),
            "product_count": _int(row.get("product_count")),
            "firmware_count": _int(row.get("firmware_count")),
            "version_count": _int(row.get("version_count")),
            "versions": _json_list_cell(row.get("versions")),
        }
        for row in ranked
    ]
    return MeasurementResult(
        rq="RQ1",
        name="rq1_component_reuse",
        title="RQ1: Component Reuse",
        caption="Most widely reused software components by vendor and firmware coverage.",
        label="tab:rq1-component-reuse",
        columns=["canonical_component", "canonical_id", "vendor_count", "product_count", "firmware_count", "version_count", "versions"],
        rows=output,
        figure_x="canonical_component",
        figure_y="firmware_count",
        figure_title="RQ1: Firmware coverage of reused components",
    )


def _rq2_vulnerability_propagation(
    propagation_rows: Sequence[Dict[str, Any]],
    firmware_cve_rows: Sequence[Dict[str, Any]],
    top_n: int,
) -> MeasurementResult:
    seen_by_cve: Dict[str, Dict[str, Any]] = {}
    for row in firmware_cve_rows:
        cve = str(row.get("vulnerability_id") or "")
        if not cve:
            continue
        entry = seen_by_cve.setdefault(cve, {"dates": []})
        if row.get("release_date"):
            entry["dates"].append(row["release_date"])
    ranked = sorted(
        propagation_rows,
        key=lambda row: (
            -_int(row.get("vendor_count")),
            -_int(row.get("firmware_count")),
            str(row.get("vulnerability_id") or ""),
        ),
    )[:top_n]
    output = []
    for row in ranked:
        cve = str(row.get("vulnerability_id") or "")
        dates = sorted(date_value for date_value in seen_by_cve.get(cve, {}).get("dates", []) if _parse_date(date_value))
        first_seen = dates[0] if dates else ""
        last_seen = dates[-1] if dates else ""
        output.append(
            {
                "vulnerability_id": cve,
                "vendor_count": _int(row.get("vendor_count")),
                "product_count": _int(row.get("product_count")),
                "firmware_count": _int(row.get("firmware_count")),
                "component_count": _int(row.get("component_count")),
                "components": _json_list_cell(row.get("components")),
                "first_seen": first_seen,
                "last_seen": last_seen,
                "propagation_span_days": _days_between(first_seen, last_seen),
                "severity": row.get("severity") or "",
                "kev": _bool_text(row.get("kev")),
            }
        )
    return MeasurementResult(
        rq="RQ2",
        name="rq2_vulnerability_propagation",
        title="RQ2: Vulnerability Propagation",
        caption="Vulnerabilities observed across the widest vendor and firmware populations.",
        label="tab:rq2-vulnerability-propagation",
        columns=[
            "vulnerability_id",
            "vendor_count",
            "product_count",
            "firmware_count",
            "component_count",
            "components",
            "first_seen",
            "last_seen",
            "propagation_span_days",
            "severity",
            "kev",
        ],
        rows=output,
        figure_x="vulnerability_id",
        figure_y="vendor_count",
        figure_title="RQ2: Cross-vendor vulnerability propagation",
    )


def _rq3_vulnerability_survival(rows: Sequence[Dict[str, Any]], top_n: int) -> MeasurementResult:
    ranked = sorted(
        rows,
        key=lambda row: (
            -_int_or_negative(row.get("survival_days")),
            -_int(row.get("affected_firmware_count")),
            str(row.get("vulnerability_id") or ""),
        ),
    )[:top_n]
    output = [
        {
            "vulnerability_id": row.get("vulnerability_id") or "",
            "vendor": row.get("vendor") or "",
            "product": row.get("product") or "",
            "model": row.get("model") or "",
            "canonical_component": row.get("canonical_component") or "",
            "canonical_id": row.get("canonical_id") or "",
            "first_seen": row.get("first_seen") or "",
            "last_seen": row.get("last_seen") or "",
            "survival_days": _none_if_empty(row.get("survival_days")),
            "affected_firmware_count": _int(row.get("affected_firmware_count")),
            "still_present_latest": _bool_text(row.get("still_present_latest")),
        }
        for row in ranked
    ]
    return MeasurementResult(
        rq="RQ3",
        name="rq3_vulnerability_survival",
        title="RQ3: Vulnerability Survival",
        caption="Longest observed vulnerability survival windows within product firmware timelines.",
        label="tab:rq3-vulnerability-survival",
        columns=[
            "vulnerability_id",
            "vendor",
            "product",
            "model",
            "canonical_component",
            "first_seen",
            "last_seen",
            "survival_days",
            "affected_firmware_count",
            "still_present_latest",
        ],
        rows=output,
        figure_x="vulnerability_id",
        figure_y="survival_days",
        figure_title="RQ3: Longest observed vulnerability survival",
    )


def _rq4_vendor_patch_delay(rows: Sequence[Dict[str, Any]], top_n: int) -> MeasurementResult:
    ranked = sorted(
        rows,
        key=lambda row: (
            -_float_or_negative(row.get("median_published_patch_delay_days") or row.get("median_patch_delay_days")),
            -_int(row.get("unpatched_vulnerability_count")),
            str(row.get("vendor") or ""),
        ),
    )[:top_n]
    output = [
        {
            "vendor": row.get("vendor") or "",
            "patched_vulnerability_count": _int(row.get("patched_vulnerability_count")),
            "unknown_vulnerability_count": _int(row.get("unknown_vulnerability_count")),
            "unpatched_vulnerability_count": _int(row.get("unpatched_vulnerability_count")),
            "median_patch_delay_days": _none_if_empty(row.get("median_patch_delay_days")),
            "mean_patch_delay_days": _none_if_empty(row.get("mean_patch_delay_days")),
            "max_patch_delay_days": _none_if_empty(row.get("max_patch_delay_days")),
            "published_delay_observation_count": _int(row.get("published_delay_observation_count")),
            "median_published_patch_delay_days": _none_if_empty(row.get("median_published_patch_delay_days")),
            "mean_published_patch_delay_days": _none_if_empty(row.get("mean_published_patch_delay_days")),
            "max_published_patch_delay_days": _none_if_empty(row.get("max_published_patch_delay_days")),
            "product_count": _int(row.get("product_count")),
            "vulnerability_count": _int(row.get("vulnerability_count")),
        }
        for row in ranked
    ]
    return MeasurementResult(
        rq="RQ4",
        name="rq4_vendor_patch_delay",
        title="RQ4: Vendor Patch Delay",
        caption="Vendors ranked by disclosure-aware median patch delay across product vulnerability timelines.",
        label="tab:rq4-vendor-patch-delay",
        columns=[
            "vendor",
            "patched_vulnerability_count",
            "unknown_vulnerability_count",
            "unpatched_vulnerability_count",
            "median_patch_delay_days",
            "mean_patch_delay_days",
            "max_patch_delay_days",
            "published_delay_observation_count",
            "median_published_patch_delay_days",
            "mean_published_patch_delay_days",
            "max_published_patch_delay_days",
            "product_count",
            "vulnerability_count",
        ],
        rows=output,
        figure_x="vendor",
        figure_y="median_published_patch_delay_days",
        figure_title="RQ4: Slowest disclosure-aware patch delays",
    )


def _rq5_dominant_components(rows: Sequence[Dict[str, Any]], top_n: int) -> MeasurementResult:
    ranked = sorted(
        rows,
        key=lambda row: (
            -_int(row.get("firmware_count")),
            -_int(row.get("vendor_count")),
            -_int(row.get("vulnerability_count")),
            str(row.get("canonical_component") or "").casefold(),
        ),
    )[:top_n]
    output = []
    for index, row in enumerate(ranked, start=1):
        output.append(
            {
                "dominance_rank": index,
                "canonical_component": row.get("canonical_component") or "",
                "canonical_id": row.get("canonical_id") or "",
                "vendor_count": _int(row.get("vendor_count")),
                "product_count": _int(row.get("product_count")),
                "firmware_count": _int(row.get("firmware_count")),
                "version_count": _int(row.get("version_count")),
                "vulnerability_count": _int(row.get("vulnerability_count")),
                "versions": _json_list_cell(row.get("versions")),
            }
        )
    return MeasurementResult(
        rq="RQ5",
        name="rq5_dominant_components",
        title="RQ5: Dominant Components",
        caption="Components with the largest observed firmware footprint and vulnerability concentration.",
        label="tab:rq5-dominant-components",
        columns=[
            "dominance_rank",
            "canonical_component",
            "canonical_id",
            "vendor_count",
            "product_count",
            "firmware_count",
            "version_count",
            "vulnerability_count",
            "versions",
        ],
        rows=output,
        figure_x="canonical_component",
        figure_y="firmware_count",
        figure_title="RQ5: Dominant ecosystem components",
    )


def _load_csv(path: Path) -> List[Dict[str, Any]]:
    _raise_csv_field_limit()
    with path.open(newline="", encoding="utf-8") as handle:
        return [dict(row) for row in csv.DictReader(handle)]


def _raise_csv_field_limit() -> None:
    limit = sys.maxsize
    while limit > 131072:
        try:
            csv.field_size_limit(limit)
            return
        except OverflowError:
            limit //= 10


def _augment_summary(
    path: Path,
    *,
    name: str,
    graph_run_dir: str,
    timeline_run_dir: str,
    top_n: int,
    input_counts: Dict[str, int],
) -> None:
    data = json.loads(path.read_text(encoding="utf-8"))
    data.update(
        {
            "name": name,
            "graph_run_dir": graph_run_dir,
            "timeline_run_dir": timeline_run_dir,
            "top_n": top_n,
            "input_counts": input_counts,
        }
    )
    path.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def _json_list_cell(value: Any) -> str:
    if value in (None, ""):
        return ""
    if isinstance(value, (list, tuple, set)):
        return "; ".join(str(item) for item in value)
    text = str(value)
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError:
        return text
    if isinstance(parsed, list):
        return "; ".join(str(item) for item in parsed)
    return text


def _days_between(first: str, last: str) -> Optional[int]:
    first_date = _parse_date(first)
    last_date = _parse_date(last)
    if first_date is None or last_date is None:
        return None
    return (last_date - first_date).days


def _parse_date(value: Any) -> Optional[date]:
    if not value:
        return None
    try:
        return date.fromisoformat(str(value)[:10])
    except ValueError:
        return None


def _int(value: Any) -> int:
    if value in (None, ""):
        return 0
    return int(float(value))


def _int_or_negative(value: Any) -> int:
    if value in (None, ""):
        return -1
    return int(float(value))


def _float_or_negative(value: Any) -> float:
    if value in (None, ""):
        return -1.0
    return float(value)


def _none_if_empty(value: Any) -> Optional[str]:
    if value in (None, ""):
        return None
    return str(value)


def _bool_text(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    text = str(value or "").strip().casefold()
    return "true" if text in {"1", "true", "yes", "y"} else "false"
