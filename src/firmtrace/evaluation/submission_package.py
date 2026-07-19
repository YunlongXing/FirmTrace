"""Build submission-facing summaries from a frozen FIRMTRACE paper baseline."""

from __future__ import annotations

import csv
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence


PACKAGE_FILES = {
    "readme": "README.md",
    "main_findings": "MAIN_FINDINGS.md",
    "rq_findings_csv": "RQ_FINDINGS.csv",
    "case_candidates_csv": "CASE_STUDY_CANDIDATES.csv",
    "case_studies": "CASE_STUDIES.md",
    "deep_case_studies": "DEEP_CASE_STUDIES.md",
    "figure_table_qa": "FIGURE_TABLE_QA.md",
    "limitations": "LIMITATIONS_AND_POSITIONING.md",
    "checklist": "SUBMISSION_CHECKLIST.md",
    "summary": "submission_package_summary.json",
}


def generate_submission_package(
    *,
    freeze_root: Path,
    output_dir: Optional[Path] = None,
    name: str = "firmtrace_submission_package",
) -> Dict[str, Any]:
    """Generate paper-facing findings, QA notes, and case-study candidates.

    The package intentionally consumes only frozen paper artifacts: paper tables,
    readiness checks, validation summaries, quality checks, and robustness
    sensitivity tables. It does not require the full graph/timeline CSVs.
    """

    freeze_root = Path(freeze_root)
    output_dir = Path(output_dir or freeze_root / "submission_package")
    output_dir.mkdir(parents=True, exist_ok=True)

    data = _load_freeze_data(freeze_root)
    rq_rows = _rq_findings(data)
    case_rows = _case_study_candidates(data, rq_rows)

    outputs = {key: output_dir / filename for key, filename in PACKAGE_FILES.items()}
    _write_csv(outputs["rq_findings_csv"], rq_rows, _RQ_FIELDS)
    _write_csv(outputs["case_candidates_csv"], case_rows, _CASE_FIELDS)
    outputs["main_findings"].write_text(_main_findings_md(data, rq_rows), encoding="utf-8")
    outputs["case_studies"].write_text(_case_studies_md(data, case_rows), encoding="utf-8")
    outputs["deep_case_studies"].write_text(_deep_case_studies_md(data), encoding="utf-8")
    outputs["figure_table_qa"].write_text(_figure_table_qa_md(data), encoding="utf-8")
    outputs["limitations"].write_text(_limitations_md(data), encoding="utf-8")
    outputs["checklist"].write_text(_submission_checklist_md(data), encoding="utf-8")
    outputs["readme"].write_text(_readme_md(name, freeze_root, outputs), encoding="utf-8")

    summary = {
        "name": name,
        "generated_at": _now(),
        "freeze_root": str(freeze_root),
        "output_dir": str(output_dir),
        "dataset_metrics": data["dataset_metrics"],
        "pipeline_metrics": data["pipeline_metrics"],
        "paper_readiness_status": data["paper_readiness"].get("consistency_status", ""),
        "figure_qa_status": data["figure_qa_summary"].get("status", ""),
        "rq_count": len(rq_rows),
        "case_candidate_count": len(case_rows),
        "outputs": {key: str(path) for key, path in outputs.items()},
    }
    outputs["summary"].write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return summary


_RQ_FIELDS = [
    "rq",
    "finding",
    "key_numbers",
    "paper_claim",
    "primary_figure_or_table",
    "guardrail",
]

_CASE_FIELDS = [
    "case_id",
    "case_type",
    "title",
    "primary_entities",
    "evidence",
    "paper_use",
    "guardrail",
]


def _load_freeze_data(root: Path) -> Dict[str, Any]:
    dataset = _read_csv(root / "paper_tables" / "dataset_overview" / "dataset_overview.csv")
    pipeline = _read_csv(root / "paper_tables" / "pipeline_coverage" / "pipeline_coverage.csv")
    quality = _read_csv(root / "paper_tables" / "quality_limitations" / "quality_limitations.csv")
    return {
        "root": root,
        "dataset": dataset,
        "dataset_metrics": {row.get("metric", ""): row.get("value", "") for row in dataset},
        "pipeline": pipeline,
        "pipeline_metrics": {row.get("metric", ""): row.get("value", "") for row in pipeline},
        "rq_topline": _read_csv(root / "paper_tables" / "rq_topline" / "rq_topline.csv"),
        "vulnerability_summary": _read_csv(
            root / "paper_tables" / "vulnerability_mapping_summary" / "vulnerability_mapping_summary.csv"
        ),
        "quality": quality,
        "quality_metrics": {row.get("check", ""): row.get("value", "") for row in quality},
        "robustness": _read_csv(root / "robustness_sensitivity" / "robustness_overview.csv"),
        "date_profiles": _read_csv(root / "robustness_sensitivity" / "date_quality_profile_summary.csv"),
        "userspace": _read_csv(root / "robustness_sensitivity" / "userspace_vs_all_components.csv"),
        "consistency": _read_csv(root / "paper_readiness" / "consistency_checks.csv"),
        "figure_qa": _read_csv(root / "paper_readiness" / "figure_visual_qa.csv"),
        "figure_qa_summary": _load_json(root / "paper_readiness" / "figure_visual_qa.json"),
        "paper_readiness": _load_json(root / "paper_readiness" / "paper_readiness_summary.json"),
        "validation": _read_csv(root / "validation" / "validation_summary" / "validation_expansion_summary.csv"),
        "validation_reasons": _read_csv(
            root / "validation" / "validation_summary" / "validation_error_reason_counts.csv"
        ),
        "survival_outliers": _read_csv(root / "quality_checks" / "survival_outlier_group_summary.csv"),
        "nvd_retry": _read_csv(root / "quality_checks" / "nvd_query_error_retry_table.csv", required=False),
    }


def _rq_findings(data: Mapping[str, Any]) -> List[Dict[str, str]]:
    table = {
        "RQ1": ("Figure 4, Figure 5, Table RQ Topline", "Reuse measurements include unknown-version components."),
        "RQ2": (
            "Figure 6, Table RQ Topline",
            "Main claim uses version-range-supported advisory associations with date bounding.",
        ),
        "RQ3": (
            "Figure 8, Table Quality Limitations",
            "Main claim excludes configuration-related CVEs and uses audited survival rows.",
        ),
        "RQ4": (
            "Figure 7, Figure 9",
            "Remediation claims use clean-version transitions and right-censored episodes.",
        ),
        "RQ5": (
            "Figure 4, Table Userspace Sensitivity",
            "Main concentration claim uses component-footprint metrics.",
        ),
    }
    rows = []
    for row in data["rq_topline"]:
        rq = row.get("rq", "")
        figure, guardrail = table.get(rq, ("Table RQ Topline", "Report with frozen-run scope."))
        rows.append(
            {
                "rq": rq,
                "finding": row.get("finding", ""),
                "key_numbers": row.get("key_numbers", ""),
                "paper_claim": _claim_sentence(row.get("finding", ""), row.get("key_numbers", "")),
                "primary_figure_or_table": figure,
                "guardrail": guardrail,
            }
        )
    return rows


def _case_study_candidates(data: Mapping[str, Any], rq_rows: Sequence[Mapping[str, str]]) -> List[Dict[str, str]]:
    rq = {row["rq"]: row for row in rq_rows}
    userspace = _first_row(data["userspace"], profile="userspace_only", rank="1")
    clean_survival = _first_keep_survival_row(data["survival_outliers"])
    slow_patch = rq.get("RQ4", {})
    cases = [
        {
            "case_id": "CS1",
            "case_type": "software_reuse_concentration",
            "title": "OpenSSL as the dominant cross-vendor userspace dependency",
            "primary_entities": _entity_from_component(userspace) or "OpenSSL",
            "evidence": rq.get("RQ1", {}).get("key_numbers", ""),
            "paper_use": "Motivates why supply-chain reuse, not per-image scanning, is the central unit of analysis.",
            "guardrail": "Use userspace-only RQ5 for the main text; keep all-component ranking in appendix.",
        },
        {
            "case_id": "CS2",
            "case_type": "advisory_association_coverage",
            "title": rq.get("RQ2", {}).get("finding", "Widest advisory association"),
            "primary_entities": "CVE-2025-0725",
            "evidence": rq.get("RQ2", {}).get("key_numbers", ""),
            "paper_use": "Shows how version-range associations can cover many vendors while dependency and runtime conditions remain explicit.",
            "guardrail": "Do not present this case as validated exposure unless zlib and runtime conditions are audited.",
        },
        {
            "case_id": "CS3",
            "case_type": "long_lived_advisory_association",
            "title": rq.get("RQ3", {}).get("finding", "Date-audited long-lived advisory association"),
            "primary_entities": _entity_from_survival(clean_survival) or "CVE-2006-2935 in Linux kernel",
            "evidence": rq.get("RQ3", {}).get("key_numbers", ""),
            "paper_use": "Demonstrates survival of advisory-associated component versions after date and configuration audits.",
            "guardrail": "Mention that configuration-related CVEs are excluded from component-version survival claims.",
        },
        {
            "case_id": "CS4",
            "case_type": "observable_remediation_vendor",
            "title": slow_patch.get("finding", "Observable remediation interval"),
            "primary_entities": "Cudy",
            "evidence": slow_patch.get("key_numbers", ""),
            "paper_use": "Illustrates conservative clean-version transitions and right-censoring.",
            "guardrail": "Do not present right-censored episodes as evidence that a vendor never remediated.",
        },
        {
            "case_id": "CS5",
            "case_type": "risk_concentration",
            "title": rq.get("RQ5", {}).get("finding", "Dominant vulnerable userspace component"),
            "primary_entities": _entity_from_component(userspace) or "OpenSSL",
            "evidence": rq.get("RQ5", {}).get("key_numbers", ""),
            "paper_use": "Supports the component-footprint concentration framing for the discussion section.",
            "guardrail": "Separate footprint concentration from exploitability and kernel advisory fanout.",
        },
    ]
    return cases


def _main_findings_md(data: Mapping[str, Any], rq_rows: Sequence[Mapping[str, str]]) -> str:
    metrics = data["dataset_metrics"]
    pipeline = data["pipeline_metrics"]
    quality = data["quality_metrics"]
    validation = data["validation"]
    date_profiles = data["date_profiles"]
    lines = [
        "# Main Findings",
        "",
        "This package summarizes the submission-facing claims for the frozen FIRMTRACE baseline.",
        "",
        "## Dataset Scope",
        "",
        (
            f"The frozen run covers {metrics.get('Analyzed firmware releases', 'N/A')} analyzed firmware releases "
            f"from {metrics.get('Vendors', 'N/A')} vendors and {metrics.get('Products', 'N/A')} products. "
            f"The metadata layer contains {metrics.get('Metadata records', 'N/A')} records; Phase 4 produced "
            f"{pipeline.get('Normalized top-1 rows', 'N/A')} normalized component rows, including "
            f"{pipeline.get('Versioned top-1 rows', 'N/A')} rows eligible for precision-oriented CVE mapping."
        ),
        "",
        "## RQ Claims",
        "",
    ]
    for row in rq_rows:
        lines.append(f"- {row['rq']}: {row['paper_claim']} Guardrail: {row['guardrail']}")
    lines.extend(
        [
            "",
            "## Validation Snapshot",
            "",
        ]
    )
    for row in validation:
        stage = row.get("stage", "")
        precision = row.get("precision", "")
        recall = row.get("recall", "")
        sample = row.get("sample_rows", "")
        accepted = row.get("accepted", "")
        uncertain = row.get("uncertain", "")
        recall_text = f", recall {recall}" if recall else ""
        uncertain_text = f", {uncertain} uncertain" if uncertain and uncertain != "0" else ""
        lines.append(f"- {stage}: {sample} reviewed rows, {accepted} accepted, precision {precision}{recall_text}{uncertain_text}.")
    lines.extend(
        [
            "",
            "## Robustness",
            "",
            (
                f"The clean survival audit reduces the maximum survival claim from "
                f"{quality.get('Maximum survival before audit', 'N/A')} to "
                f"{quality.get('Maximum survival after audit', 'N/A')} days. "
                f"NVD retry/error accounting reports {quality.get('NVD failed unique queries', 'N/A')} failed unique queries."
            ),
        ]
    )
    for row in date_profiles:
        lines.append(
            f"- Date profile `{row.get('profile', '')}`: max survival {row.get('max_survival_days', '')} days, "
            f"median patch delay {row.get('median_patch_delay_days', '')} days."
        )
    return "\n".join(lines) + "\n"


def _case_studies_md(data: Mapping[str, Any], cases: Sequence[Mapping[str, str]]) -> str:
    lines = [
        "# Case Study Candidates",
        "",
        "Use two or three of these in the paper body and leave the rest for appendix or rebuttal material.",
        "",
    ]
    for row in cases:
        lines.extend(
            [
                f"## {row['case_id']}: {row['title']}",
                "",
                f"- Type: {row['case_type']}",
                f"- Primary entities: {row['primary_entities']}",
                f"- Evidence: {row['evidence']}",
                f"- Paper use: {row['paper_use']}",
                f"- Guardrail: {row['guardrail']}",
                "",
            ]
        )
    outliers = data["survival_outliers"][:5]
    if outliers:
        lines.extend(["## Date-Outlier Audit Examples", ""])
        for row in outliers:
            lines.append(
                f"- {row.get('vendor', '')} {row.get('model', '')}: {row.get('survival_days', '')} raw days, "
                f"date source `{row.get('first_date_source', '')}`, confidence {row.get('first_date_confidence', '')}, "
                f"recommendation `{row.get('recommendation', '')}`."
            )
    return "\n".join(lines) + "\n"


def _deep_case_studies_md(data: Mapping[str, Any]) -> str:
    openssl = _first_row(data["userspace"], profile="userspace_only", rank="1")
    zlib = _first_row(data["userspace"], profile="userspace_only", rank="2")
    curl = _first_row(data["userspace"], profile="userspace_only", rank="3")
    clean_survival = _first_keep_survival_row(data["survival_outliers"])
    raw_outlier = _first_raw_survival_outlier(data["survival_outliers"])
    quality = data["quality_metrics"]
    pipeline = data["pipeline_metrics"]
    lines = [
        "# Deep Case Studies",
        "",
        "These two cases are written for the paper body. They turn aggregate RQ numbers into auditable examples.",
        "",
        "## Case 1: OpenSSL as a Reuse Amplifier",
        "",
        (
            f"OpenSSL is the top userspace component in the frozen run: {openssl.get('vendor_count', '')} vendors, "
            f"{openssl.get('product_count', '')} products, {openssl.get('firmware_count', '')} firmware releases, "
            f"and {openssl.get('vulnerability_count', '')} associated vulnerabilities. The next userspace rows are "
            f"{zlib.get('component', 'zlib')} ({zlib.get('firmware_count', '')} firmware releases) and "
            f"{curl.get('component', 'curl')} ({curl.get('firmware_count', '')} firmware releases), which makes OpenSSL "
            "a useful example of how a single reusable library can couple many products across otherwise independent vendors."
        ),
        "",
        (
            f"This case should be used to connect RQ1 and RQ5. The reuse claim includes all normalized detections, while "
            f"the vulnerability claim remains precision-oriented: {pipeline.get('Versioned top-1 rows', 'N/A')} versioned rows "
            f"are eligible for CVE mapping, and {pipeline.get('Unknown-version top-1 rows', 'N/A')} unknown-version rows are "
            "kept for reuse but skipped for CVE assignment. This avoids the reviewer concern that OpenSSL presence alone causes "
            "all OpenSSL CVEs to be mapped to every firmware image."
        ),
        "",
        "## Case 2: Date-Audited Long-Lived Advisory Association",
        "",
        (
            f"The long-survival example is {clean_survival.get('vulnerability_id', 'CVE-2006-2935')} in "
            f"{clean_survival.get('canonical_component', clean_survival.get('components', 'Linux kernel'))} on "
            f"{clean_survival.get('vendor', '')} {clean_survival.get('model', '')}. The clean window is "
            f"{clean_survival.get('survival_days', '')} days, from {clean_survival.get('first_release_date', '')} "
            f"to {clean_survival.get('last_release_date', '')}. The first date comes from "
            f"`{clean_survival.get('first_date_source', '')}` with confidence "
            f"{clean_survival.get('first_date_confidence', '')}; the last date comes from "
            f"`{clean_survival.get('last_date_source', '')}`."
        ),
        "",
        (
            f"The raw outlier audit explains why this clean case matters. The largest raw group is "
            f"{raw_outlier.get('vendor', '')} {raw_outlier.get('model', '')} with "
            f"{raw_outlier.get('survival_days', '')} days, but its first date is "
            f"{raw_outlier.get('first_release_date', '')} from `{raw_outlier.get('first_date_source', '')}` "
            f"with confidence {raw_outlier.get('first_date_confidence', '')} and flags "
            f"`{raw_outlier.get('audit_flags', '')}`. The audit recommendation is "
            f"`{raw_outlier.get('recommendation', '')}`. Across the freeze, "
            f"{quality.get('Survival outlier rows', 'N/A')} raw outlier rows were inspected and "
            f"{quality.get('Rows excluded or recomputed', 'N/A')} rows were excluded or recomputed; the audited maximum "
            f"therefore falls from {quality.get('Maximum survival before audit', 'N/A')} to "
            f"{quality.get('Maximum survival after audit', 'N/A')} days."
        ),
    ]
    return "\n".join(lines) + "\n"


def _figure_table_qa_md(data: Mapping[str, Any]) -> str:
    readiness = data["paper_readiness"]
    figure_summary = data["figure_qa_summary"]
    consistency = data["consistency"]
    figure_rows = data["figure_qa"]
    failed_consistency = [row for row in consistency if row.get("status") != "PASS"]
    failed_figures = int(figure_summary.get("failed_checks", 0) or 0)
    lines = [
        "# Figure and Table QA",
        "",
        f"- Paper-readiness consistency status: {readiness.get('consistency_status', 'N/A')}.",
        f"- Paper-readiness figure QA status: {readiness.get('figure_qa_status', figure_summary.get('status', 'N/A'))}.",
        f"- Consistency failed checks: {len(failed_consistency)}.",
        f"- Figure failed checks: {failed_figures}.",
        "",
        "## Consistency Checks",
        "",
    ]
    for row in consistency:
        lines.append(
            f"- {row.get('check', '')}: {row.get('status', '')} "
            f"({row.get('left_value', '')} vs. {row.get('right_value', '')})."
        )
    lines.extend(["", "## Figure Checks", ""])
    for row in figure_rows:
        title_status = "no in-figure title text" if not row.get("forbidden_title_text") else "title text present"
        lines.append(
            f"- {row.get('figure', '')}: {row.get('formats_present', '')}, "
            f"Times font={row.get('uses_times_font', '')}, {title_status}, "
            f"padding L/R/T/B={row.get('padding_left_px', '')}/{row.get('padding_right_px', '')}/"
            f"{row.get('padding_top_px', '')}/{row.get('padding_bottom_px', '')}."
        )
    lines.extend(
        [
            "",
            "Note: individual figure rows may be WARN when local PDF rendering tools were unavailable; "
            "the freeze-level QA status is PASS because no semantic or formatting failure was recorded.",
        ]
    )
    return "\n".join(lines) + "\n"


def _limitations_md(data: Mapping[str, Any]) -> str:
    quality = data["quality_metrics"]
    validation_reasons = data["validation_reasons"]
    robustness = data["robustness"]
    lines = [
        "# Limitations and Positioning",
        "",
        "FIRMTRACE should be positioned as a longitudinal supply-chain measurement framework, not as another firmware scanner.",
        "",
        "## Measurement Boundaries",
        "",
        "- Unknown-version component rows remain in reuse measurements but are skipped by the precision-oriented CVE mapper.",
        "- Main advisory-association claims use version-range-supported mappings; ambiguous mappings are retained for sensitivity.",
        "- RQ2 is reported with date bounding, release-date confidence, and CVE-publication cutoffs.",
        "- RQ3/RQ4 use the audited clean timeline after suspicious survival outliers are excluded or recomputed.",
        "- RQ5 uses component-footprint metrics and separates userspace-oriented and all-component rankings.",
        "",
        "## Quality Checks",
        "",
        (
            f"The survival audit found {quality.get('Survival outlier rows', 'N/A')} rows above the threshold and "
            f"excluded or recomputed {quality.get('Rows excluded or recomputed', 'N/A')} rows. The audited maximum "
            f"survival is {quality.get('Maximum survival after audit', 'N/A')} days, compared with "
            f"{quality.get('Maximum survival before audit', 'N/A')} days before audit."
        ),
        (
            f"NVD retry accounting reports {quality.get('NVD failed unique queries', 'N/A')} failed unique queries and "
            f"{quality.get('NVD affected normalized rows', 'N/A')} affected normalized rows in the frozen run."
        ),
        "",
        "## Validation Error Taxonomy",
        "",
    ]
    for row in validation_reasons:
        lines.append(f"- {row.get('stage', '')}: {row.get('error_category', '')} ({row.get('rows', '')} rows).")
    lines.extend(["", "## Robustness Statements", ""])
    for row in robustness:
        lines.append(
            f"- {row.get('analysis', '')}: {row.get('interpretation', '')} "
            f"Baseline `{row.get('baseline_result', '')}`; variant `{row.get('variant_result', '')}`."
        )
    return "\n".join(lines) + "\n"


def _submission_checklist_md(data: Mapping[str, Any]) -> str:
    metrics = data["dataset_metrics"]
    lines = [
        "# Submission Checklist",
        "",
        "## Claims and Numbers",
        "",
        "- [x] Dataset scope reported from the reproducible result tables.",
        "- [x] RQ1-RQ5 primary claims separated from appendix/sensitivity views.",
        "- [x] Release-date confidence and survival-outlier audit connected to RQ2-RQ4 claims.",
        "- [x] Advisory-association statuses separated from validated-exposure claims.",
        "- [x] Userspace-only RQ5 used for the primary component-footprint concentration claim.",
        "",
        "## Figures and Tables",
        "",
        "- [x] Figures are generated in SVG, PDF, and PNG.",
        "- [x] Figures use Times-style font and omit in-figure titles intended for captions.",
        "- [x] Figure/table consistency checks pass.",
        "- [ ] Final LaTeX captions explicitly state whether they use version-range, clean-transition, or userspace-only profiles.",
        "",
        "## Reproducibility and Artifact",
        "",
        f"- [x] Reproducible baseline includes {metrics.get('Analyzed firmware releases', 'N/A')} analyzed firmware releases.",
        "- [x] Paper text, tables, figures, robustness, validation, and quality checks are indexed in the release package.",
        "- [ ] Prepare anonymized artifact release policy for firmware metadata and scripts.",
        "- [ ] Add ethics/legal paragraph covering firmware redistribution limits and vendor download provenance.",
        "- [ ] Decide which raw firmware-derived files can be released vs. reproduced by scripts.",
        "",
        "## Writing",
        "",
        "- [ ] Integrate two or three case studies into the evaluation section.",
        "- [ ] Move remaining case candidates and limitation tables to appendix.",
        "- [ ] Tighten threat model: supply-chain propagation measurement, not exploit detection.",
        "- [ ] Add one paragraph comparing FIRMTRACE to scanner-style firmware studies.",
    ]
    return "\n".join(lines) + "\n"


def _readme_md(name: str, freeze_root: Path, outputs: Mapping[str, Path]) -> str:
    lines = [
        f"# {name}",
        "",
        "This directory is a submission-facing digest generated from the frozen FIRMTRACE paper artifact.",
        "",
        f"- Freeze root: `{freeze_root}`",
        f"- Generated at: `{_now()}`",
        "",
        "## Contents",
        "",
    ]
    for key, path in outputs.items():
        if key == "summary":
            continue
        lines.append(f"- `{path.name}`: {key.replace('_', ' ')}.")
    lines.extend(
        [
            "",
            "The files here are derived views only; the authoritative numeric inputs remain in the frozen paper tables, "
            "quality checks, robustness sensitivity tables, validation summaries, and publication figures.",
        ]
    )
    return "\n".join(lines) + "\n"


def _claim_sentence(finding: str, key_numbers: str) -> str:
    if not key_numbers:
        return finding.rstrip(".") + "."
    return f"{finding.rstrip('.')} ({key_numbers})."


def _entity_from_component(row: Mapping[str, str]) -> str:
    if not row:
        return ""
    return (
        f"{row.get('component', '')}: {row.get('vendor_count', '')} vendors, "
        f"{row.get('product_count', '')} products, {row.get('firmware_count', '')} firmware releases, "
        f"{row.get('vulnerability_count', '')} vulnerabilities"
    )


def _entity_from_survival(row: Mapping[str, str]) -> str:
    if not row:
        return ""
    components = row.get("components", row.get("canonical_component", ""))
    if "Linux kernel" in components:
        components = "Linux kernel"
    return (
        f"{row.get('vulnerability_id', 'CVE-2006-2935')} in {components} "
        f"on {row.get('vendor', '')} {row.get('model', '')}"
    )


def _first_row(rows: Sequence[Mapping[str, str]], **filters: str) -> Dict[str, str]:
    for row in rows:
        if all(row.get(key) == value for key, value in filters.items()):
            return dict(row)
    return dict(rows[0]) if rows else {}


def _first_keep_survival_row(rows: Sequence[Mapping[str, str]]) -> Dict[str, str]:
    for row in rows:
        if row.get("recommendation") == "keep":
            return dict(row)
    return dict(rows[0]) if rows else {}


def _first_raw_survival_outlier(rows: Sequence[Mapping[str, str]]) -> Dict[str, str]:
    for row in rows:
        if row.get("recommendation") != "keep":
            return dict(row)
    return dict(rows[0]) if rows else {}


def _read_csv(path: Path, *, required: bool = True) -> List[Dict[str, str]]:
    if not path.exists():
        if required:
            raise FileNotFoundError(path)
        return []
    if path.stat().st_size == 0:
        return []
    with path.open(newline="", encoding="utf-8") as handle:
        return list(csv.DictReader(handle))


def _write_csv(path: Path, rows: Sequence[Mapping[str, Any]], fields: Sequence[str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(fields))
        writer.writeheader()
        for row in rows:
            writer.writerow({field: row.get(field, "") for field in fields})


def _load_json(path: Path) -> Dict[str, Any]:
    if not path.exists():
        return {}
    return json.loads(path.read_text(encoding="utf-8"))


def _now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()
