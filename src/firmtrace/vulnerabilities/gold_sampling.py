"""Generate manual gold samples for vulnerability mapping evaluation."""

from __future__ import annotations

from collections import defaultdict
import json
import random
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence

from firmtrace.collection.download_runs import write_csv, write_json, write_jsonl
from firmtrace.collection.records import utc_now_iso


GOLD_SAMPLE_FIELDS = [
    "sample_id",
    "mapping_index",
    "batch_id",
    "record_id",
    "vendor",
    "product",
    "model",
    "firmware_version",
    "canonical_component",
    "canonical_id",
    "version",
    "purl",
    "cpe",
    "vulnerability_id",
    "mapping_status",
    "match_method",
    "confidence",
    "epss_score",
    "epss_percentile",
    "kev",
    "severity",
    "published_at",
    "evidence_json",
    "gold_vulnerability_id",
    "gold_affected",
    "gold_decision",
    "notes",
]

PREDICTION_SAMPLE_FIELDS = [
    "sample_id",
    "vulnerability_id",
    "mapping_status",
    "confidence",
]


def generate_vulnerability_gold_sample(
    *,
    mapping_run_dir: str,
    output_dir: str,
    name: str = "vulnerability_gold_sample",
    sample_size: int = 200,
    per_vendor: int = 10,
    per_component: int = 10,
    per_status: int = 25,
    seed: int = 1337,
    mappings_file: Optional[str] = None,
) -> Dict[str, Any]:
    """Generate a deterministic stratified manual-review sample."""

    if sample_size <= 0:
        raise ValueError("sample_size must be positive")
    if per_vendor < 0 or per_component < 0 or per_status < 0:
        raise ValueError("per_vendor, per_component, and per_status must be non-negative")

    run_path = Path(mapping_run_dir)
    mapping_path = Path(mappings_file) if mappings_file else _default_mapping_path(run_path)
    if not mapping_path.exists():
        raise FileNotFoundError(f"missing vulnerability mappings: {mapping_path}")

    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    outputs = {
        "summary_json": str(out / "vulnerability_gold_sample_summary.json"),
        "sample_jsonl": str(out / "vulnerability_gold_sample.jsonl"),
        "sample_csv": str(out / "vulnerability_gold_sample.csv"),
        "prediction_sample_jsonl": str(out / "vulnerability_eval_predictions.jsonl"),
        "prediction_sample_csv": str(out / "vulnerability_eval_predictions.csv"),
        "markdown": str(out / "vulnerability_gold_sample.md"),
    }

    rows = _load_jsonl(mapping_path)
    rng = random.Random(seed)
    selected = _stratified_sample(
        rows,
        sample_size=sample_size,
        per_vendor=per_vendor,
        per_component=per_component,
        per_status=per_status,
        rng=rng,
    )
    sample_rows = [_sample_row(index, row) for index, row in enumerate(selected, start=1)]
    prediction_rows = [
        {
            "sample_id": row["sample_id"],
            "vulnerability_id": row["vulnerability_id"],
            "mapping_status": row["mapping_status"],
            "confidence": row["confidence"],
        }
        for row in sample_rows
    ]
    summary = {
        "name": name,
        "generated_at": utc_now_iso(),
        "mapping_run_dir": str(run_path),
        "mapping_path": str(mapping_path),
        "output_dir": str(out),
        "sampling": {
            "sample_size": sample_size,
            "per_vendor": per_vendor,
            "per_component": per_component,
            "per_status": per_status,
            "seed": seed,
        },
        "input_rows": len(rows),
        "sample_rows": len(sample_rows),
        "vendor_counts": _counts(sample_rows, "vendor"),
        "component_counts": _counts(sample_rows, "canonical_component"),
        "status_counts": _counts(sample_rows, "mapping_status"),
        "outputs": outputs,
    }

    write_json(Path(outputs["summary_json"]), summary)
    write_jsonl(Path(outputs["sample_jsonl"]), sample_rows)
    write_csv(Path(outputs["sample_csv"]), sample_rows, GOLD_SAMPLE_FIELDS)
    write_jsonl(Path(outputs["prediction_sample_jsonl"]), prediction_rows)
    write_csv(Path(outputs["prediction_sample_csv"]), prediction_rows, PREDICTION_SAMPLE_FIELDS)
    Path(outputs["markdown"]).write_text(_markdown(summary), encoding="utf-8")
    return summary


def _default_mapping_path(run_path: Path) -> Path:
    merged = run_path / "merged_vulnerability_mappings.jsonl"
    if merged.exists():
        return merged
    return run_path / "vulnerability_mappings.jsonl"


def _stratified_sample(
    rows: Sequence[Dict[str, Any]],
    *,
    sample_size: int,
    per_vendor: int,
    per_component: int,
    per_status: int,
    rng: random.Random,
) -> List[Dict[str, Any]]:
    selected: Dict[str, Dict[str, Any]] = {}
    for group_key, limit in (
        ("vendor", per_vendor),
        ("mapping_status", per_status),
        ("canonical_component", per_component),
    ):
        if limit <= 0:
            continue
        groups: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
        for row in rows:
            groups[str(row.get(group_key) or "UNKNOWN")].append(row)
        for key in sorted(groups):
            group_rows = sorted(groups[key], key=_row_sort_key)
            rng.shuffle(group_rows)
            for row in group_rows[:limit]:
                selected.setdefault(_sample_key(row), row)
                if len(selected) >= sample_size:
                    return list(selected.values())

    remaining = [row for row in rows if _sample_key(row) not in selected]
    remaining = sorted(remaining, key=_row_sort_key)
    rng.shuffle(remaining)
    for row in remaining:
        selected.setdefault(_sample_key(row), row)
        if len(selected) >= sample_size:
            break
    return sorted(selected.values(), key=_row_sort_key)


def _sample_row(index: int, row: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "sample_id": f"vuln_sample_{index:05d}",
        "mapping_index": row.get("mapping_index") or "",
        "batch_id": row.get("batch_id") or "",
        "record_id": row.get("record_id") or "",
        "vendor": row.get("vendor") or "UNKNOWN",
        "product": row.get("product") or "",
        "model": row.get("model") or "",
        "firmware_version": row.get("firmware_version") or "",
        "canonical_component": row.get("canonical_component") or "",
        "canonical_id": row.get("canonical_id") or "",
        "version": row.get("version") or "",
        "purl": row.get("purl") or "",
        "cpe": row.get("cpe") or "",
        "vulnerability_id": row.get("vulnerability_id") or "",
        "mapping_status": row.get("mapping_status") or "",
        "match_method": row.get("match_method") or "",
        "confidence": row.get("confidence") or 0.0,
        "epss_score": row.get("epss_score") or "",
        "epss_percentile": row.get("epss_percentile") or "",
        "kev": row.get("kev") or False,
        "severity": row.get("severity") or "",
        "published_at": row.get("published_at") or "",
        "evidence_json": row.get("evidence_json") or "",
        "gold_vulnerability_id": "",
        "gold_affected": "",
        "gold_decision": "",
        "notes": "",
    }


def _load_jsonl(path: Path) -> List[Dict[str, Any]]:
    rows = []
    with path.open("r", encoding="utf-8") as handle:
        for line in handle:
            if line.strip():
                rows.append(json.loads(line))
    return rows


def _row_sort_key(row: Dict[str, Any]) -> tuple[str, str, str, int]:
    try:
        mapping_index = int(row.get("mapping_index") or 0)
    except (TypeError, ValueError):
        mapping_index = 0
    return (
        str(row.get("vendor") or ""),
        str(row.get("canonical_component") or ""),
        str(row.get("vulnerability_id") or ""),
        mapping_index,
    )


def _sample_key(row: Dict[str, Any]) -> str:
    return "|".join(
        str(row.get(key) or "")
        for key in ("mapping_index", "record_id", "canonical_id", "version", "vulnerability_id")
    )


def _counts(rows: Iterable[Dict[str, Any]], field: str) -> Dict[str, int]:
    counts: Dict[str, int] = {}
    for row in rows:
        value = str(row.get(field) or "UNKNOWN")
        counts[value] = counts.get(value, 0) + 1
    return dict(sorted(counts.items()))


def _markdown(summary: Dict[str, Any]) -> str:
    lines = [
        f"# {summary['name']}",
        "",
        f"- generated_at: `{summary['generated_at']}`",
        f"- mapping_run_dir: `{summary['mapping_run_dir']}`",
        f"- mapping_path: `{summary['mapping_path']}`",
        f"- input_rows: {summary['input_rows']}",
        f"- sample_rows: {summary['sample_rows']}",
        f"- status_counts: `{json.dumps(summary['status_counts'], sort_keys=True)}`",
        "",
        "Fill `gold_affected` and `gold_decision` before running",
        "`firmtrace vulnerability-eval` against the prediction sample.",
        "",
        "## Outputs",
        "",
    ]
    for key, value in summary["outputs"].items():
        lines.append(f"- {key}: `{value}`")
    lines.append("")
    return "\n".join(lines)
