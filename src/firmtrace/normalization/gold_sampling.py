"""Generate manual gold samples for normalization evaluation."""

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
    "normalization_index",
    "identification_index",
    "record_id",
    "vendor",
    "product",
    "model",
    "firmware_version",
    "raw_name",
    "raw_version",
    "predicted_canonical_component",
    "predicted_canonical_id",
    "predicted_purl",
    "predicted_cpe",
    "prediction_confidence",
    "match_type",
    "source_component_confidence",
    "gold_canonical_component",
    "gold_canonical_id",
    "decision",
    "notes",
]


def generate_normalization_gold_sample(
    *,
    normalized_run_dir: str,
    output_dir: str,
    name: str = "normalization_gold_sample",
    sample_size: int = 200,
    per_vendor: int = 10,
    per_component: int = 10,
    seed: int = 1337,
) -> Dict[str, Any]:
    """Generate a deterministic stratified manual-review sample."""

    if sample_size <= 0:
        raise ValueError("sample_size must be positive")
    if per_vendor < 0 or per_component < 0:
        raise ValueError("per_vendor and per_component must be non-negative")

    run_path = Path(normalized_run_dir)
    top1_path = run_path / "normalized_top1_components.jsonl"
    if not top1_path.exists():
        raise FileNotFoundError(f"missing normalized top1 rows: {top1_path}")

    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    outputs = {
        "summary_json": str(out / "normalization_gold_sample_summary.json"),
        "sample_jsonl": str(out / "normalization_gold_sample.jsonl"),
        "sample_csv": str(out / "normalization_gold_sample.csv"),
        "markdown": str(out / "normalization_gold_sample.md"),
    }

    rows = _load_jsonl(top1_path)
    rng = random.Random(seed)
    selected = _stratified_sample(
        rows,
        sample_size=sample_size,
        per_vendor=per_vendor,
        per_component=per_component,
        rng=rng,
    )
    sample_rows = [_sample_row(index, row) for index, row in enumerate(selected, start=1)]
    summary = {
        "name": name,
        "generated_at": utc_now_iso(),
        "normalized_run_dir": str(run_path),
        "top1_path": str(top1_path),
        "output_dir": str(out),
        "sampling": {
            "sample_size": sample_size,
            "per_vendor": per_vendor,
            "per_component": per_component,
            "seed": seed,
        },
        "input_rows": len(rows),
        "sample_rows": len(sample_rows),
        "vendor_counts": _counts(sample_rows, "vendor"),
        "component_counts": _counts(sample_rows, "raw_name"),
        "outputs": outputs,
    }

    write_json(Path(outputs["summary_json"]), summary)
    write_jsonl(Path(outputs["sample_jsonl"]), sample_rows)
    write_csv(Path(outputs["sample_csv"]), sample_rows, GOLD_SAMPLE_FIELDS)
    Path(outputs["markdown"]).write_text(_markdown(summary), encoding="utf-8")
    return summary


def _stratified_sample(
    rows: Sequence[Dict[str, Any]],
    *,
    sample_size: int,
    per_vendor: int,
    per_component: int,
    rng: random.Random,
) -> List[Dict[str, Any]]:
    selected: Dict[str, Dict[str, Any]] = {}
    for group_key, limit in (("vendor", per_vendor), ("raw_name", per_component)):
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
    sample_id = f"norm_sample_{index:05d}"
    return {
        "sample_id": sample_id,
        "normalization_index": row.get("normalization_index") or "",
        "identification_index": row.get("identification_index") or "",
        "record_id": row.get("record_id") or "",
        "vendor": row.get("vendor") or "UNKNOWN",
        "product": row.get("product") or "",
        "model": row.get("model") or "",
        "firmware_version": row.get("firmware_version") or "",
        "raw_name": row.get("raw_name") or "",
        "raw_version": row.get("raw_version") or "unknown",
        "predicted_canonical_component": row.get("canonical_component") or "",
        "predicted_canonical_id": row.get("canonical_id") or "",
        "predicted_purl": row.get("purl") or "",
        "predicted_cpe": row.get("cpe") or "",
        "prediction_confidence": row.get("confidence") or 0.0,
        "match_type": row.get("match_type") or "",
        "source_component_confidence": row.get("source_component_confidence") or 0.0,
        "gold_canonical_component": "",
        "gold_canonical_id": "",
        "decision": "",
        "notes": "",
    }


def _load_jsonl(path: Path) -> List[Dict[str, Any]]:
    rows = []
    with path.open("r", encoding="utf-8") as handle:
        for line in handle:
            if line.strip():
                rows.append(json.loads(line))
    return rows


def _row_sort_key(row: Dict[str, Any]) -> tuple[str, str, int]:
    try:
        index = int(row.get("normalization_index") or 0)
    except (TypeError, ValueError):
        index = 0
    return str(row.get("vendor") or ""), str(row.get("raw_name") or ""), index


def _sample_key(row: Dict[str, Any]) -> str:
    return str(row.get("normalization_index") or row.get("identification_index") or row.get("record_id") or id(row))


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
        f"- normalized_run_dir: `{summary['normalized_run_dir']}`",
        f"- input_rows: {summary['input_rows']}",
        f"- sample_rows: {summary['sample_rows']}",
        f"- sampling: `{json.dumps(summary['sampling'], sort_keys=True)}`",
        "",
        "Fill `gold_canonical_id` and `decision` before running",
        "`firmtrace normalization-eval` against this sample.",
        "",
        "## Outputs",
        "",
    ]
    for key, value in summary["outputs"].items():
        lines.append(f"- {key}: `{value}`")
    lines.append("")
    return "\n".join(lines)
