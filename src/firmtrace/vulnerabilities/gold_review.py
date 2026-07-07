"""Create reviewer-friendly packets for vulnerability gold annotation."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

from firmtrace.collection.download_runs import write_csv, write_json, write_jsonl
from firmtrace.collection.records import utc_now_iso


REVIEW_PACKET_FIELDS = [
    "sample_id",
    "review_priority",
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
    "severity",
    "kev",
    "epss_score",
    "epss_percentile",
    "published_at",
    "evidence_sources",
    "evidence_methods",
    "evidence_statuses",
    "source_urls",
    "affected_ranges",
    "osv_ids",
    "evidence_summary",
    "review_gold_affected",
    "review_gold_decision",
    "review_notes",
]


def generate_vulnerability_review_packet(
    *,
    gold_sample_dir: str,
    output_dir: str,
    name: str = "vulnerability_review_packet",
    sample_file: Optional[str] = None,
) -> Dict[str, Any]:
    """Generate a compact manual-review packet from a gold sample."""

    sample_path = Path(sample_file) if sample_file else Path(gold_sample_dir) / "vulnerability_gold_sample.jsonl"
    if not sample_path.exists():
        raise FileNotFoundError(f"missing vulnerability gold sample: {sample_path}")

    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    outputs = {
        "summary_json": str(out / "vulnerability_review_packet_summary.json"),
        "packet_jsonl": str(out / "vulnerability_review_packet.jsonl"),
        "packet_csv": str(out / "vulnerability_review_packet.csv"),
        "markdown": str(out / "vulnerability_review_packet.md"),
    }

    sample_rows = _load_jsonl(sample_path)
    packet_rows = [_packet_row(row) for row in sample_rows]
    summary = {
        "name": name,
        "generated_at": utc_now_iso(),
        "gold_sample_dir": str(gold_sample_dir),
        "sample_path": str(sample_path),
        "output_dir": str(out),
        "sample_rows": len(sample_rows),
        "packet_rows": len(packet_rows),
        "priority_counts": _counts(packet_rows, "review_priority"),
        "status_counts": _counts(packet_rows, "mapping_status"),
        "vendor_counts": _counts(packet_rows, "vendor"),
        "component_counts": _counts(packet_rows, "canonical_component"),
        "outputs": outputs,
    }

    write_json(Path(outputs["summary_json"]), summary)
    write_jsonl(Path(outputs["packet_jsonl"]), packet_rows)
    write_csv(Path(outputs["packet_csv"]), packet_rows, REVIEW_PACKET_FIELDS)
    Path(outputs["markdown"]).write_text(_markdown(summary), encoding="utf-8")
    return summary


def _packet_row(row: Dict[str, Any]) -> Dict[str, Any]:
    evidence = _parse_evidence(row.get("evidence_json"))
    return {
        "sample_id": row.get("sample_id") or "",
        "review_priority": _review_priority(row),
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
        "severity": row.get("severity") or "",
        "kev": row.get("kev") or False,
        "epss_score": row.get("epss_score") or "",
        "epss_percentile": row.get("epss_percentile") or "",
        "published_at": row.get("published_at") or "",
        "evidence_sources": _join_unique(item.get("source") for item in evidence),
        "evidence_methods": _join_unique(item.get("match_method") for item in evidence),
        "evidence_statuses": _join_unique(item.get("status") for item in evidence),
        "source_urls": _join_unique(item.get("source_url") for item in evidence),
        "affected_ranges": _join_unique(item.get("affected_range") for item in evidence),
        "osv_ids": _join_unique(_osv_id(item) for item in evidence),
        "evidence_summary": _evidence_summary(evidence),
        "review_gold_affected": "",
        "review_gold_decision": "",
        "review_notes": "",
    }


def _parse_evidence(value: Any) -> List[Dict[str, Any]]:
    if not value:
        return []
    if isinstance(value, list):
        return [item for item in value if isinstance(item, dict)]
    try:
        parsed = json.loads(str(value))
    except json.JSONDecodeError:
        return [{"source": "PARSE_ERROR", "match_method": "invalid_evidence_json", "status": "UNKNOWN"}]
    if isinstance(parsed, list):
        return [item for item in parsed if isinstance(item, dict)]
    return []


def _review_priority(row: Dict[str, Any]) -> str:
    status = str(row.get("mapping_status") or "")
    severity = str(row.get("severity") or "").upper()
    try:
        confidence = float(row.get("confidence") or 0.0)
    except (TypeError, ValueError):
        confidence = 0.0
    if status == "POTENTIAL":
        return "P0_POTENTIAL"
    if confidence < 0.75:
        return "P1_LOW_CONFIDENCE"
    if severity in {"CRITICAL", "HIGH"} or str(row.get("kev")).casefold() == "true":
        return "P2_HIGH_IMPACT"
    return "P3_STANDARD"


def _join_unique(values: Iterable[Any]) -> str:
    output = []
    seen = set()
    for value in values:
        if value in (None, ""):
            continue
        text = str(value)
        if text in seen:
            continue
        seen.add(text)
        output.append(text)
    return " | ".join(output)


def _osv_id(evidence: Dict[str, Any]) -> str:
    metadata = evidence.get("metadata") if isinstance(evidence.get("metadata"), dict) else {}
    return str(metadata.get("osv_id") or "") if evidence.get("source") == "OSV" else ""


def _evidence_summary(evidence: List[Dict[str, Any]]) -> str:
    snippets = []
    for item in evidence:
        source = item.get("source") or "UNKNOWN"
        method = item.get("match_method") or ""
        status = item.get("status") or ""
        affected_range = item.get("affected_range") or ""
        package_name = item.get("package_name") or ""
        version = item.get("version") or ""
        bits = [str(source)]
        if method:
            bits.append(str(method))
        if status:
            bits.append(str(status))
        if package_name or version:
            bits.append(f"{package_name}@{version}".strip("@"))
        if affected_range:
            bits.append(str(affected_range))
        snippets.append(":".join(bits))
    return " || ".join(snippets)


def _load_jsonl(path: Path) -> List[Dict[str, Any]]:
    rows = []
    with path.open("r", encoding="utf-8") as handle:
        for line in handle:
            if line.strip():
                rows.append(json.loads(line))
    return rows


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
        f"- sample_path: `{summary['sample_path']}`",
        f"- packet_rows: {summary['packet_rows']}",
        f"- priority_counts: `{json.dumps(summary['priority_counts'], sort_keys=True)}`",
        f"- status_counts: `{json.dumps(summary['status_counts'], sort_keys=True)}`",
        "",
        "Reviewers should fill `review_gold_affected`, `review_gold_decision`,",
        "and `review_notes`. Suggested `review_gold_affected` values are",
        "`true`, `false`, and `uncertain`.",
        "",
        "## Outputs",
        "",
    ]
    for key, value in summary["outputs"].items():
        lines.append(f"- {key}: `{value}`")
    lines.append("")
    return "\n".join(lines)
