"""LLM-assisted vulnerability annotation for review packets."""

from __future__ import annotations

import json
import os
from pathlib import Path
from time import sleep
from typing import Any, Dict, Iterable, List, Optional, Sequence

from firmtrace.collection.download_runs import write_csv, write_json, write_jsonl
from firmtrace.collection.records import utc_now_iso


ANNOTATION_FIELDS = [
    "sample_id",
    "record_id",
    "vendor",
    "canonical_component",
    "version",
    "vulnerability_id",
    "mapping_status",
    "match_method",
    "mapping_confidence",
    "llm_provider",
    "llm_model",
    "llm_gold_affected",
    "llm_gold_decision",
    "llm_confidence",
    "llm_rationale",
    "llm_evidence_assessment",
    "llm_needs_followup",
    "annotated_at",
    "error",
]

PROMPT_FIELDS = [
    "sample_id",
    "prompt_json",
]

EVAL_ROW_FIELDS = [
    "sample_id",
    "vulnerability_id",
    "mapping_status",
    "confidence",
]


SYSTEM_PROMPT = """You are assisting FIRMTRACE vulnerability mapping evaluation.
Act like a careful security annotation reviewer. Use only the supplied packet
fields and evidence summary. Do not invent missing advisory facts. Decide
whether the firmware component version should be treated as affected by the CVE.
Return strict JSON with affected=true, false, or uncertain."""


ANNOTATION_SCHEMA = {
    "type": "object",
    "additionalProperties": False,
    "properties": {
        "affected": {"type": "string", "enum": ["true", "false", "uncertain"]},
        "decision": {"type": "string", "enum": ["accept_mapping", "reject_mapping", "uncertain"]},
        "confidence": {"type": "number", "minimum": 0.0, "maximum": 1.0},
        "rationale": {"type": "string"},
        "evidence_assessment": {"type": "string"},
        "needs_followup": {"type": "boolean"},
    },
    "required": [
        "affected",
        "decision",
        "confidence",
        "rationale",
        "evidence_assessment",
        "needs_followup",
    ],
}


def run_vulnerability_llm_annotation(
    *,
    review_packet_dir: str,
    output_dir: str,
    name: str = "vulnerability_llm_annotation",
    provider: str = "dry-run",
    model: Optional[str] = None,
    api_key: Optional[str] = None,
    fixture_file: Optional[str] = None,
    sample_file: Optional[str] = None,
    max_samples: Optional[int] = None,
    sample_ids: Optional[Sequence[str]] = None,
    request_delay_seconds: float = 0.0,
    timeout: float = 60.0,
) -> Dict[str, Any]:
    """Annotate a vulnerability review packet with an LLM or fixture provider."""

    if max_samples is not None and max_samples < 0:
        raise ValueError("max_samples must be non-negative")
    if request_delay_seconds < 0.0:
        raise ValueError("request_delay_seconds must be non-negative")
    if provider not in {"dry-run", "fixture", "heuristic", "openai"}:
        raise ValueError("provider must be one of: dry-run, fixture, heuristic, openai")

    packet_path = Path(sample_file) if sample_file else Path(review_packet_dir) / "vulnerability_review_packet.jsonl"
    if not packet_path.exists():
        raise FileNotFoundError(f"missing vulnerability review packet: {packet_path}")

    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    outputs = {
        "summary_json": str(out / "vulnerability_llm_annotation_summary.json"),
        "annotations_jsonl": str(out / "vulnerability_llm_annotations.jsonl"),
        "annotations_csv": str(out / "vulnerability_llm_annotations.csv"),
        "prompts_jsonl": str(out / "vulnerability_llm_prompts.jsonl"),
        "eval_gold_jsonl": str(out / "vulnerability_llm_eval_gold.jsonl"),
        "eval_gold_csv": str(out / "vulnerability_llm_eval_gold.csv"),
        "eval_predictions_jsonl": str(out / "vulnerability_llm_eval_predictions_decided.jsonl"),
        "eval_predictions_csv": str(out / "vulnerability_llm_eval_predictions_decided.csv"),
        "markdown": str(out / "vulnerability_llm_annotation.md"),
    }

    rows = _select_rows(_load_jsonl(packet_path), sample_ids=set(sample_ids or []), max_samples=max_samples)
    fixture = _load_fixture(fixture_file) if fixture_file else {}
    annotations: List[Dict[str, Any]] = []
    prompts: List[Dict[str, Any]] = []
    client = _client_for_provider(provider=provider, model=model, api_key=api_key, timeout=timeout)

    started_at = utc_now_iso()
    for index, row in enumerate(rows):
        prompt_payload = _prompt_payload(row)
        prompts.append({"sample_id": row.get("sample_id") or "", "prompt_json": json.dumps(prompt_payload, sort_keys=True)})
        if provider == "dry-run":
            continue
        if index > 0 and request_delay_seconds:
            sleep(request_delay_seconds)
        try:
            result = _annotate_row(
                row=row,
                provider=provider,
                client=client,
                fixture=fixture,
                prompt_payload=prompt_payload,
            )
            annotations.append(_annotation_row(row, provider=provider, model=model or "", result=result, error=""))
        except Exception as exc:  # pragma: no cover - live provider defensive path
            annotations.append(
                _annotation_row(
                    row,
                    provider=provider,
                    model=model or "",
                    result=_uncertain_result(str(exc)),
                    error=f"{type(exc).__name__}:{exc}",
                )
            )

    decided_annotations = [
        row for row in annotations if row.get("llm_gold_affected") in {"true", "false"}
    ]
    eval_predictions = [_prediction_row(row) for row in decided_annotations]
    eval_gold = [
        _gold_row(row)
        for row in decided_annotations
        if row.get("llm_gold_affected") == "true"
    ]
    finished_at = utc_now_iso()
    summary = {
        "name": name,
        "generated_at": finished_at,
        "started_at": started_at,
        "finished_at": finished_at,
        "review_packet_dir": str(review_packet_dir),
        "packet_path": str(packet_path),
        "output_dir": str(out),
        "provider": provider,
        "model": model or "",
        "filters": {
            "max_samples": max_samples,
            "sample_ids": list(sample_ids or []),
            "request_delay_seconds": request_delay_seconds,
        },
        "input_rows": len(_load_jsonl(packet_path)),
        "selected_rows": len(rows),
        "prompt_rows": len(prompts),
        "annotation_rows": len(annotations),
        "decided_rows": len(decided_annotations),
        "eval_gold_rows": len(eval_gold),
        "error_rows": sum(1 for row in annotations if row.get("error")),
        "affected_counts": _counts(annotations, "llm_gold_affected"),
        "decision_counts": _counts(annotations, "llm_gold_decision"),
        "vendor_counts": _counts(annotations, "vendor"),
        "component_counts": _counts(annotations, "canonical_component"),
        "outputs": outputs,
    }

    write_json(Path(outputs["summary_json"]), summary)
    write_jsonl(Path(outputs["annotations_jsonl"]), annotations)
    write_csv(Path(outputs["annotations_csv"]), annotations, ANNOTATION_FIELDS)
    write_jsonl(Path(outputs["prompts_jsonl"]), prompts)
    write_jsonl(Path(outputs["eval_gold_jsonl"]), eval_gold)
    write_csv(Path(outputs["eval_gold_csv"]), eval_gold, ["sample_id", "vulnerability_id"])
    write_jsonl(Path(outputs["eval_predictions_jsonl"]), eval_predictions)
    write_csv(Path(outputs["eval_predictions_csv"]), eval_predictions, EVAL_ROW_FIELDS)
    Path(outputs["markdown"]).write_text(_markdown(summary), encoding="utf-8")
    return summary


def _select_rows(
    rows: Sequence[Dict[str, Any]],
    *,
    sample_ids: set[str],
    max_samples: Optional[int],
) -> List[Dict[str, Any]]:
    selected = [
        row for row in rows if not sample_ids or str(row.get("sample_id") or "") in sample_ids
    ]
    return selected[:max_samples] if max_samples is not None else selected


def _client_for_provider(*, provider: str, model: Optional[str], api_key: Optional[str], timeout: float) -> Any:
    if provider != "openai":
        return None
    resolved_key = api_key or os.environ.get("OPENAI_API_KEY")
    resolved_model = model or os.environ.get("OPENAI_MODEL")
    if not resolved_key:
        raise ValueError("OPENAI_API_KEY is required for provider=openai")
    if not resolved_model:
        raise ValueError("model or OPENAI_MODEL is required for provider=openai")
    return OpenAIResponsesClient(api_key=resolved_key, model=resolved_model, timeout=timeout)


def _annotate_row(
    *,
    row: Dict[str, Any],
    provider: str,
    client: Any,
    fixture: Dict[str, Dict[str, Any]],
    prompt_payload: Dict[str, Any],
) -> Dict[str, Any]:
    if provider == "fixture":
        sample_id = str(row.get("sample_id") or "")
        if sample_id not in fixture:
            raise KeyError(f"missing fixture annotation for {sample_id}")
        return _validate_result(fixture[sample_id])
    if provider == "heuristic":
        return _heuristic_result(row)
    if provider == "openai":
        return _validate_result(client.annotate(prompt_payload))
    raise ValueError(f"unsupported provider for annotation: {provider}")


def _prompt_payload(row: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "task": "Decide whether this firmware component version should be considered affected by this vulnerability.",
        "allowed_outputs": {
            "affected": ["true", "false", "uncertain"],
            "decision": ["accept_mapping", "reject_mapping", "uncertain"],
        },
        "review_packet": {
            "sample_id": row.get("sample_id") or "",
            "vendor": row.get("vendor") or "",
            "product": row.get("product") or "",
            "model": row.get("model") or "",
            "device_firmware_version": row.get("firmware_version") or "",
            "component": row.get("canonical_component") or "",
            "component_version": row.get("version") or "",
            "purl": row.get("purl") or "",
            "cpe": row.get("cpe") or "",
            "vulnerability_id": row.get("vulnerability_id") or "",
            "mapping_status": row.get("mapping_status") or "",
            "match_method": row.get("match_method") or "",
            "mapping_confidence": row.get("confidence") or "",
            "severity": row.get("severity") or "",
            "kev": row.get("kev") or "",
            "epss_score": row.get("epss_score") or "",
            "epss_percentile": row.get("epss_percentile") or "",
            "published_at": row.get("published_at") or "",
            "evidence_sources": row.get("evidence_sources") or "",
            "evidence_methods": row.get("evidence_methods") or "",
            "evidence_statuses": row.get("evidence_statuses") or "",
            "affected_ranges": row.get("affected_ranges") or "",
            "osv_ids": row.get("osv_ids") or "",
            "source_urls": row.get("source_urls") or "",
            "evidence_summary": row.get("evidence_summary") or "",
        },
        "review_guidance": [
            "Use component_version, not device_firmware_version, when comparing against CVE affected version ranges.",
            "device_firmware_version is only product-release context and is not the software component version.",
            "Do not reject a mapping merely because device_firmware_version differs from component_version.",
            "Exact CPE, OSV version, or NVD range matches usually support affected=true.",
            "Unresolved CPE query potential matches should be uncertain unless the evidence clearly supports affectedness.",
            "Treat package suffixes such as -3.2 as the same upstream component version unless the packet explicitly states a backported fix.",
            "Reject only when supplied evidence clearly contradicts the component/version/CVE mapping.",
            "Do not use outside facts not present in the packet.",
        ],
    }


def _annotation_row(
    row: Dict[str, Any],
    *,
    provider: str,
    model: str,
    result: Dict[str, Any],
    error: str,
) -> Dict[str, Any]:
    return {
        "sample_id": row.get("sample_id") or "",
        "record_id": row.get("record_id") or "",
        "vendor": row.get("vendor") or "UNKNOWN",
        "canonical_component": row.get("canonical_component") or "",
        "version": row.get("version") or "",
        "vulnerability_id": row.get("vulnerability_id") or "",
        "mapping_status": row.get("mapping_status") or "",
        "match_method": row.get("match_method") or "",
        "mapping_confidence": row.get("confidence") or 0.0,
        "llm_provider": provider,
        "llm_model": model,
        "llm_gold_affected": result["affected"],
        "llm_gold_decision": result["decision"],
        "llm_confidence": result["confidence"],
        "llm_rationale": result["rationale"],
        "llm_evidence_assessment": result["evidence_assessment"],
        "llm_needs_followup": bool(result["needs_followup"]),
        "annotated_at": utc_now_iso(),
        "error": error,
    }


def _prediction_row(row: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "sample_id": row["sample_id"],
        "vulnerability_id": row["vulnerability_id"],
        "mapping_status": row["mapping_status"],
        "confidence": row["mapping_confidence"],
    }


def _gold_row(row: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "sample_id": row["sample_id"],
        "vulnerability_id": row["vulnerability_id"],
    }


def _heuristic_result(row: Dict[str, Any]) -> Dict[str, Any]:
    if row.get("mapping_status") == "POTENTIAL":
        return {
            "affected": "uncertain",
            "decision": "uncertain",
            "confidence": 0.45,
            "rationale": "Potential mapping requires advisory-level review.",
            "evidence_assessment": "Evidence did not provide a confirmed exact or range match.",
            "needs_followup": True,
        }
    return {
        "affected": "true",
        "decision": "accept_mapping",
        "confidence": 0.85,
        "rationale": "Confirmed mapping status and version-aware evidence support affectedness.",
        "evidence_assessment": str(row.get("evidence_methods") or row.get("match_method") or ""),
        "needs_followup": False,
    }


def _uncertain_result(message: str) -> Dict[str, Any]:
    return {
        "affected": "uncertain",
        "decision": "uncertain",
        "confidence": 0.0,
        "rationale": message[:500],
        "evidence_assessment": "Annotation failed or could not be completed.",
        "needs_followup": True,
    }


def _validate_result(result: Dict[str, Any]) -> Dict[str, Any]:
    affected = str(result.get("affected") or "uncertain")
    decision = str(result.get("decision") or "uncertain")
    if affected not in {"true", "false", "uncertain"}:
        affected = "uncertain"
    if decision not in {"accept_mapping", "reject_mapping", "uncertain"}:
        decision = "uncertain"
    try:
        confidence = float(result.get("confidence") or 0.0)
    except (TypeError, ValueError):
        confidence = 0.0
    return {
        "affected": affected,
        "decision": decision,
        "confidence": max(0.0, min(1.0, confidence)),
        "rationale": str(result.get("rationale") or ""),
        "evidence_assessment": str(result.get("evidence_assessment") or ""),
        "needs_followup": bool(result.get("needs_followup")),
    }


def _load_fixture(path: Optional[str]) -> Dict[str, Dict[str, Any]]:
    if not path:
        return {}
    rows = _load_jsonl(Path(path))
    return {str(row["sample_id"]): row for row in rows}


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
        f"- provider: `{summary['provider']}`",
        f"- model: `{summary['model']}`",
        f"- packet_path: `{summary['packet_path']}`",
        f"- selected_rows: {summary['selected_rows']}",
        f"- annotation_rows: {summary['annotation_rows']}",
        f"- decided_rows: {summary['decided_rows']}",
        f"- eval_gold_rows: {summary['eval_gold_rows']}",
        f"- error_rows: {summary['error_rows']}",
        f"- affected_counts: `{json.dumps(summary['affected_counts'], sort_keys=True)}`",
        "",
        "This is LLM-assisted annotation, not a human gold label set.",
        "Rows with `llm_gold_affected=uncertain` are excluded from the decided",
        "prediction/gold files used by `firmtrace vulnerability-eval`.",
        "",
        "## Outputs",
        "",
    ]
    for key, value in summary["outputs"].items():
        lines.append(f"- {key}: `{value}`")
    lines.append("")
    return "\n".join(lines)


class OpenAIResponsesClient:
    """Minimal Responses API client using structured JSON outputs."""

    endpoint = "https://api.openai.com/v1/responses"

    def __init__(self, *, api_key: str, model: str, timeout: float = 60.0) -> None:
        self.api_key = api_key
        self.model = model
        self.timeout = timeout

    def annotate(self, prompt_payload: Dict[str, Any]) -> Dict[str, Any]:
        payload = {
            "model": self.model,
            "max_output_tokens": 300,
            "input": [
                {
                    "role": "system",
                    "content": [{"type": "input_text", "text": SYSTEM_PROMPT}],
                },
                {
                    "role": "user",
                    "content": [
                        {
                            "type": "input_text",
                            "text": json.dumps(prompt_payload, sort_keys=True),
                        }
                    ],
                },
            ],
            "text": {
                "format": {
                    "type": "json_schema",
                    "name": "vulnerability_annotation",
                    "strict": True,
                    "schema": ANNOTATION_SCHEMA,
                }
            },
        }
        response = _requests().post(
            self.endpoint,
            headers={
                "Authorization": f"Bearer {self.api_key}",
                "Content-Type": "application/json",
            },
            json=payload,
            timeout=self.timeout,
        )
        response.raise_for_status()
        return json.loads(_extract_output_text(response.json()))


def _extract_output_text(payload: Dict[str, Any]) -> str:
    if payload.get("output_text"):
        return str(payload["output_text"])
    for item in payload.get("output", []):
        for content in item.get("content", []):
            if content.get("type") in {"output_text", "text"} and content.get("text"):
                return str(content["text"])
    raise ValueError("OpenAI response did not include output text")


def _requests():
    import requests

    return requests
