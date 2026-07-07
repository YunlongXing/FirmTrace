"""LLM-assisted normalization annotation for gold samples."""

from __future__ import annotations

import json
import os
from pathlib import Path
from time import sleep
from typing import Any, Dict, Iterable, List, Optional, Sequence

from firmtrace.collection.download_runs import write_csv, write_json, write_jsonl
from firmtrace.collection.records import utc_now_iso
from firmtrace.vulnerabilities.llm_annotation import _extract_output_text, _requests


ANNOTATION_FIELDS = [
    "sample_id",
    "normalization_index",
    "identification_index",
    "record_id",
    "vendor",
    "raw_name",
    "raw_version",
    "predicted_canonical_component",
    "predicted_canonical_id",
    "prediction_confidence",
    "match_type",
    "llm_provider",
    "llm_model",
    "llm_decision",
    "llm_gold_canonical_component",
    "llm_gold_canonical_id",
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
    "canonical_id",
    "confidence",
    "rank",
]

SYSTEM_PROMPT = """You are assisting FIRMTRACE component-normalization evaluation.
Act like a careful software supply-chain annotation reviewer. Use only the
supplied sample fields. Decide whether the predicted canonical component is the
correct normalization for the raw firmware component observation. Return strict
JSON."""

ANNOTATION_SCHEMA = {
    "type": "object",
    "additionalProperties": False,
    "properties": {
        "decision": {
            "type": "string",
            "enum": ["accept_normalization", "reject_normalization", "uncertain"],
        },
        "gold_canonical_component": {"type": "string"},
        "gold_canonical_id": {"type": "string"},
        "confidence": {"type": "number", "minimum": 0.0, "maximum": 1.0},
        "rationale": {"type": "string"},
        "evidence_assessment": {"type": "string"},
        "needs_followup": {"type": "boolean"},
    },
    "required": [
        "decision",
        "gold_canonical_component",
        "gold_canonical_id",
        "confidence",
        "rationale",
        "evidence_assessment",
        "needs_followup",
    ],
}


def run_normalization_llm_annotation(
    *,
    gold_sample_dir: str,
    output_dir: str,
    name: str = "normalization_llm_annotation",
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
    """Annotate a normalization gold sample with an LLM or deterministic provider."""

    if max_samples is not None and max_samples < 0:
        raise ValueError("max_samples must be non-negative")
    if request_delay_seconds < 0.0:
        raise ValueError("request_delay_seconds must be non-negative")
    if provider not in {"dry-run", "fixture", "heuristic", "openai"}:
        raise ValueError("provider must be one of: dry-run, fixture, heuristic, openai")

    sample_path = Path(sample_file) if sample_file else Path(gold_sample_dir) / "normalization_gold_sample.jsonl"
    if not sample_path.exists():
        raise FileNotFoundError(f"missing normalization gold sample: {sample_path}")

    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    outputs = {
        "summary_json": str(out / "normalization_llm_annotation_summary.json"),
        "annotations_jsonl": str(out / "normalization_llm_annotations.jsonl"),
        "annotations_csv": str(out / "normalization_llm_annotations.csv"),
        "prompts_jsonl": str(out / "normalization_llm_prompts.jsonl"),
        "eval_gold_jsonl": str(out / "normalization_llm_eval_gold.jsonl"),
        "eval_gold_csv": str(out / "normalization_llm_eval_gold.csv"),
        "eval_predictions_jsonl": str(out / "normalization_llm_eval_predictions_decided.jsonl"),
        "eval_predictions_csv": str(out / "normalization_llm_eval_predictions_decided.csv"),
        "markdown": str(out / "normalization_llm_annotation.md"),
    }

    all_rows = _load_jsonl(sample_path)
    rows = _select_rows(all_rows, sample_ids=set(sample_ids or []), max_samples=max_samples)
    fixture = _load_fixture(fixture_file) if fixture_file else {}
    client = _client_for_provider(provider=provider, model=model, api_key=api_key, timeout=timeout)
    annotations: List[Dict[str, Any]] = []
    prompts: List[Dict[str, Any]] = []

    started_at = utc_now_iso()
    with Path(outputs["prompts_jsonl"]).open("w", encoding="utf-8") as prompt_handle, Path(
        outputs["annotations_jsonl"]
    ).open("w", encoding="utf-8") as annotation_handle:
        for index, row in enumerate(rows):
            prompt_payload = _prompt_payload(row)
            prompt_row = {
                "sample_id": row.get("sample_id") or "",
                "prompt_json": json.dumps(prompt_payload, sort_keys=True),
            }
            prompts.append(prompt_row)
            prompt_handle.write(json.dumps(prompt_row, sort_keys=True) + "\n")
            prompt_handle.flush()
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
                annotation = _annotation_row(row, provider=provider, model=model or "", result=result, error="")
            except Exception as exc:  # pragma: no cover - live provider defensive path
                annotation = _annotation_row(
                    row,
                    provider=provider,
                    model=model or "",
                    result=_uncertain_result(f"{type(exc).__name__}:{exc}"),
                    error=f"{type(exc).__name__}:{exc}",
                )
            annotations.append(annotation)
            annotation_handle.write(json.dumps(annotation, sort_keys=True) + "\n")
            annotation_handle.flush()

    decided_annotations = [
        row for row in annotations if row.get("llm_decision") in {"accept_normalization", "reject_normalization"}
    ]
    accepted_annotations = [
        row for row in decided_annotations if row.get("llm_decision") == "accept_normalization"
    ]
    eval_gold = [_gold_row(row) for row in decided_annotations]
    eval_predictions = [_prediction_row(row) for row in decided_annotations]
    top1_acceptance = _safe_div(len(accepted_annotations), len(decided_annotations))
    finished_at = utc_now_iso()
    summary = {
        "name": name,
        "generated_at": finished_at,
        "started_at": started_at,
        "finished_at": finished_at,
        "gold_sample_dir": str(gold_sample_dir),
        "sample_path": str(sample_path),
        "output_dir": str(out),
        "provider": provider,
        "model": model or "",
        "filters": {
            "max_samples": max_samples,
            "sample_ids": list(sample_ids or []),
            "request_delay_seconds": request_delay_seconds,
        },
        "input_rows": len(all_rows),
        "selected_rows": len(rows),
        "prompt_rows": len(prompts),
        "annotation_rows": len(annotations),
        "decided_rows": len(decided_annotations),
        "accepted_rows": len(accepted_annotations),
        "rejected_rows": sum(1 for row in decided_annotations if row.get("llm_decision") == "reject_normalization"),
        "uncertain_rows": sum(1 for row in annotations if row.get("llm_decision") == "uncertain"),
        "error_rows": sum(1 for row in annotations if row.get("error")),
        "estimated_top1_acceptance": round(top1_acceptance, 4),
        "decision_counts": _counts(annotations, "llm_decision"),
        "vendor_counts": _counts(annotations, "vendor"),
        "component_counts": _counts(annotations, "predicted_canonical_component"),
        "outputs": outputs,
    }

    write_json(Path(outputs["summary_json"]), summary)
    write_jsonl(Path(outputs["annotations_jsonl"]), annotations)
    write_csv(Path(outputs["annotations_csv"]), annotations, ANNOTATION_FIELDS)
    write_jsonl(Path(outputs["prompts_jsonl"]), prompts)
    write_jsonl(Path(outputs["eval_gold_jsonl"]), eval_gold)
    write_csv(Path(outputs["eval_gold_csv"]), eval_gold, ["sample_id", "canonical_id"])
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
        return _validate_result(fixture[sample_id], row=row)
    if provider == "heuristic":
        return _heuristic_result(row)
    if provider == "openai":
        return _validate_result(client.annotate(prompt_payload), row=row)
    raise ValueError(f"unsupported provider for annotation: {provider}")


def _prompt_payload(row: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "task": "Decide whether the predicted canonical component is the correct normalization.",
        "allowed_outputs": {
            "decision": ["accept_normalization", "reject_normalization", "uncertain"],
        },
        "sample": {
            "sample_id": row.get("sample_id") or "",
            "vendor": row.get("vendor") or "",
            "product": row.get("product") or "",
            "model": row.get("model") or "",
            "firmware_version": row.get("firmware_version") or "",
            "raw_name": row.get("raw_name") or "",
            "raw_version": row.get("raw_version") or "",
            "predicted_canonical_component": row.get("predicted_canonical_component") or "",
            "predicted_canonical_id": row.get("predicted_canonical_id") or "",
            "predicted_purl": row.get("predicted_purl") or "",
            "predicted_cpe": row.get("predicted_cpe") or "",
            "prediction_confidence": row.get("prediction_confidence") or "",
            "match_type": row.get("match_type") or "",
            "source_component_confidence": row.get("source_component_confidence") or "",
        },
        "review_guidance": [
            "Accept exact library/package aliases such as libssl/libcrypto -> OpenSSL and zlib1g -> zlib.",
            "Reject when the raw name clearly names a different component than the prediction.",
            "Use uncertain when the sample lacks enough evidence to distinguish a vendor-private component or ambiguous alias.",
            "When rejecting and the correct canonical ID is clear, provide it; otherwise use component:unknown.",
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
        "normalization_index": row.get("normalization_index") or "",
        "identification_index": row.get("identification_index") or "",
        "record_id": row.get("record_id") or "",
        "vendor": row.get("vendor") or "UNKNOWN",
        "raw_name": row.get("raw_name") or "",
        "raw_version": row.get("raw_version") or "unknown",
        "predicted_canonical_component": row.get("predicted_canonical_component") or "",
        "predicted_canonical_id": row.get("predicted_canonical_id") or "",
        "prediction_confidence": row.get("prediction_confidence") or 0.0,
        "match_type": row.get("match_type") or "",
        "llm_provider": provider,
        "llm_model": model,
        "llm_decision": result["decision"],
        "llm_gold_canonical_component": result["gold_canonical_component"],
        "llm_gold_canonical_id": result["gold_canonical_id"],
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
        "canonical_id": row["predicted_canonical_id"],
        "confidence": row["prediction_confidence"],
        "rank": 1,
    }


def _gold_row(row: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "sample_id": row["sample_id"],
        "canonical_id": row["llm_gold_canonical_id"] or "component:unknown",
    }


def _heuristic_result(row: Dict[str, Any]) -> Dict[str, Any]:
    match_type = str(row.get("match_type") or "")
    predicted_id = str(row.get("predicted_canonical_id") or "")
    predicted_component = str(row.get("predicted_canonical_component") or "")
    raw_name = str(row.get("raw_name") or "")
    if predicted_id.startswith("component:unknown:") or match_type == "unknown":
        return {
            "decision": "uncertain",
            "gold_canonical_component": "",
            "gold_canonical_id": "component:unknown",
            "confidence": 0.45,
            "rationale": "Unknown or unmatched components require manual source review.",
            "evidence_assessment": raw_name,
            "needs_followup": True,
        }
    if match_type == "exact_alias":
        return {
            "decision": "accept_normalization",
            "gold_canonical_component": predicted_component,
            "gold_canonical_id": predicted_id,
            "confidence": 0.9,
            "rationale": "Exact alias match supports the predicted canonical component.",
            "evidence_assessment": raw_name,
            "needs_followup": False,
        }
    return {
        "decision": "uncertain",
        "gold_canonical_component": predicted_component,
        "gold_canonical_id": predicted_id or "component:unknown",
        "confidence": 0.55,
        "rationale": "Fuzzy or ambiguous match should be reviewed before gold use.",
        "evidence_assessment": f"{raw_name} -> {predicted_component}",
        "needs_followup": True,
    }


def _uncertain_result(message: str) -> Dict[str, Any]:
    return {
        "decision": "uncertain",
        "gold_canonical_component": "",
        "gold_canonical_id": "component:unknown",
        "confidence": 0.0,
        "rationale": message[:500],
        "evidence_assessment": "Annotation failed or could not be completed.",
        "needs_followup": True,
    }


def _validate_result(result: Dict[str, Any], *, row: Dict[str, Any]) -> Dict[str, Any]:
    decision = str(result.get("decision") or "uncertain")
    if decision not in {"accept_normalization", "reject_normalization", "uncertain"}:
        decision = "uncertain"
    try:
        confidence = float(result.get("confidence") or 0.0)
    except (TypeError, ValueError):
        confidence = 0.0

    gold_component = str(result.get("gold_canonical_component") or "")
    gold_id = str(result.get("gold_canonical_id") or "")
    if decision == "accept_normalization":
        gold_component = gold_component or str(row.get("predicted_canonical_component") or "")
        gold_id = gold_id or str(row.get("predicted_canonical_id") or "")
    if not gold_id:
        gold_id = "component:unknown"
    return {
        "decision": decision,
        "gold_canonical_component": gold_component,
        "gold_canonical_id": gold_id,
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


def _safe_div(numerator: int, denominator: int) -> float:
    return numerator / denominator if denominator else 0.0


def _markdown(summary: Dict[str, Any]) -> str:
    lines = [
        f"# {summary['name']}",
        "",
        f"- generated_at: `{summary['generated_at']}`",
        f"- provider: `{summary['provider']}`",
        f"- model: `{summary['model']}`",
        f"- sample_path: `{summary['sample_path']}`",
        f"- selected_rows: {summary['selected_rows']}",
        f"- annotation_rows: {summary['annotation_rows']}",
        f"- decided_rows: {summary['decided_rows']}",
        f"- accepted_rows: {summary['accepted_rows']}",
        f"- rejected_rows: {summary['rejected_rows']}",
        f"- estimated_top1_acceptance: {summary['estimated_top1_acceptance']}",
        f"- error_rows: {summary['error_rows']}",
        f"- decision_counts: `{json.dumps(summary['decision_counts'], sort_keys=True)}`",
        "",
        "This is LLM-assisted annotation, not a human gold label set.",
        "Rows with `llm_decision=uncertain` are excluded from the decided",
        "prediction/gold files used by `firmtrace normalization-eval`.",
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
                    "name": "normalization_annotation",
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
