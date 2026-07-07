"""LLM-assisted component identification evaluation."""

from __future__ import annotations

import argparse
import csv
import json
import os
import random
import sys
from pathlib import Path
from time import sleep
from typing import Any, Dict, Iterable, List, Optional, Sequence

from firmtrace.collection.download_runs import write_csv, write_json, write_jsonl
from firmtrace.collection.records import utc_now_iso
from firmtrace.vulnerabilities.llm_annotation import _extract_output_text, _requests


ANNOTATION_FIELDS = [
    "sample_id",
    "identification_id",
    "record_id",
    "vendor",
    "product",
    "component_name",
    "version",
    "confidence",
    "evidence_types",
    "llm_provider",
    "llm_model",
    "llm_decision",
    "llm_component_supported",
    "llm_version_supported",
    "llm_confidence",
    "llm_rationale",
    "llm_corrected_component",
    "llm_corrected_version",
    "annotated_at",
    "error",
]


ANNOTATION_SCHEMA = {
    "type": "object",
    "additionalProperties": False,
    "properties": {
        "decision": {"type": "string", "enum": ["accept", "reject", "uncertain"]},
        "component_supported": {"type": "boolean"},
        "version_supported": {"type": "boolean"},
        "confidence": {"type": "number", "minimum": 0.0, "maximum": 1.0},
        "rationale": {"type": "string"},
        "corrected_component": {"type": ["string", "null"]},
        "corrected_version": {"type": ["string", "null"]},
    },
    "required": [
        "decision",
        "component_supported",
        "version_supported",
        "confidence",
        "rationale",
        "corrected_component",
        "corrected_version",
    ],
}


SYSTEM_PROMPT = """You are assisting FIRMTRACE component identification evaluation.
Act like a careful firmware analysis reviewer. Use only the supplied evidence.
Decide whether the extracted evidence supports the proposed component name and
version. Treat version='unknown' as supported only when the evidence supports
the component but does not provide a reliable version. Return strict JSON."""


def sample_component_identifications(
    *,
    identifications_csv: str,
    output_dir: str,
    sample_size: int = 120,
    per_vendor: int = 35,
    per_component: int = 20,
    seed: int = 20260607,
) -> Dict[str, Any]:
    if sample_size < 0:
        raise ValueError("sample_size must be non-negative")
    if per_vendor < 0 or per_component < 0:
        raise ValueError("per-vendor and per-component limits must be non-negative")
    source = Path(identifications_csv)
    if not source.exists():
        raise FileNotFoundError(f"missing component identifications CSV: {source}")

    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    rows = _read_identification_csv(source)
    selected = _balanced_sample(
        rows,
        sample_size=sample_size,
        per_vendor=per_vendor,
        per_component=per_component,
        seed=seed,
    )
    samples = [_sample_row(row, index) for index, row in enumerate(selected, start=1)]

    outputs = {
        "sample_jsonl": str(out / "component_identification_llm_sample.jsonl"),
        "sample_csv": str(out / "component_identification_llm_sample.csv"),
        "summary_json": str(out / "component_identification_llm_sample_summary.json"),
    }
    summary = {
        "generated_at": utc_now_iso(),
        "identifications_csv": str(source),
        "output_dir": str(out),
        "source_rows": len(rows),
        "sample_size": len(samples),
        "filters": {
            "requested_sample_size": sample_size,
            "per_vendor": per_vendor,
            "per_component": per_component,
            "seed": seed,
        },
        "vendor_counts": _counts(samples, "vendor"),
        "component_counts": _counts(samples, "component_name"),
        "outputs": outputs,
    }
    write_jsonl(Path(outputs["sample_jsonl"]), samples)
    sample_csv_fields = [
        "sample_id",
        "identification_id",
        "record_id",
        "vendor",
        "product",
        "filesystem_type",
        "component_name",
        "version",
        "confidence",
        "evidence_types",
        "evidence_count",
    ]
    write_csv(
        Path(outputs["sample_csv"]),
        [{field: row.get(field, "") for field in sample_csv_fields} for row in samples],
        sample_csv_fields,
    )
    write_json(Path(outputs["summary_json"]), summary)
    return summary


def run_component_identification_annotation(
    *,
    sample_file: str,
    output_dir: str,
    provider: str = "dry-run",
    model: Optional[str] = None,
    api_key: Optional[str] = None,
    max_samples: Optional[int] = None,
    request_delay_seconds: float = 0.0,
    timeout: float = 60.0,
) -> Dict[str, Any]:
    if provider not in {"dry-run", "heuristic", "openai"}:
        raise ValueError("provider must be one of: dry-run, heuristic, openai")
    if max_samples is not None and max_samples < 0:
        raise ValueError("max_samples must be non-negative")
    if request_delay_seconds < 0:
        raise ValueError("request_delay_seconds must be non-negative")
    path = Path(sample_file)
    if not path.exists():
        raise FileNotFoundError(f"missing component identification sample: {path}")

    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    rows = _load_jsonl(path)
    selected = rows[:max_samples] if max_samples is not None else rows
    outputs = {
        "annotations_jsonl": str(out / "component_identification_llm_annotations.jsonl"),
        "annotations_csv": str(out / "component_identification_llm_annotations.csv"),
        "prompts_jsonl": str(out / "component_identification_llm_prompts.jsonl"),
        "metrics_json": str(out / "component_identification_llm_eval_metrics.json"),
        "summary_json": str(out / "component_identification_llm_annotation_summary.json"),
    }

    prompts: List[Dict[str, Any]] = []
    annotations: List[Dict[str, Any]] = []
    client = _OpenAIClient(api_key=api_key, model=model or "gpt-4.1-mini", timeout=timeout) if provider == "openai" else None
    started_at = utc_now_iso()
    for index, row in enumerate(selected):
        prompt = _prompt_payload(row)
        prompts.append({"sample_id": row.get("sample_id") or "", "prompt_json": json.dumps(prompt, sort_keys=True)})
        if provider == "dry-run":
            continue
        if index > 0 and request_delay_seconds:
            sleep(request_delay_seconds)
        try:
            if provider == "heuristic":
                result = _heuristic_result(row)
            else:
                result = client.annotate(prompt)  # type: ignore[union-attr]
            annotations.append(_annotation_row(row, provider=provider, model=model or "", result=result, error=""))
        except Exception as exc:  # pragma: no cover - live provider defensive path
            annotations.append(
                _annotation_row(
                    row,
                    provider=provider,
                    model=model or "",
                    result={
                        "decision": "uncertain",
                        "component_supported": False,
                        "version_supported": False,
                        "confidence": 0.0,
                        "rationale": str(exc),
                        "corrected_component": None,
                        "corrected_version": None,
                    },
                    error=f"{type(exc).__name__}:{exc}",
                )
            )

    metrics = evaluate_component_identification_annotations(annotations)
    summary = {
        "generated_at": utc_now_iso(),
        "started_at": started_at,
        "sample_file": str(path),
        "output_dir": str(out),
        "provider": provider,
        "model": model or "",
        "selected_rows": len(selected),
        "prompt_rows": len(prompts),
        "annotation_rows": len(annotations),
        "metrics": metrics,
        "decision_counts": _counts(annotations, "llm_decision"),
        "error_rows": sum(1 for row in annotations if row.get("error")),
        "outputs": outputs,
    }
    write_jsonl(Path(outputs["prompts_jsonl"]), prompts)
    write_jsonl(Path(outputs["annotations_jsonl"]), annotations)
    write_csv(Path(outputs["annotations_csv"]), annotations, ANNOTATION_FIELDS)
    write_json(Path(outputs["metrics_json"]), metrics)
    write_json(Path(outputs["summary_json"]), summary)
    return summary


def evaluate_component_identification_annotations(rows: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    decided = [row for row in rows if row.get("llm_decision") in {"accept", "reject"}]
    accepted = [row for row in decided if row.get("llm_decision") == "accept"]
    rejected = [row for row in decided if row.get("llm_decision") == "reject"]
    component_supported = [row for row in decided if _bool_value(row.get("llm_component_supported"))]
    version_supported = [row for row in decided if _bool_value(row.get("llm_version_supported"))]
    return {
        "evaluated_samples": len(rows),
        "decided_samples": len(decided),
        "accepted_samples": len(accepted),
        "rejected_samples": len(rejected),
        "uncertain_samples": sum(1 for row in rows if row.get("llm_decision") == "uncertain"),
        "component_identification_precision": _safe_div(len(accepted), len(decided)),
        "component_name_precision": _safe_div(len(component_supported), len(decided)),
        "component_version_precision": _safe_div(len(version_supported), len(decided)),
    }


def evaluate_annotation_file(*, annotations_jsonl: str, output_dir: Optional[str] = None) -> Dict[str, Any]:
    rows = _load_jsonl(Path(annotations_jsonl))
    metrics = evaluate_component_identification_annotations(rows)
    if output_dir:
        out = Path(output_dir)
        out.mkdir(parents=True, exist_ok=True)
        write_json(out / "component_identification_llm_eval_metrics.json", metrics)
    return metrics


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    sample = sub.add_parser("sample")
    sample.add_argument("--identifications-csv", required=True)
    sample.add_argument("--output-dir", required=True)
    sample.add_argument("--sample-size", type=int, default=120)
    sample.add_argument("--per-vendor", type=int, default=35)
    sample.add_argument("--per-component", type=int, default=20)
    sample.add_argument("--seed", type=int, default=20260607)

    annotate = sub.add_parser("annotate")
    annotate.add_argument("--sample-file", required=True)
    annotate.add_argument("--output-dir", required=True)
    annotate.add_argument("--provider", choices=["dry-run", "heuristic", "openai"], default="dry-run")
    annotate.add_argument("--model")
    annotate.add_argument("--api-key")
    annotate.add_argument("--max-samples", type=int)
    annotate.add_argument("--request-delay-seconds", type=float, default=0.0)
    annotate.add_argument("--timeout", type=float, default=60.0)

    evaluate = sub.add_parser("eval")
    evaluate.add_argument("--annotations-jsonl", required=True)
    evaluate.add_argument("--output-dir")

    args = parser.parse_args(argv)
    if args.command == "sample":
        result = sample_component_identifications(
            identifications_csv=args.identifications_csv,
            output_dir=args.output_dir,
            sample_size=args.sample_size,
            per_vendor=args.per_vendor,
            per_component=args.per_component,
            seed=args.seed,
        )
    elif args.command == "annotate":
        result = run_component_identification_annotation(
            sample_file=args.sample_file,
            output_dir=args.output_dir,
            provider=args.provider,
            model=args.model,
            api_key=args.api_key or os.environ.get("OPENAI_API_KEY"),
            max_samples=args.max_samples,
            request_delay_seconds=args.request_delay_seconds,
            timeout=args.timeout,
        )
    else:
        result = evaluate_annotation_file(
            annotations_jsonl=args.annotations_jsonl,
            output_dir=args.output_dir,
        )
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


def _read_identification_csv(path: Path) -> List[Dict[str, Any]]:
    csv.field_size_limit(sys.maxsize)
    with path.open(newline="", encoding="utf-8") as handle:
        return list(csv.DictReader(handle))


def _balanced_sample(
    rows: Sequence[Dict[str, Any]],
    *,
    sample_size: int,
    per_vendor: int,
    per_component: int,
    seed: int,
) -> List[Dict[str, Any]]:
    rng = random.Random(seed)
    selected: List[Dict[str, Any]] = []
    seen: set[str] = set()
    for key, limit in (("vendor", per_vendor), ("component_name", per_component)):
        groups: Dict[str, List[Dict[str, Any]]] = {}
        for row in rows:
            groups.setdefault(str(row.get(key) or ""), []).append(row)
        for group in groups.values():
            shuffled = list(group)
            rng.shuffle(shuffled)
            for row in shuffled[:limit]:
                identity = _row_identity(row)
                if identity not in seen:
                    selected.append(row)
                    seen.add(identity)
    for row in sorted(rows, key=lambda item: float(item.get("confidence") or 0.0)):
        identity = _row_identity(row)
        if identity not in seen:
            selected.append(row)
            seen.add(identity)
        if len(selected) >= sample_size:
            break
    return selected[:sample_size]


def _sample_row(row: Dict[str, Any], index: int) -> Dict[str, Any]:
    evidence = []
    try:
        evidence = json.loads(row.get("evidence_json") or "[]")[:8]
    except json.JSONDecodeError:
        evidence = []
    return {
        "sample_id": f"cid-{index:04d}",
        "identification_id": row.get("identification_id") or "",
        "record_id": row.get("record_id") or "",
        "vendor": row.get("vendor") or "",
        "product": row.get("product") or "",
        "filesystem_type": row.get("filesystem_type") or "",
        "component_name": row.get("component_name") or "",
        "version": row.get("version") or "",
        "confidence": row.get("confidence") or "",
        "evidence_types": row.get("evidence_types") or "",
        "evidence_count": row.get("evidence_count") or "",
        "evidence": evidence,
    }


def _prompt_payload(row: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "sample_id": row.get("sample_id"),
        "firmware": {
            "vendor": row.get("vendor"),
            "product": row.get("product"),
            "filesystem_type": row.get("filesystem_type"),
        },
        "proposed_identification": {
            "component_name": row.get("component_name"),
            "version": row.get("version"),
            "confidence": row.get("confidence"),
            "evidence_types": row.get("evidence_types"),
        },
        "evidence": row.get("evidence") or [],
        "decision_instructions": {
            "accept": "Evidence supports both component name and the stated version, or supports the component and correctly leaves version unknown.",
            "reject": "Evidence contradicts the component name/version or is too generic for the proposed component.",
            "uncertain": "Evidence is insufficient for a reviewer to decide.",
        },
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
        "identification_id": row.get("identification_id") or "",
        "record_id": row.get("record_id") or "",
        "vendor": row.get("vendor") or "",
        "product": row.get("product") or "",
        "component_name": row.get("component_name") or "",
        "version": row.get("version") or "",
        "confidence": row.get("confidence") or "",
        "evidence_types": row.get("evidence_types") or "",
        "llm_provider": provider,
        "llm_model": model,
        "llm_decision": result.get("decision") or "uncertain",
        "llm_component_supported": bool(result.get("component_supported")),
        "llm_version_supported": bool(result.get("version_supported")),
        "llm_confidence": result.get("confidence"),
        "llm_rationale": result.get("rationale") or "",
        "llm_corrected_component": result.get("corrected_component"),
        "llm_corrected_version": result.get("corrected_version"),
        "annotated_at": utc_now_iso(),
        "error": error,
    }


def _heuristic_result(row: Dict[str, Any]) -> Dict[str, Any]:
    evidence_types = str(row.get("evidence_types") or "")
    version = str(row.get("version") or "")
    strong_name = any(token in evidence_types for token in ["binary_string", "package_metadata", "symbol_signature"])
    version_supported = bool(version and version.lower() != "unknown" and "binary_string" in evidence_types)
    if strong_name and (version_supported or version.lower() == "unknown"):
        decision = "accept"
    elif strong_name:
        decision = "uncertain"
    else:
        decision = "reject"
    return {
        "decision": decision,
        "component_supported": strong_name,
        "version_supported": version_supported or (strong_name and version.lower() == "unknown"),
        "confidence": 0.75 if decision == "accept" else 0.45,
        "rationale": "heuristic reviewer based on evidence type strength",
        "corrected_component": None,
        "corrected_version": None,
    }


class _OpenAIClient:
    endpoint = "https://api.openai.com/v1/responses"

    def __init__(self, *, api_key: Optional[str], model: str, timeout: float) -> None:
        if not api_key:
            raise ValueError("OPENAI_API_KEY is required for provider=openai")
        self.api_key = api_key
        self.model = model
        self.timeout = timeout

    def annotate(self, prompt_payload: Dict[str, Any]) -> Dict[str, Any]:
        payload = {
            "model": self.model,
            "max_output_tokens": 300,
            "input": [
                {"role": "system", "content": [{"type": "input_text", "text": SYSTEM_PROMPT}]},
                {
                    "role": "user",
                    "content": [{"type": "input_text", "text": json.dumps(prompt_payload, sort_keys=True)}],
                },
            ],
            "text": {
                "format": {
                    "type": "json_schema",
                    "name": "component_identification_annotation",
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


def _load_jsonl(path: Path) -> List[Dict[str, Any]]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def _counts(rows: Iterable[Dict[str, Any]], field: str) -> Dict[str, int]:
    counts: Dict[str, int] = {}
    for row in rows:
        value = str(row.get(field) or "UNKNOWN")
        counts[value] = counts.get(value, 0) + 1
    return dict(sorted(counts.items()))


def _bool_value(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    return str(value).lower() == "true"


def _safe_div(numerator: int, denominator: int) -> float:
    return numerator / denominator if denominator else 0.0


def _row_identity(row: Dict[str, Any]) -> str:
    return str(row.get("identification_id") or row.get("sample_id") or json.dumps(row, sort_keys=True))


if __name__ == "__main__":
    raise SystemExit(main())
