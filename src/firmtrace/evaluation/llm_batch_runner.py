"""Batch and merge LLM-assisted validation runs.

The single-run annotators intentionally keep their logic simple.  This module
adds the operational layer needed for live provider calls: small chunks,
per-chunk timeouts, retry at single-row granularity, and merged summaries.
"""

from __future__ import annotations

import argparse
import json
import os
import signal
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence

from firmtrace.collection.download_runs import write_csv, write_json, write_jsonl
from firmtrace.collection.records import utc_now_iso
from firmtrace.evaluation.component_identification_llm import (
    ANNOTATION_FIELDS as COMPONENT_ANNOTATION_FIELDS,
    evaluate_component_identification_annotations,
    run_component_identification_annotation,
)
from firmtrace.vulnerabilities.llm_annotation import (
    ANNOTATION_FIELDS as VULNERABILITY_ANNOTATION_FIELDS,
    EVAL_ROW_FIELDS,
    run_vulnerability_llm_annotation,
)


class ChunkTimedOut(BaseException):
    """Raised by SIGALRM when a provider call exceeds the chunk wall time."""


def run_component_annotation_batches(
    *,
    sample_file: str,
    output_dir: str,
    provider: str = "heuristic",
    model: Optional[str] = None,
    api_key: Optional[str] = None,
    batch_size: int = 5,
    request_delay_seconds: float = 0.0,
    timeout: float = 60.0,
    chunk_timeout_seconds: int = 0,
    retry_single_on_timeout: bool = True,
) -> Dict[str, Any]:
    rows = _load_jsonl(Path(sample_file))
    return _run_batches(
        mode="component",
        rows=rows,
        source_file=str(sample_file),
        review_packet_dir=None,
        output_dir=output_dir,
        provider=provider,
        model=model,
        api_key=api_key or os.environ.get("OPENAI_API_KEY"),
        batch_size=batch_size,
        request_delay_seconds=request_delay_seconds,
        timeout=timeout,
        chunk_timeout_seconds=chunk_timeout_seconds,
        retry_single_on_timeout=retry_single_on_timeout,
    )


def run_vulnerability_annotation_batches(
    *,
    review_packet_dir: str,
    output_dir: str,
    sample_file: Optional[str] = None,
    provider: str = "heuristic",
    model: Optional[str] = None,
    api_key: Optional[str] = None,
    batch_size: int = 5,
    request_delay_seconds: float = 0.0,
    timeout: float = 60.0,
    chunk_timeout_seconds: int = 0,
    retry_single_on_timeout: bool = True,
) -> Dict[str, Any]:
    packet_path = Path(sample_file) if sample_file else Path(review_packet_dir) / "vulnerability_review_packet.jsonl"
    rows = _load_jsonl(packet_path)
    return _run_batches(
        mode="vulnerability",
        rows=rows,
        source_file=str(packet_path),
        review_packet_dir=str(review_packet_dir),
        output_dir=output_dir,
        provider=provider,
        model=model,
        api_key=api_key,
        batch_size=batch_size,
        request_delay_seconds=request_delay_seconds,
        timeout=timeout,
        chunk_timeout_seconds=chunk_timeout_seconds,
        retry_single_on_timeout=retry_single_on_timeout,
    )


def _run_batches(
    *,
    mode: str,
    rows: Sequence[Dict[str, Any]],
    source_file: str,
    review_packet_dir: Optional[str],
    output_dir: str,
    provider: str,
    model: Optional[str],
    api_key: Optional[str],
    batch_size: int,
    request_delay_seconds: float,
    timeout: float,
    chunk_timeout_seconds: int,
    retry_single_on_timeout: bool,
) -> Dict[str, Any]:
    if mode not in {"component", "vulnerability"}:
        raise ValueError("mode must be component or vulnerability")
    if batch_size <= 0:
        raise ValueError("batch_size must be positive")

    out = Path(output_dir)
    chunks_dir = out / "chunks"
    chunks_dir.mkdir(parents=True, exist_ok=True)
    started_at = utc_now_iso()
    statuses: List[Dict[str, Any]] = []

    for chunk_index, chunk_rows in enumerate(_chunks(list(rows), batch_size), start=1):
        statuses.extend(
            _run_one_chunk_or_retry(
                mode=mode,
                rows=chunk_rows,
                chunk_name=f"chunk_{chunk_index:05d}",
                chunks_dir=chunks_dir,
                review_packet_dir=review_packet_dir,
                provider=provider,
                model=model,
                api_key=api_key,
                request_delay_seconds=request_delay_seconds,
                timeout=timeout,
                chunk_timeout_seconds=chunk_timeout_seconds,
                retry_single_on_timeout=retry_single_on_timeout,
            )
        )

    annotations = _load_merged_chunk_rows(statuses, "annotations_jsonl")
    prompts = _load_merged_chunk_rows(statuses, "prompts_jsonl")
    summary = _write_merged_outputs(
        mode=mode,
        output_dir=out,
        started_at=started_at,
        source_file=source_file,
        review_packet_dir=review_packet_dir,
        provider=provider,
        model=model or "",
        filters={
            "batch_size": batch_size,
            "request_delay_seconds": request_delay_seconds,
            "timeout": timeout,
            "chunk_timeout_seconds": chunk_timeout_seconds,
            "retry_single_on_timeout": retry_single_on_timeout,
        },
        input_rows=len(rows),
        annotations=annotations,
        prompts=prompts,
        statuses=statuses,
    )
    return summary


def _run_one_chunk_or_retry(
    *,
    mode: str,
    rows: Sequence[Dict[str, Any]],
    chunk_name: str,
    chunks_dir: Path,
    review_packet_dir: Optional[str],
    provider: str,
    model: Optional[str],
    api_key: Optional[str],
    request_delay_seconds: float,
    timeout: float,
    chunk_timeout_seconds: int,
    retry_single_on_timeout: bool,
) -> List[Dict[str, Any]]:
    status = _run_one_chunk(
        mode=mode,
        rows=rows,
        chunk_name=chunk_name,
        chunks_dir=chunks_dir,
        review_packet_dir=review_packet_dir,
        provider=provider,
        model=model,
        api_key=api_key,
        request_delay_seconds=request_delay_seconds,
        timeout=timeout,
        chunk_timeout_seconds=chunk_timeout_seconds,
    )
    if status["status"] != "timeout" or len(rows) <= 1 or not retry_single_on_timeout:
        return [status]

    statuses = [status]
    for index, row in enumerate(rows, start=1):
        statuses.append(
            _run_one_chunk(
                mode=mode,
                rows=[row],
                chunk_name=f"{chunk_name}_retry_{index:03d}",
                chunks_dir=chunks_dir,
                review_packet_dir=review_packet_dir,
                provider=provider,
                model=model,
                api_key=api_key,
                request_delay_seconds=request_delay_seconds,
                timeout=timeout,
                chunk_timeout_seconds=chunk_timeout_seconds,
            )
        )
    return statuses


def _run_one_chunk(
    *,
    mode: str,
    rows: Sequence[Dict[str, Any]],
    chunk_name: str,
    chunks_dir: Path,
    review_packet_dir: Optional[str],
    provider: str,
    model: Optional[str],
    api_key: Optional[str],
    request_delay_seconds: float,
    timeout: float,
    chunk_timeout_seconds: int,
) -> Dict[str, Any]:
    chunk_dir = chunks_dir / chunk_name
    chunk_dir.mkdir(parents=True, exist_ok=True)
    chunk_file = chunk_dir / f"{mode}_sample.jsonl"
    write_jsonl(chunk_file, rows)
    status: Dict[str, Any] = {
        "chunk_name": chunk_name,
        "row_count": len(rows),
        "chunk_file": str(chunk_file),
        "chunk_output_dir": str(chunk_dir),
        "status": "started",
        "error": "",
    }
    try:
        with _time_limit(chunk_timeout_seconds):
            if mode == "component":
                summary = run_component_identification_annotation(
                    sample_file=str(chunk_file),
                    output_dir=str(chunk_dir),
                    provider=provider,
                    model=model,
                    api_key=api_key,
                    request_delay_seconds=request_delay_seconds,
                    timeout=timeout,
                )
            else:
                summary = run_vulnerability_llm_annotation(
                    review_packet_dir=review_packet_dir or str(chunk_dir),
                    sample_file=str(chunk_file),
                    output_dir=str(chunk_dir),
                    provider=provider,
                    model=model,
                    api_key=api_key,
                    request_delay_seconds=request_delay_seconds,
                    timeout=timeout,
                )
        status.update(
            {
                "status": "completed",
                "annotation_rows": summary.get("annotation_rows", 0),
                "error_rows": summary.get("error_rows", 0),
                "outputs": summary.get("outputs", {}),
            }
        )
    except ChunkTimedOut:
        status.update({"status": "timeout", "error": f"chunk exceeded {chunk_timeout_seconds}s"})
    except Exception as exc:  # pragma: no cover - defensive for live providers
        status.update({"status": "failed", "error": f"{type(exc).__name__}:{exc}"})
    write_json(chunk_dir / "batch_status.json", status)
    return status


def _write_merged_outputs(
    *,
    mode: str,
    output_dir: Path,
    started_at: str,
    source_file: str,
    review_packet_dir: Optional[str],
    provider: str,
    model: str,
    filters: Dict[str, Any],
    input_rows: int,
    annotations: List[Dict[str, Any]],
    prompts: List[Dict[str, Any]],
    statuses: List[Dict[str, Any]],
) -> Dict[str, Any]:
    if mode == "component":
        outputs = {
            "summary_json": str(output_dir / "component_identification_llm_batch_summary.json"),
            "annotations_jsonl": str(output_dir / "component_identification_llm_annotations.jsonl"),
            "annotations_csv": str(output_dir / "component_identification_llm_annotations.csv"),
            "prompts_jsonl": str(output_dir / "component_identification_llm_prompts.jsonl"),
            "metrics_json": str(output_dir / "component_identification_llm_eval_metrics.json"),
            "batch_status_jsonl": str(output_dir / "component_identification_llm_batch_status.jsonl"),
        }
        metrics: Dict[str, Any] = evaluate_component_identification_annotations(annotations)
        write_json(Path(outputs["metrics_json"]), metrics)
        write_csv(Path(outputs["annotations_csv"]), annotations, COMPONENT_ANNOTATION_FIELDS)
    else:
        decided = [row for row in annotations if row.get("llm_gold_affected") in {"true", "false"}]
        eval_predictions = [_vulnerability_prediction_row(row) for row in decided]
        eval_gold = [_vulnerability_gold_row(row) for row in decided if row.get("llm_gold_affected") == "true"]
        outputs = {
            "summary_json": str(output_dir / "vulnerability_llm_batch_summary.json"),
            "annotations_jsonl": str(output_dir / "vulnerability_llm_annotations.jsonl"),
            "annotations_csv": str(output_dir / "vulnerability_llm_annotations.csv"),
            "prompts_jsonl": str(output_dir / "vulnerability_llm_prompts.jsonl"),
            "eval_gold_jsonl": str(output_dir / "vulnerability_llm_eval_gold.jsonl"),
            "eval_gold_csv": str(output_dir / "vulnerability_llm_eval_gold.csv"),
            "eval_predictions_jsonl": str(output_dir / "vulnerability_llm_eval_predictions_decided.jsonl"),
            "eval_predictions_csv": str(output_dir / "vulnerability_llm_eval_predictions_decided.csv"),
            "batch_status_jsonl": str(output_dir / "vulnerability_llm_batch_status.jsonl"),
        }
        metrics = _vulnerability_metrics(annotations)
        write_jsonl(Path(outputs["eval_gold_jsonl"]), eval_gold)
        write_csv(Path(outputs["eval_gold_csv"]), eval_gold, ["sample_id", "vulnerability_id"])
        write_jsonl(Path(outputs["eval_predictions_jsonl"]), eval_predictions)
        write_csv(Path(outputs["eval_predictions_csv"]), eval_predictions, EVAL_ROW_FIELDS)
        write_csv(Path(outputs["annotations_csv"]), annotations, VULNERABILITY_ANNOTATION_FIELDS)

    summary = {
        "generated_at": utc_now_iso(),
        "started_at": started_at,
        "mode": mode,
        "source_file": source_file,
        "review_packet_dir": review_packet_dir or "",
        "output_dir": str(output_dir),
        "provider": provider,
        "model": model,
        "filters": filters,
        "input_rows": input_rows,
        "annotation_rows": len(annotations),
        "prompt_rows": len(prompts),
        "completed_chunks": sum(1 for row in statuses if row["status"] == "completed"),
        "timeout_chunks": sum(1 for row in statuses if row["status"] == "timeout"),
        "failed_chunks": sum(1 for row in statuses if row["status"] == "failed"),
        "error_rows": sum(1 for row in annotations if row.get("error")),
        "metrics": metrics,
        "outputs": outputs,
    }
    write_jsonl(Path(outputs["annotations_jsonl"]), annotations)
    write_jsonl(Path(outputs["prompts_jsonl"]), prompts)
    write_jsonl(Path(outputs["batch_status_jsonl"]), statuses)
    write_json(Path(outputs["summary_json"]), summary)
    return summary


def _vulnerability_prediction_row(row: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "sample_id": row["sample_id"],
        "vulnerability_id": row["vulnerability_id"],
        "mapping_status": row["mapping_status"],
        "confidence": row["mapping_confidence"],
    }


def _vulnerability_gold_row(row: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "sample_id": row["sample_id"],
        "vulnerability_id": row["vulnerability_id"],
    }


def _vulnerability_metrics(rows: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    decided = [row for row in rows if row.get("llm_gold_decision") in {"accept_mapping", "reject_mapping"}]
    accepted = [row for row in decided if row.get("llm_gold_decision") == "accept_mapping"]
    rejected = [row for row in decided if row.get("llm_gold_decision") == "reject_mapping"]
    by_status: Dict[str, Dict[str, int]] = {}
    for row in decided:
        status = str(row.get("mapping_status") or "UNKNOWN")
        if status not in by_status:
            by_status[status] = {"decided": 0, "accepted": 0, "rejected": 0}
        by_status[status]["decided"] += 1
        if row.get("llm_gold_decision") == "accept_mapping":
            by_status[status]["accepted"] += 1
        else:
            by_status[status]["rejected"] += 1
    for counts in by_status.values():
        counts["accept_rate"] = _safe_ratio(counts["accepted"], counts["decided"])
    return {
        "evaluated_samples": len(rows),
        "decided_samples": len(decided),
        "accepted_samples": len(accepted),
        "rejected_samples": len(rejected),
        "uncertain_samples": sum(1 for row in rows if row.get("llm_gold_decision") == "uncertain"),
        "mapping_accept_rate": _safe_ratio(len(accepted), len(decided)),
        "by_mapping_status": by_status,
    }


def _load_merged_chunk_rows(statuses: Sequence[Dict[str, Any]], output_key: str) -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []
    for status in statuses:
        outputs = status.get("outputs") or {}
        path = outputs.get(output_key)
        if status.get("status") == "completed" and path and Path(path).exists():
            rows.extend(_load_jsonl(Path(path)))
    return rows


def _chunks(rows: List[Dict[str, Any]], size: int) -> Iterable[List[Dict[str, Any]]]:
    for start in range(0, len(rows), size):
        yield rows[start : start + size]


def _load_jsonl(path: Path) -> List[Dict[str, Any]]:
    with path.open("r", encoding="utf-8") as handle:
        return [json.loads(line) for line in handle if line.strip()]


@contextmanager
def _time_limit(seconds: int):
    if seconds <= 0 or not hasattr(signal, "SIGALRM"):
        yield
        return

    def _raise_timeout(signum, frame):  # type: ignore[no-untyped-def]
        raise ChunkTimedOut()

    previous = signal.getsignal(signal.SIGALRM)
    signal.signal(signal.SIGALRM, _raise_timeout)
    signal.setitimer(signal.ITIMER_REAL, seconds)
    try:
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)


def _safe_ratio(numerator: int, denominator: int) -> float:
    return round(numerator / denominator, 6) if denominator else 0.0


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    component = sub.add_parser("component")
    component.add_argument("--sample-file", required=True)
    component.add_argument("--output-dir", required=True)
    _add_common_args(component)

    vulnerability = sub.add_parser("vulnerability")
    vulnerability.add_argument("--review-packet-dir", required=True)
    vulnerability.add_argument("--sample-file")
    vulnerability.add_argument("--output-dir", required=True)
    _add_common_args(vulnerability)

    args = parser.parse_args(argv)
    kwargs = {
        "output_dir": args.output_dir,
        "provider": args.provider,
        "model": args.model,
        "api_key": args.api_key,
        "batch_size": args.batch_size,
        "request_delay_seconds": args.request_delay_seconds,
        "timeout": args.timeout,
        "chunk_timeout_seconds": args.chunk_timeout_seconds,
        "retry_single_on_timeout": not args.no_retry_single_on_timeout,
    }
    if args.command == "component":
        result = run_component_annotation_batches(sample_file=args.sample_file, **kwargs)
    else:
        result = run_vulnerability_annotation_batches(
            review_packet_dir=args.review_packet_dir,
            sample_file=args.sample_file,
            **kwargs,
        )
    print(json.dumps(result, sort_keys=True))
    return 0


def _add_common_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--provider", choices=["dry-run", "fixture", "heuristic", "openai"], default="heuristic")
    parser.add_argument("--model")
    parser.add_argument("--api-key")
    parser.add_argument("--batch-size", type=int, default=5)
    parser.add_argument("--request-delay-seconds", type=float, default=0.0)
    parser.add_argument("--timeout", type=float, default=60.0)
    parser.add_argument("--chunk-timeout-seconds", type=int, default=0)
    parser.add_argument("--no-retry-single-on-timeout", action="store_true")


if __name__ == "__main__":
    raise SystemExit(main())
