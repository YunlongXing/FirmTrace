"""Component normalization precision/recall evaluation entry point."""

from __future__ import annotations

import argparse
import csv
import json
from pathlib import Path
from typing import List, Optional, Sequence

from firmtrace.normalization.metrics import evaluate_normalization


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--predictions", required=True, help="JSON, JSONL, or CSV prediction rows")
    parser.add_argument("--gold", required=True, help="JSON, JSONL, or CSV gold rows")
    parser.add_argument("--confidence-threshold", type=float, default=0.0)
    args = parser.parse_args(argv)

    metrics = evaluate_normalization(
        _load_rows(Path(args.predictions)),
        _load_rows(Path(args.gold)),
        confidence_threshold=args.confidence_threshold,
    )
    print(json.dumps(metrics.to_dict(), indent=2, sort_keys=True))
    return 0


def _load_rows(path: Path) -> List[dict]:
    text = path.read_text(encoding="utf-8")
    stripped = text.strip()
    if not stripped:
        return []
    if path.suffix.casefold() == ".csv":
        return list(csv.DictReader(stripped.splitlines()))
    if stripped.startswith("["):
        return json.loads(stripped)
    return [json.loads(line) for line in stripped.splitlines() if line.strip()]


if __name__ == "__main__":
    raise SystemExit(main())
