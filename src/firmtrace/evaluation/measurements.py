"""Generate FIRMTRACE measurement reports."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Optional, Sequence

from firmtrace.measurements import MeasurementRunner
from firmtrace.storage import FirmwareRepository


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--db", default="firmtrace.sqlite", help="SQLite path or SQLAlchemy URL")
    parser.add_argument("--output-dir", required=True)
    parser.add_argument("--top-n", type=int, default=20)
    parser.add_argument("--vendor")
    parser.add_argument("--product")
    parser.add_argument("--min-component-confidence", type=float, default=0.0)
    parser.add_argument("--min-mapping-confidence", type=float, default=0.0)
    parser.add_argument(
        "--mapping-status",
        choices=[
            "VERSION_RANGE_MATCH",
            "CONTEXT_COMPATIBLE",
            "VALIDATED_EXPOSURE",
            "AMBIGUOUS",
            "SKIPPED",
            "CONFIGURATION_RELATED",
            "CONFIRMED",
            "POTENTIAL",
            "ALL",
        ],
        default="VERSION_RANGE_MATCH",
    )
    args = parser.parse_args(argv)

    bundle = MeasurementRunner(FirmwareRepository(args.db)).run(
        output_dir=Path(args.output_dir),
        top_n=args.top_n,
        vendor=args.vendor,
        product=args.product,
        min_component_confidence=args.min_component_confidence,
        min_mapping_confidence=args.min_mapping_confidence,
        mapping_status=None if args.mapping_status == "ALL" else args.mapping_status,
    )
    print(
        json.dumps(
            {
                "output_dir": str(bundle.output_dir),
                "summary": str(bundle.summary_path),
                "csv": {key: str(value) for key, value in bundle.csv_paths.items()},
                "latex": {key: str(value) for key, value in bundle.latex_paths.items()},
                "figures": {key: str(value) for key, value in bundle.figure_paths.items()},
            },
            sort_keys=True,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
