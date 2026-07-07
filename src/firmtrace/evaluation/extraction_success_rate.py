"""Extraction success-rate evaluation entry point."""

from __future__ import annotations

import argparse
import csv
import json
import sys
from typing import Optional, Sequence

from firmtrace.storage import FirmwareRepository


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--db", required=True, help="SQLite path or SQLAlchemy URL")
    parser.add_argument("--group-by", choices=["vendor", "filesystem_type"], required=True)
    parser.add_argument("--format", choices=["json", "csv"], default="json")
    args = parser.parse_args(argv)

    rows = FirmwareRepository(args.db).extraction_success_rates(args.group_by)
    if args.format == "json":
        print(json.dumps(rows, indent=2, sort_keys=True))
    elif rows:
        writer = csv.DictWriter(sys.stdout, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
