"""Split a Phase 2 extraction input manifest into bounded shard manifests."""

from __future__ import annotations

import argparse
import csv
import json
from pathlib import Path
import re
from typing import Any, Dict, Iterable, List, Mapping, Sequence


def split_extraction_manifest(
    *,
    manifest: Path,
    output_dir: Path,
    name: str,
    exclude_manifest: Path | None = None,
    max_rows: int = 250,
    max_bytes: int = 50_000_000_000,
) -> Dict[str, Any]:
    if max_rows <= 0:
        raise ValueError("max_rows must be positive")
    if max_bytes <= 0:
        raise ValueError("max_bytes must be positive")
    rows = list(_read_jsonl(manifest))
    excluded = _load_excluded_record_ids(exclude_manifest)
    selected = [row for row in rows if str(row.get("record_id") or "") not in excluded]

    output_dir.mkdir(parents=True, exist_ok=True)
    shard_dir = output_dir / "shards"
    shard_dir.mkdir(parents=True, exist_ok=True)

    shards: List[Dict[str, Any]] = []
    for vendor, vendor_rows in _group_by_vendor(selected).items():
        for shard_index, shard_rows in enumerate(_chunk_rows(vendor_rows, max_rows=max_rows, max_bytes=max_bytes), start=1):
            vendor_slug = _slug(vendor)
            shard_name = f"{vendor_slug}_{shard_index:04d}"
            jsonl_path = shard_dir / f"{shard_name}.jsonl"
            csv_path = shard_dir / f"{shard_name}.csv"
            _write_jsonl(jsonl_path, shard_rows)
            _write_csv(csv_path, shard_rows)
            shard_bytes = sum(_row_size(row) for row in shard_rows)
            shards.append(
                {
                    "shard_name": shard_name,
                    "vendor": vendor,
                    "rows": len(shard_rows),
                    "total_actual_file_size": shard_bytes,
                    "manifest_jsonl": str(jsonl_path),
                    "manifest_csv": str(csv_path),
                    "first_record_id": shard_rows[0].get("record_id") if shard_rows else "",
                    "last_record_id": shard_rows[-1].get("record_id") if shard_rows else "",
                }
            )

    summary = {
        "name": name,
        "input_manifest": str(manifest),
        "exclude_manifest": str(exclude_manifest) if exclude_manifest else None,
        "input_rows": len(rows),
        "excluded_rows": len(rows) - len(selected),
        "selected_rows": len(selected),
        "max_rows": max_rows,
        "max_bytes": max_bytes,
        "shard_count": len(shards),
        "total_actual_file_size": sum(row["total_actual_file_size"] for row in shards),
        "output_dir": str(output_dir),
        "outputs": {
            "summary_json": str(output_dir / "extraction_shard_summary.json"),
            "shards_csv": str(output_dir / "extraction_shards.csv"),
            "shards_jsonl": str(output_dir / "extraction_shards.jsonl"),
            "markdown": str(output_dir / "extraction_shards.md"),
        },
    }
    _write_json(Path(summary["outputs"]["summary_json"]), summary)
    _write_csv(Path(summary["outputs"]["shards_csv"]), shards)
    _write_jsonl(Path(summary["outputs"]["shards_jsonl"]), shards)
    Path(summary["outputs"]["markdown"]).write_text(_markdown(summary, shards), encoding="utf-8")
    return summary


def _read_jsonl(path: Path) -> Iterable[Dict[str, Any]]:
    with path.open(encoding="utf-8") as handle:
        for line in handle:
            if line.strip():
                yield json.loads(line)


def _load_excluded_record_ids(path: Path | None) -> set[str]:
    if not path:
        return set()
    return {str(row.get("record_id") or "") for row in _read_jsonl(path) if row.get("record_id")}


def _group_by_vendor(rows: Sequence[Mapping[str, Any]]) -> Dict[str, List[Dict[str, Any]]]:
    grouped: Dict[str, List[Dict[str, Any]]] = {}
    for row in rows:
        vendor = str(row.get("vendor") or "UNKNOWN")
        grouped.setdefault(vendor, []).append(dict(row))
    return dict(sorted(grouped.items(), key=lambda item: (_vendor_priority(item[0]), item[0].lower())))


def _vendor_priority(vendor: str) -> int:
    # Run smaller/non-QNAP shards first so early results arrive before the largest corpus.
    return 1 if vendor.lower() == "qnap" else 0


def _chunk_rows(rows: Sequence[Dict[str, Any]], *, max_rows: int, max_bytes: int) -> Iterable[List[Dict[str, Any]]]:
    chunk: List[Dict[str, Any]] = []
    chunk_bytes = 0
    for row in rows:
        row_bytes = _row_size(row)
        if chunk and (len(chunk) >= max_rows or chunk_bytes + row_bytes > max_bytes):
            yield chunk
            chunk = []
            chunk_bytes = 0
        chunk.append(row)
        chunk_bytes += row_bytes
    if chunk:
        yield chunk


def _row_size(row: Mapping[str, Any]) -> int:
    for key in ("actual_file_size", "file_size", "bytes_written", "expected_file_size"):
        value = row.get(key)
        if value in (None, ""):
            continue
        try:
            return max(0, int(value))
        except (TypeError, ValueError):
            continue
    return 0


def _slug(value: str) -> str:
    text = re.sub(r"[^a-z0-9]+", "-", value.lower()).strip("-")
    return text or "unknown"


def _write_json(path: Path, payload: Mapping[str, Any]) -> None:
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def _write_jsonl(path: Path, rows: Iterable[Mapping[str, Any]]) -> None:
    with path.open("w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(dict(row), sort_keys=True) + "\n")


def _write_csv(path: Path, rows: Sequence[Mapping[str, Any]]) -> None:
    if not rows:
        path.write_text("", encoding="utf-8")
        return
    fields = sorted({key for row in rows for key in row.keys()})
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        for row in rows:
            writer.writerow({key: row.get(key, "") for key in fields})


def _markdown(summary: Mapping[str, Any], shards: Sequence[Mapping[str, Any]]) -> str:
    lines = [
        f"# {summary['name']}",
        "",
        f"- input_rows: `{summary['input_rows']}`",
        f"- excluded_rows: `{summary['excluded_rows']}`",
        f"- selected_rows: `{summary['selected_rows']}`",
        f"- shard_count: `{summary['shard_count']}`",
        f"- total_actual_file_size: `{summary['total_actual_file_size']}`",
        "",
        "| shard | vendor | rows | bytes |",
        "| --- | --- | ---: | ---: |",
    ]
    for row in shards:
        lines.append(f"| `{row['shard_name']}` | {row['vendor']} | {row['rows']} | {row['total_actual_file_size']} |")
    lines.append("")
    return "\n".join(lines)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", required=True, type=Path)
    parser.add_argument("--output-dir", required=True, type=Path)
    parser.add_argument("--name", default="extraction_manifest_shards")
    parser.add_argument("--exclude-manifest", type=Path)
    parser.add_argument("--max-rows", type=int, default=250)
    parser.add_argument("--max-bytes", type=int, default=50_000_000_000)
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    summary = split_extraction_manifest(
        manifest=args.manifest,
        output_dir=args.output_dir,
        name=args.name,
        exclude_manifest=args.exclude_manifest,
        max_rows=args.max_rows,
        max_bytes=args.max_bytes,
    )
    print(json.dumps(summary["outputs"], sort_keys=True))


if __name__ == "__main__":
    main()
