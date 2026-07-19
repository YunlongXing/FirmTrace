#!/usr/bin/env python3
"""Freeze experiment artifacts into a citable index with checksums."""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, Sequence, Tuple


TEXT_SUFFIXES = {
    ".csv",
    ".json",
    ".jsonl",
    ".md",
    ".tex",
    ".txt",
    ".svg",
    ".sql",
}


def freeze_artifact_index(
    *,
    artifacts: Sequence[str | Tuple[str, Path]],
    output_dir: Path,
    name: str = "firmtrace_artifact_freeze",
) -> Dict[str, Any]:
    """Write checksum, size, and summary indexes for frozen run artifacts."""

    if not artifacts:
        raise ValueError("at least one artifact is required")
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    specs = [_parse_artifact_spec(item) for item in artifacts]
    file_rows: List[Dict[str, Any]] = []
    artifact_rows: List[Dict[str, Any]] = []
    summary_scalars: Dict[str, Any] = {}
    for label, root in specs:
        if not root.exists():
            raise FileNotFoundError(f"missing artifact path for {label}: {root}")
        files = list(_iter_files(root))
        artifact_total_size = 0
        for path in files:
            stat = path.stat()
            artifact_total_size += stat.st_size
            relative_path = path.name if root.is_file() else str(path.relative_to(root))
            file_row = {
                "artifact_label": label,
                "artifact_root": str(root),
                "relative_path": relative_path,
                "absolute_path": str(path),
                "size_bytes": stat.st_size,
                "sha256": _sha256(path),
                "line_count": _line_count(path),
            }
            file_rows.append(file_row)
            if path.suffix.casefold() == ".json" and _looks_like_summary(path):
                summary_scalars[f"{label}/{relative_path}"] = _summary_scalars(path)
        artifact_rows.append(
            {
                "artifact_label": label,
                "artifact_root": str(root),
                "file_count": len(files),
                "total_size_bytes": artifact_total_size,
            }
        )

    index_json = output_dir / "artifact_index.json"
    index_csv = output_dir / "artifact_index.csv"
    key_numbers_json = output_dir / "key_numbers.json"
    summary_json = output_dir / "artifact_freeze_summary.json"
    summary_md = output_dir / "artifact_freeze.md"

    index_payload = {
        "name": name,
        "output_dir": str(output_dir),
        "artifacts": artifact_rows,
        "files": file_rows,
    }
    summary = {
        "name": name,
        "artifact_count": len(artifact_rows),
        "file_count": len(file_rows),
        "total_size_bytes": sum(int(row["total_size_bytes"]) for row in artifact_rows),
        "artifacts": artifact_rows,
        "outputs": {
            "artifact_index_json": str(index_json),
            "artifact_index_csv": str(index_csv),
            "key_numbers_json": str(key_numbers_json),
            "summary_json": str(summary_json),
            "summary_md": str(summary_md),
        },
    }
    key_numbers = {
        "name": name,
        "summary_scalars": summary_scalars,
        "artifact_file_counts": {row["artifact_label"]: row["file_count"] for row in artifact_rows},
        "artifact_total_size_bytes": {row["artifact_label"]: row["total_size_bytes"] for row in artifact_rows},
    }

    _write_json(index_json, index_payload)
    _write_csv(index_csv, file_rows)
    _write_json(key_numbers_json, key_numbers)
    _write_json(summary_json, summary)
    summary_md.write_text(_summary_markdown(summary, key_numbers), encoding="utf-8")
    return summary


def _parse_artifact_spec(spec: str | Tuple[str, Path]) -> Tuple[str, Path]:
    if isinstance(spec, tuple):
        label, path = spec
        return str(label), Path(path)
    if "=" not in spec:
        path = Path(spec)
        return path.name or "artifact", path
    label, raw_path = spec.split("=", 1)
    label = label.strip()
    if not label:
        raise ValueError(f"artifact label is empty in spec: {spec}")
    return label, Path(raw_path)


def _iter_files(root: Path) -> Iterable[Path]:
    if root.is_file():
        yield root
        return
    for path in sorted(root.rglob("*")):
        if path.is_file():
            yield path


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _line_count(path: Path) -> int | str:
    if path.suffix.casefold() not in TEXT_SUFFIXES:
        return ""
    try:
        with path.open("rb") as handle:
            return sum(chunk.count(b"\n") for chunk in iter(lambda: handle.read(1024 * 1024), b""))
    except OSError:
        return ""


def _looks_like_summary(path: Path) -> bool:
    name = path.name.casefold()
    return name.endswith("summary.json") or name in {"figures.json", "metrics.json", "key_numbers.json"}


def _summary_scalars(path: Path) -> Dict[str, Any]:
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    scalars: Dict[str, Any] = {}
    _collect_scalars(payload, scalars, prefix="")
    return scalars


def _collect_scalars(value: Any, out: Dict[str, Any], *, prefix: str) -> None:
    if isinstance(value, Mapping):
        for key, nested in value.items():
            nested_key = f"{prefix}.{key}" if prefix else str(key)
            _collect_scalars(nested, out, prefix=nested_key)
    elif isinstance(value, list):
        out[f"{prefix}.length" if prefix else "length"] = len(value)
    elif value is None or isinstance(value, (str, int, float, bool)):
        out[prefix] = value


def _write_json(path: Path, payload: Dict[str, Any]) -> None:
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def _write_csv(path: Path, rows: Sequence[Dict[str, Any]]) -> None:
    fields = [
        "artifact_label",
        "artifact_root",
        "relative_path",
        "absolute_path",
        "size_bytes",
        "sha256",
        "line_count",
    ]
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)


def _summary_markdown(summary: Dict[str, Any], key_numbers: Dict[str, Any]) -> str:
    lines = [
        f"# {summary['name']}",
        "",
        f"- Artifacts: {summary['artifact_count']}",
        f"- Files: {summary['file_count']}",
        f"- Total size bytes: {summary['total_size_bytes']}",
        "",
        "## Artifact Roots",
        "",
    ]
    for row in summary["artifacts"]:
        lines.append(
            f"- {row['artifact_label']}: {row['file_count']} files, "
            f"{row['total_size_bytes']} bytes, root `{row['artifact_root']}`"
        )
    lines.extend(["", "## Summary Files", ""])
    for label, scalars in sorted(key_numbers["summary_scalars"].items()):
        lines.append(f"- {label}: {len(scalars)} scalar fields")
    lines.append("")
    return "\n".join(lines)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--artifact", action="append", required=True, help="Artifact spec as label=/path or /path")
    parser.add_argument("--output-dir", required=True, type=Path)
    parser.add_argument("--name", default="firmtrace_artifact_freeze")
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    summary = freeze_artifact_index(artifacts=args.artifact, output_dir=args.output_dir, name=args.name)
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
