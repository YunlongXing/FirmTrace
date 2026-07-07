"""Plan archive tree reindexing for legacy extracted-tree layouts."""

from __future__ import annotations

import json
import shlex
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence

from firmtrace.collection.download_runs import write_csv, write_json, write_jsonl
from firmtrace.collection.records import utc_now_iso


DEFAULT_LEGACY_ROOTS = ("extracted",)


def plan_archive_reindex(
    *,
    run_dirs: Sequence[str],
    archive_root: str,
    output_dir: str,
    name: str = "archive_reindex",
    legacy_roots: Optional[Sequence[str]] = None,
) -> Dict[str, Any]:
    """Write a deterministic reindex plan for legacy archive extracted trees.

    The plan does not move data. It generates a shell script that should be run
    on the archive node. The script defaults to ``DRY_RUN=1`` and only executes
    ``mv`` operations when the operator explicitly sets ``DRY_RUN=0``.
    """

    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    legacy_roots = tuple(legacy_roots or DEFAULT_LEGACY_ROOTS)
    rows: List[Dict[str, Any]] = []
    runs = []
    seen_destinations = set()
    for run_dir in run_dirs:
        run_path = Path(run_dir)
        result_path = _result_source(run_path)
        summary = _load_summary(run_path)
        extraction_root = summary.get("extraction_root") or ""
        run_prefix = _archive_prefix_from_run_dir(run_path) or run_path.name
        run_rows = _load_jsonl(result_path)
        run_count = 0
        for row in run_rows:
            output_dir_value = row.get("output_dir")
            if not output_dir_value:
                continue
            source_relative = _source_relative_path(Path(output_dir_value), extraction_root)
            if not source_relative:
                continue
            destination_relative = f"extracted/{run_prefix}/{source_relative}"
            if destination_relative in seen_destinations:
                continue
            seen_destinations.add(destination_relative)
            record_id = str(row.get("record_id") or Path(output_dir_value).name)
            candidates = _legacy_candidates(
                record_id=record_id,
                source_relative=source_relative,
                destination_relative=destination_relative,
                legacy_roots=legacy_roots,
            )
            rows.append(
                {
                    "run_name": run_path.name,
                    "run_dir": str(run_path),
                    "result_source": str(result_path),
                    "record_id": record_id,
                    "vendor": row.get("vendor") or "",
                    "extraction_status": row.get("extraction_status") or "",
                    "filesystem_type": row.get("filesystem_type") or "",
                    "source_relative_path": source_relative,
                    "destination_relative_path": destination_relative,
                    "legacy_candidates_json": json.dumps(candidates, sort_keys=True),
                    "legacy_candidate_count": len(candidates),
                }
            )
            run_count += 1
        runs.append(
            {
                "run_dir": str(run_path),
                "run_name": run_path.name,
                "result_source": str(result_path),
                "extraction_root": extraction_root,
                "archive_prefix": run_prefix,
                "rows": run_count,
            }
        )

    outputs = {
        "plan_json": str(out / "archive_reindex_plan.json"),
        "plan_jsonl": str(out / "archive_reindex_items.jsonl"),
        "items_csv": str(out / "archive_reindex_items.csv"),
        "script": str(out / "archive_reindex_apply.sh"),
        "markdown": str(out / "archive_reindex.md"),
    }
    plan = {
        "name": name,
        "generated_at": utc_now_iso(),
        "archive_root": archive_root,
        "output_dir": str(out),
        "run_count": len(runs),
        "item_count": len(rows),
        "legacy_roots": list(legacy_roots),
        "runs": runs,
        "outputs": outputs,
    }
    write_json(Path(outputs["plan_json"]), plan)
    write_jsonl(Path(outputs["plan_jsonl"]), rows)
    write_csv(Path(outputs["items_csv"]), rows, _fieldnames(rows))
    Path(outputs["script"]).write_text(_shell_script(archive_root, rows), encoding="utf-8")
    Path(outputs["script"]).chmod(0o755)
    Path(outputs["markdown"]).write_text(_markdown(plan), encoding="utf-8")
    return plan


def _result_source(run_dir: Path) -> Path:
    for relative in (
        "scheduled_best_results.jsonl",
        "extraction_results.jsonl",
        "cheap_pass/extraction_results.jsonl",
    ):
        path = run_dir / relative
        if path.exists():
            return path
    return run_dir / "scheduled_best_results.jsonl"


def _load_jsonl(path: Path) -> List[Dict[str, Any]]:
    if not path.exists():
        return []
    rows = []
    with path.open("r", encoding="utf-8") as handle:
        for line in handle:
            if line.strip():
                rows.append(json.loads(line))
    return rows


def _load_summary(run_dir: Path) -> Dict[str, Any]:
    for name in ("extraction_manifest_run_summary.json", "scheduled_extraction_summary.json"):
        path = run_dir / name
        if path.exists():
            return json.loads(path.read_text(encoding="utf-8"))
    return {}


def _source_relative_path(output_dir: Path, extraction_root: str) -> str:
    root = Path(extraction_root) if extraction_root else None
    try:
        if root:
            return output_dir.relative_to(root).as_posix().rstrip("/")
    except ValueError:
        pass
    return output_dir.name.rstrip("/")


def _legacy_candidates(
    *,
    record_id: str,
    source_relative: str,
    destination_relative: str,
    legacy_roots: Sequence[str],
) -> List[str]:
    candidates = []
    seen = set()
    for root in legacy_roots:
        clean_root = root.strip("/")
        for relative in (record_id, source_relative):
            candidate = f"{clean_root}/{relative.strip('/')}"
            if candidate == destination_relative or candidate in seen:
                continue
            seen.add(candidate)
            candidates.append(candidate)
    return candidates


def _archive_prefix_from_run_dir(run_dir: Path) -> Optional[str]:
    parts = run_dir.parts
    if "extraction_runs" not in parts:
        return None
    index = parts.index("extraction_runs")
    suffix = parts[index + 1 :]
    if not suffix:
        return None
    return Path(*suffix).as_posix()


def _fieldnames(rows: List[Dict[str, Any]]) -> List[str]:
    fields = []
    for row in rows:
        for key in row:
            if key not in fields:
                fields.append(key)
    return fields


def _shell_script(archive_root: str, rows: List[Dict[str, Any]]) -> str:
    lines = [
        "#!/usr/bin/env bash",
        "set -euo pipefail",
        "",
        f"ARCHIVE_ROOT=${{ARCHIVE_ROOT:-{shlex.quote(archive_root)}}}",
        "DRY_RUN=${DRY_RUN:-1}",
        "",
        "move_one() {",
        "  local destination_relative=\"$1\"",
        "  shift",
        "  local destination=\"$ARCHIVE_ROOT/$destination_relative\"",
        "  if [ -e \"$destination\" ]; then",
        "    echo \"SKIP existing $destination_relative\"",
        "    return 0",
        "  fi",
        "  local source_relative",
        "  for source_relative in \"$@\"; do",
        "    local source=\"$ARCHIVE_ROOT/$source_relative\"",
        "    if [ -e \"$source\" ]; then",
        "      echo \"MOVE $source_relative -> $destination_relative\"",
        "      if [ \"$DRY_RUN\" = \"0\" ]; then",
        "        mkdir -p \"$(dirname \"$destination\")\"",
        "        mv \"$source\" \"$destination\"",
        "      fi",
        "      return 0",
        "    fi",
        "  done",
        "  echo \"MISSING $destination_relative\"",
        "}",
        "",
    ]
    for row in rows:
        destination = row["destination_relative_path"]
        candidates = json.loads(row["legacy_candidates_json"])
        args = " ".join(shlex.quote(value) for value in [destination, *candidates])
        lines.append(f"move_one {args}")
    lines.append("")
    return "\n".join(lines)


def _markdown(plan: Dict[str, Any]) -> str:
    lines = [
        f"# Archive Reindex Plan: {plan['name']}",
        "",
        f"- Generated at: `{plan['generated_at']}`",
        f"- Archive root: `{plan['archive_root']}`",
        f"- Runs: `{plan['run_count']}`",
        f"- Items: `{plan['item_count']}`",
        f"- Legacy roots: `{', '.join(plan['legacy_roots'])}`",
        "",
        "The generated shell script defaults to `DRY_RUN=1`. Run it on the",
        "archive node and set `DRY_RUN=0` only after reviewing the printed",
        "`MOVE`, `SKIP`, and `MISSING` lines.",
        "",
        "## Outputs",
        "",
    ]
    for label, path in plan["outputs"].items():
        lines.append(f"- `{label}`: `{path}`")
    lines.append("")
    return "\n".join(lines)
