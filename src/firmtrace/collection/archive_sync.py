"""Archive synchronization planning for extraction experiments."""

from __future__ import annotations

import json
import shlex
import subprocess
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence

from firmtrace.collection.hashing import hash_file
from firmtrace.collection.records import utc_now_iso
from firmtrace.collection.download_runs import write_csv, write_json, write_jsonl


EXTRACTED_POLICIES = {"none", "failed", "sample", "failed-and-sample", "all"}
DEFAULT_RSYNC_OPTIONS = ["-aH", "--partial", "--append-verify", "--info=progress2"]


def plan_archive_sync(
    *,
    run_dir: str,
    destination: str,
    output_dir: Optional[str] = None,
    name: str = "archive_sync",
    include_firmware: bool = False,
    firmware_root: Optional[str] = None,
    include_extracted_policy: str = "none",
    extracted_root: Optional[str] = None,
    sample_size: int = 10,
    checksum: bool = False,
    rsync_delete: bool = False,
    extra_rsync_options: Optional[Sequence[str]] = None,
) -> Dict[str, Any]:
    """Create a reproducible rsync plan for an extraction run.

    The plan is intentionally executable later. By default it only includes the
    run's report directory; firmware blobs and expanded extraction trees are
    opt-in because they are much larger.
    """

    if include_extracted_policy not in EXTRACTED_POLICIES:
        raise ValueError(f"include_extracted_policy must be one of: {sorted(EXTRACTED_POLICIES)}")
    if sample_size < 0:
        raise ValueError("sample_size must be non-negative")

    run_path = Path(run_dir)
    if not run_path.exists():
        raise FileNotFoundError(f"missing run directory: {run_path}")
    out = Path(output_dir) if output_dir else run_path / "archive_sync"
    out.mkdir(parents=True, exist_ok=True)

    result_rows = _load_results(run_path)
    summary = _load_summary(run_path)
    summary_extracted_root = summary.get("extraction_root") or ""
    effective_extracted_root = extracted_root or summary_extracted_root
    extracted_archive_prefix = None
    if not extracted_root and summary_extracted_root:
        extracted_archive_prefix = _archive_prefix_from_run_dir(run_path)

    rsync_options = list(DEFAULT_RSYNC_OPTIONS)
    if checksum:
        rsync_options.append("--checksum")
    if rsync_delete:
        rsync_options.append("--delete")
    rsync_options.extend(extra_rsync_options or [])

    items: List[Dict[str, Any]] = []
    report_item = _directory_item(
        kind="report_dir",
        source=run_path,
        destination_base=destination,
        relative_path=f"reports/extraction_runs/{run_path.name}",
    )
    items.append(report_item)

    if include_firmware:
        items.extend(_firmware_items(result_rows, destination, firmware_root))

    items.extend(
        _extracted_items(
            result_rows,
            destination=destination,
            policy=include_extracted_policy,
            extracted_root=effective_extracted_root,
            archive_prefix=extracted_archive_prefix,
            sample_size=sample_size,
        )
    )

    items = _deduplicate_items(items)
    outputs = {
        "plan_json": str(out / "archive_sync_plan.json"),
        "plan_jsonl": str(out / "archive_sync_items.jsonl"),
        "items_csv": str(out / "archive_sync_items.csv"),
        "checksums_jsonl": str(out / "archive_sync_checksums.jsonl"),
        "commands_jsonl": str(out / "archive_sync_commands.jsonl"),
        "commands_sh": str(out / "archive_sync_commands.sh"),
        "firmware_files_from": str(out / "archive_sync_firmware_files.txt"),
        "extracted_files_from": str(out / "archive_sync_extracted_files.txt"),
        "markdown": str(out / "archive_sync.md"),
        "done_json": str(out / "ARCHIVE_SYNC_DONE.json"),
    }
    checksum_rows = _checksum_rows(items, report_dir=run_path, output_dir=out)
    rsync_commands = _build_rsync_commands(
        items,
        rsync_options=rsync_options,
        destination=destination,
        firmware_files_from=Path(outputs["firmware_files_from"]),
        extracted_files_from=Path(outputs["extracted_files_from"]),
    )
    plan = {
        "name": name,
        "generated_at": utc_now_iso(),
        "run_dir": str(run_path),
        "destination": destination,
        "output_dir": str(out),
        "include_firmware": include_firmware,
        "firmware_root": firmware_root,
        "include_extracted_policy": include_extracted_policy,
        "extracted_root": effective_extracted_root,
        "sample_size": sample_size,
        "checksum": checksum,
        "rsync_delete": rsync_delete,
        "rsync_options": rsync_options,
        "result_rows": len(result_rows),
        "result_source": str(_result_source(run_path)),
        "item_count": len(items),
        "file_items": sum(1 for item in items if item["source_type"] == "file"),
        "directory_items": sum(1 for item in items if item["source_type"] == "directory"),
        "estimated_source_bytes": sum(int(item.get("source_bytes") or 0) for item in items),
        "items": items,
        "rsync_commands": rsync_commands,
        "rsync_command_count": len(rsync_commands),
        "checksum_rows": len(checksum_rows),
        "execution": {"executed": False, "rsync_dry_run": False, "results": []},
        "outputs": outputs,
    }
    _write_plan_outputs(plan, checksum_rows)
    return plan


def archive_sync(
    *,
    run_dir: str,
    destination: str,
    output_dir: Optional[str] = None,
    name: str = "archive_sync",
    include_firmware: bool = False,
    firmware_root: Optional[str] = None,
    include_extracted_policy: str = "none",
    extracted_root: Optional[str] = None,
    sample_size: int = 10,
    checksum: bool = False,
    rsync_delete: bool = False,
    extra_rsync_options: Optional[Sequence[str]] = None,
    execute: bool = False,
    rsync_dry_run: bool = False,
    runner: Optional[Callable[[List[str]], subprocess.CompletedProcess[str]]] = None,
) -> Dict[str, Any]:
    """Plan and optionally execute an archive sync."""

    plan = plan_archive_sync(
        run_dir=run_dir,
        destination=destination,
        output_dir=output_dir,
        name=name,
        include_firmware=include_firmware,
        firmware_root=firmware_root,
        include_extracted_policy=include_extracted_policy,
        extracted_root=extracted_root,
        sample_size=sample_size,
        checksum=checksum,
        rsync_delete=rsync_delete,
        extra_rsync_options=extra_rsync_options,
    )
    if execute:
        execution = execute_archive_sync(plan, rsync_dry_run=rsync_dry_run, runner=runner)
        plan["execution"] = execution
        write_json(Path(plan["outputs"]["plan_json"]), plan)
        Path(plan["outputs"]["markdown"]).write_text(_markdown(plan), encoding="utf-8")
    else:
        plan["execution"] = {"executed": False, "rsync_dry_run": rsync_dry_run, "results": []}
        write_json(Path(plan["outputs"]["plan_json"]), plan)
        Path(plan["outputs"]["markdown"]).write_text(_markdown(plan), encoding="utf-8")
    return plan


def execute_archive_sync(
    plan: Dict[str, Any],
    *,
    rsync_dry_run: bool = False,
    runner: Optional[Callable[[List[str]], subprocess.CompletedProcess[str]]] = None,
) -> Dict[str, Any]:
    """Execute rsync commands in a previously generated archive sync plan."""

    run = runner or _run_subprocess
    results = []
    started_at = utc_now_iso()
    for command_row in plan["rsync_commands"]:
        prepare = _prepare_destination(command_row.get("prepare_path") or command_row["destination"], runner=run)
        if prepare is not None and prepare.returncode != 0:
            results.append(
                {
                    "kind": command_row["kind"],
                    "item_count": command_row["item_count"],
                    "source": command_row["source"],
                    "destination": command_row["destination"],
                    "returncode": prepare.returncode,
                    "stdout": _shorten(prepare.stdout or ""),
                    "stderr": _shorten(prepare.stderr or ""),
                    "stage": "prepare_destination",
                }
            )
            break
        command = list(command_row["command"])
        if rsync_dry_run and "--dry-run" not in command and "-n" not in command:
            command.insert(1, "--dry-run")
        completed = run(command)
        result = {
            "kind": command_row["kind"],
            "item_count": command_row["item_count"],
            "source": command_row["source"],
            "destination": command_row["destination"],
            "returncode": completed.returncode,
            "stdout": _shorten(completed.stdout or ""),
            "stderr": _shorten(completed.stderr or ""),
            "stage": "rsync",
        }
        results.append(result)
        if completed.returncode != 0:
            break

    finished_at = utc_now_iso()
    success = all(result["returncode"] == 0 for result in results) and len(results) == len(plan["rsync_commands"])
    execution = {
        "executed": True,
        "rsync_dry_run": rsync_dry_run,
        "started_at": started_at,
        "finished_at": finished_at,
        "success": success,
        "results": results,
    }
    if success and not rsync_dry_run:
        done = {
            "name": plan["name"],
            "run_dir": plan["run_dir"],
            "destination": plan["destination"],
            "item_count": plan["item_count"],
            "generated_at": finished_at,
            "plan_json": plan["outputs"]["plan_json"],
        }
        write_json(Path(plan["outputs"]["done_json"]), done)
    return execution


def _firmware_items(
    rows: List[Dict[str, Any]],
    destination: str,
    firmware_root: Optional[str],
) -> List[Dict[str, Any]]:
    items = []
    seen = set()
    root = Path(firmware_root) if firmware_root else None
    for row in rows:
        source = row.get("firmware_path")
        if not source or source in seen:
            continue
        seen.add(source)
        path = Path(source)
        if not path.exists():
            continue
        relative = _relative_to_root(path, root)
        item = _file_item(
            kind="firmware_blob",
            source=path,
            destination_base=destination,
            relative_path=f"firmware_blobs/{relative.as_posix()}",
        )
        item["record_id"] = row.get("record_id")
        item["job_id"] = row.get("job_id")
        item["vendor"] = row.get("vendor")
        item["metadata_sha256"] = row.get("firmware_sha256") or row.get("actual_sha256")
        if root:
            item["source_root"] = str(root)
            item["source_relative_path"] = relative.as_posix()
        items.append(item)
    return items


def _extracted_items(
    rows: List[Dict[str, Any]],
    *,
    destination: str,
    policy: str,
    extracted_root: str,
    archive_prefix: Optional[str],
    sample_size: int,
) -> List[Dict[str, Any]]:
    if policy == "none":
        return []
    selected: List[Dict[str, Any]] = []
    if policy in {"failed", "failed-and-sample"}:
        selected.extend(row for row in rows if row.get("extraction_status") == "FAILED")
    if policy in {"sample", "failed-and-sample"} and sample_size:
        selected.extend(_sample_success_rows(rows, sample_size))
    if policy == "all":
        selected.extend(row for row in rows if row.get("output_dir"))

    root = Path(extracted_root) if extracted_root else None
    items = []
    seen = set()
    for row in selected:
        source = row.get("output_dir")
        if not source or source in seen:
            continue
        seen.add(source)
        path = Path(source)
        if not path.exists():
            continue
        relative = _relative_to_root(path, root)
        archive_relative = relative.as_posix()
        if archive_prefix:
            archive_relative = f"{archive_prefix.rstrip('/')}/{archive_relative}"
        item = _directory_item(
            kind="extracted_tree",
            source=path,
            destination_base=destination,
            relative_path=f"extracted/{archive_relative}",
        )
        item["record_id"] = row.get("record_id")
        item["job_id"] = row.get("job_id")
        item["vendor"] = row.get("vendor")
        item["extraction_status"] = row.get("extraction_status")
        if root and _is_relative_to(path, root):
            item["source_root"] = str(root)
            item["source_relative_path"] = path.relative_to(root).as_posix()
        if archive_prefix:
            item["archive_relative_root"] = archive_prefix.rstrip("/")
        items.append(item)
    return items


def _sample_success_rows(rows: List[Dict[str, Any]], sample_size: int) -> List[Dict[str, Any]]:
    successes = [row for row in rows if row.get("extraction_status") in {"FULL", "PARTIAL"} and row.get("output_dir")]
    by_vendor: Dict[str, List[Dict[str, Any]]] = {}
    for row in successes:
        by_vendor.setdefault(str(row.get("vendor") or "UNKNOWN"), []).append(row)
    selected = []
    vendors = sorted(by_vendor)
    while len(selected) < sample_size and any(by_vendor.values()):
        for vendor in vendors:
            if len(selected) >= sample_size:
                break
            if by_vendor[vendor]:
                selected.append(by_vendor[vendor].pop(0))
    return selected


def _file_item(kind: str, source: Path, destination_base: str, relative_path: str) -> Dict[str, Any]:
    destination_path = _remote_join(destination_base, relative_path)
    return {
        "kind": kind,
        "source_type": "file",
        "source_path": str(source),
        "source_exists": source.exists(),
        "source_bytes": source.stat().st_size if source.exists() else 0,
        "relative_path": relative_path,
        "destination_path": destination_path,
        "rsync_destination": _remote_parent(destination_path),
    }


def _directory_item(kind: str, source: Path, destination_base: str, relative_path: str) -> Dict[str, Any]:
    destination_path = _remote_join(destination_base, relative_path)
    return {
        "kind": kind,
        "source_type": "directory",
        "source_path": str(source),
        "source_exists": source.exists(),
        "source_bytes": _directory_size(source) if source.exists() else 0,
        "relative_path": relative_path,
        "destination_path": destination_path,
        "rsync_destination": destination_path,
    }


def _rsync_command(item: Dict[str, Any], options: Sequence[str]) -> List[str]:
    source = item["source_path"]
    if item["source_type"] == "directory":
        source = source.rstrip("/") + "/"
    return ["rsync", *options, source, item["rsync_destination"].rstrip("/") + "/"]


def _build_rsync_commands(
    items: List[Dict[str, Any]],
    *,
    rsync_options: Sequence[str],
    destination: str,
    firmware_files_from: Path,
    extracted_files_from: Path,
) -> List[Dict[str, Any]]:
    commands: List[Dict[str, Any]] = []
    firmware_items = [item for item in items if item["kind"] == "firmware_blob" and item.get("source_root")]
    firmware_sources = sorted({item["source_root"] for item in firmware_items})
    batched_firmware = set()
    if firmware_items and len(firmware_sources) == 1:
        firmware_files_from.write_text(
            "\n".join(sorted(item["source_relative_path"] for item in firmware_items)) + "\n",
            encoding="utf-8",
        )
        source_root = firmware_sources[0].rstrip("/") + "/"
        archive_firmware_root = _remote_join(destination, "firmware_blobs").rstrip("/") + "/"
        commands.append(
            {
                "kind": "firmware_blobs",
                "item_count": len(firmware_items),
                "source": source_root,
                "destination": archive_firmware_root,
                "prepare_path": archive_firmware_root.rstrip("/"),
                "command": [
                    "rsync",
                    *rsync_options,
                    "--files-from",
                    str(firmware_files_from),
                    source_root,
                    archive_firmware_root,
                ],
            }
        )
        batched_firmware = {item["source_path"] for item in firmware_items}

    extracted_items = [item for item in items if item["kind"] == "extracted_tree" and item.get("source_root")]
    extracted_sources = sorted({item["source_root"] for item in extracted_items})
    extracted_archive_roots = sorted({item.get("archive_relative_root", "") for item in extracted_items})
    batched_extracted = set()
    if extracted_items and len(extracted_sources) == 1 and len(extracted_archive_roots) == 1:
        extracted_files_from.write_text(
            "\n".join(sorted(item["source_relative_path"].rstrip("/") + "/" for item in extracted_items)) + "\n",
            encoding="utf-8",
        )
        source_root = extracted_sources[0].rstrip("/") + "/"
        extracted_destination_relative = "extracted"
        if extracted_archive_roots[0]:
            extracted_destination_relative = f"extracted/{extracted_archive_roots[0]}"
        archive_extracted_root = _remote_join(destination, extracted_destination_relative).rstrip("/") + "/"
        commands.append(
            {
                "kind": "extracted_trees",
                "item_count": len(extracted_items),
                "source": source_root,
                "destination": archive_extracted_root,
                "prepare_path": archive_extracted_root.rstrip("/"),
                "command": [
                    "rsync",
                    *_recursive_files_from_options(rsync_options),
                    "--files-from",
                    str(extracted_files_from),
                    source_root,
                    archive_extracted_root,
                ],
            }
        )
        batched_extracted = {item["source_path"] for item in extracted_items}

    for item in items:
        if item["source_path"] in batched_firmware or item["source_path"] in batched_extracted:
            continue
        commands.append(
            {
                "kind": item["kind"],
                "item_count": 1,
                "source": item["source_path"],
                "destination": item["destination_path"],
                "prepare_path": _prepare_path_for_item(item),
                "command": _rsync_command(item, rsync_options),
            }
        )
    return commands


def _recursive_files_from_options(rsync_options: Sequence[str]) -> List[str]:
    options = list(rsync_options)
    if not any(option in {"-r", "--recursive"} for option in options):
        options.append("--recursive")
    return options


def _prepare_path_for_item(item: Dict[str, Any]) -> str:
    if item["source_type"] == "directory":
        return item["destination_path"]
    return _remote_parent(item["destination_path"])


def _checksum_rows(items: List[Dict[str, Any]], *, report_dir: Path, output_dir: Path) -> List[Dict[str, Any]]:
    rows = []
    for item in items:
        if item["kind"] == "report_dir":
            for path in sorted(report_dir.rglob("*")):
                if not path.is_file() or _is_relative_to(path, output_dir):
                    continue
                rows.append(_checksum_row(path, item, _relative_to_root(path, report_dir)))
        elif item["source_type"] == "file":
            path = Path(item["source_path"])
            if path.exists():
                checksum = item.get("metadata_sha256") or hash_file(path).sha256
                rows.append(
                    {
                        "kind": item["kind"],
                        "source_path": str(path),
                        "relative_path": item["relative_path"],
                        "destination_path": item["destination_path"],
                        "sha256": checksum,
                        "sha256_source": "metadata" if item.get("metadata_sha256") else "computed",
                        "file_size": path.stat().st_size,
                    }
                )
    return rows


def _checksum_row(path: Path, item: Dict[str, Any], relative: Path) -> Dict[str, Any]:
    return {
        "kind": item["kind"],
        "source_path": str(path),
        "relative_path": _remote_join(item["relative_path"], relative.as_posix()),
        "destination_path": _remote_join(item["destination_path"], relative.as_posix()),
        "sha256": hash_file(path).sha256,
        "sha256_source": "computed",
        "file_size": path.stat().st_size,
    }


def _write_plan_outputs(plan: Dict[str, Any], checksum_rows: List[Dict[str, Any]]) -> None:
    outputs = plan["outputs"]
    write_json(Path(outputs["plan_json"]), plan)
    write_jsonl(Path(outputs["plan_jsonl"]), plan["items"])
    write_jsonl(Path(outputs["commands_jsonl"]), plan["rsync_commands"])
    Path(outputs["firmware_files_from"]).touch(exist_ok=True)
    Path(outputs["extracted_files_from"]).touch(exist_ok=True)
    item_rows = [_csv_safe(item) for item in plan["items"]]
    write_csv(Path(outputs["items_csv"]), item_rows, _fieldnames(item_rows))
    write_jsonl(Path(outputs["checksums_jsonl"]), checksum_rows)
    commands = ["#!/usr/bin/env bash", "set -euo pipefail", ""]
    for command_row in plan["rsync_commands"]:
        prepare = _prepare_command(command_row.get("prepare_path") or command_row["destination"])
        if prepare:
            commands.append(shlex.join(prepare))
        commands.append(shlex.join(command_row["command"]))
    commands.append("")
    Path(outputs["commands_sh"]).write_text("\n".join(commands), encoding="utf-8")
    Path(outputs["commands_sh"]).chmod(0o755)
    Path(outputs["markdown"]).write_text(_markdown(plan), encoding="utf-8")


def _markdown(plan: Dict[str, Any]) -> str:
    lines = [
        f"# Archive Sync: {plan['name']}",
        "",
        f"- Generated at: `{plan['generated_at']}`",
        f"- Run directory: `{plan['run_dir']}`",
        f"- Destination: `{plan['destination']}`",
        f"- Items: `{plan['item_count']}`",
        f"- Rsync commands: `{plan['rsync_command_count']}`",
        f"- Estimated source bytes: `{plan['estimated_source_bytes']}`",
        f"- Include firmware: `{plan['include_firmware']}`",
        f"- Extracted policy: `{plan['include_extracted_policy']}`",
        f"- Checksum rsync: `{plan['checksum']}`",
        "",
        "## Items",
        "",
        "| Kind | Type | Bytes | Source | Destination |",
        "|---|---|---:|---|---|",
    ]
    for item in plan["items"]:
        lines.append(
            f"| {item['kind']} | {item['source_type']} | {item['source_bytes']} | "
            f"`{item['source_path']}` | `{item['destination_path']}` |"
        )
    execution = plan.get("execution")
    if execution:
        lines.extend(["", "## Execution", ""])
        lines.append(f"- Executed: `{execution.get('executed')}`")
        if execution.get("executed"):
            lines.append(f"- Success: `{execution.get('success')}`")
            lines.append(f"- Dry run: `{execution.get('rsync_dry_run')}`")
    lines.extend(["", "## Outputs", ""])
    for label, path in plan["outputs"].items():
        lines.append(f"- `{label}`: `{path}`")
    lines.append("")
    return "\n".join(lines)


def _deduplicate_items(items: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    output = []
    seen = set()
    for item in items:
        key = (item["kind"], item["source_path"], item["destination_path"])
        if key in seen:
            continue
        seen.add(key)
        output.append(item)
    return output


def _load_results(run_dir: Path) -> List[Dict[str, Any]]:
    path = _result_source(run_dir)
    if not path.exists():
        return []
    rows = []
    with path.open("r", encoding="utf-8") as handle:
        for line in handle:
            if line.strip():
                rows.append(json.loads(line))
    return rows


def _result_source(run_dir: Path) -> Path:
    for relative in (
        "scheduled_best_results.jsonl",
        "extraction_results.jsonl",
        "cheap_pass/extraction_results.jsonl",
    ):
        path = run_dir / relative
        if path.exists():
            return path
    return run_dir / "extraction_results.jsonl"


def _load_summary(run_dir: Path) -> Dict[str, Any]:
    for name in ("extraction_manifest_run_summary.json", "scheduled_extraction_summary.json"):
        path = run_dir / name
        if path.exists():
            return json.loads(path.read_text(encoding="utf-8"))
    return {}


def _archive_prefix_from_run_dir(run_dir: Path) -> Optional[str]:
    parts = run_dir.parts
    if "extraction_runs" not in parts:
        return None
    index = parts.index("extraction_runs")
    suffix = parts[index + 1 :]
    if not suffix:
        return None
    return Path(*suffix).as_posix()


def _directory_size(path: Path) -> int:
    total = 0
    for child in path.rglob("*"):
        if child.is_file():
            try:
                total += child.stat().st_size
            except OSError:
                continue
    return total


def _relative_to_root(path: Path, root: Optional[Path]) -> Path:
    if root:
        try:
            return path.relative_to(root)
        except ValueError:
            pass
    if path.is_absolute():
        return Path(path.name)
    return path


def _remote_join(base: str, *parts: str) -> str:
    output = base.rstrip("/")
    for part in parts:
        clean = str(part).strip("/")
        if clean:
            output += "/" + clean
    return output


def _remote_parent(path: str) -> str:
    return path.rsplit("/", 1)[0] if "/" in path else "."


def _prepare_destination(
    destination: str,
    *,
    runner: Callable[[List[str]], subprocess.CompletedProcess[str]],
) -> Optional[subprocess.CompletedProcess[str]]:
    command = _prepare_command(destination)
    if command is None:
        Path(destination).mkdir(parents=True, exist_ok=True)
        return None
    return runner(command)


def _prepare_command(destination: str) -> Optional[List[str]]:
    remote = _split_remote_destination(destination)
    if remote is None:
        return None
    host, path = remote
    return ["ssh", host, "mkdir", "-p", path]


def _split_remote_destination(destination: str) -> Optional[tuple[str, str]]:
    if destination.startswith("/") or ":" not in destination:
        return None
    host, path = destination.split(":", 1)
    if not host or "/" in host or not path.startswith("/"):
        return None
    return host, path.rstrip("/") or "/"


def _is_relative_to(path: Path, root: Path) -> bool:
    try:
        path.relative_to(root)
        return True
    except ValueError:
        return False


def _csv_safe(row: Dict[str, Any]) -> Dict[str, Any]:
    output = dict(row)
    for key, value in list(output.items()):
        if isinstance(value, (dict, list)):
            output[key] = json.dumps(value, sort_keys=True)
    return output


def _fieldnames(rows: List[Dict[str, Any]]) -> List[str]:
    names: List[str] = []
    for row in rows:
        for key in row:
            if key not in names:
                names.append(key)
    return names


def _run_subprocess(command: List[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(command, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)


def _shorten(value: str, limit: int = 4000) -> str:
    if len(value) <= limit:
        return value
    head = value[: limit // 2]
    tail = value[-limit // 2 :]
    return head + "\n...[truncated]...\n" + tail
