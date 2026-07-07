#!/usr/bin/env python3
"""Expand QNAP UBIFS payload archives into userspace trees.

``ubireader_extract_files`` recovers QNAP UBI volumes but leaves a second layer
of payloads under ``rootfs2/boot``.  This runner expands those payloads in a
reproducible artifact layout so Phase 3 component identification can scan the
actual userspace files.
"""

from __future__ import annotations

import argparse
import json
import lzma
import shutil
import subprocess
import tarfile
import stat
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable


def utcnow() -> str:
    return datetime.now(timezone.utc).isoformat()


def read_jsonl(path: Path) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    with path.open("r", encoding="utf-8") as handle:
        for line in handle:
            if line.strip():
                rows.append(json.loads(line))
    return rows


def write_jsonl(path: Path, rows: Iterable[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, sort_keys=True) + "\n")


def safe_extract_tar(archive: tarfile.TarFile, target: Path) -> int:
    target.mkdir(parents=True, exist_ok=True)
    root = target.resolve()
    count = 0
    for member in archive.getmembers():
        destination = (target / member.name).resolve()
        if not (destination == root or root in destination.parents):
            raise ValueError(f"tar member escapes extraction root: {member.name}")
        archive.extract(member, target)
        if member.isfile():
            count += 1
    return count


def extract_lzma_tar(path: Path, target: Path) -> int:
    with lzma.open(path, "rb") as handle, tarfile.open(fileobj=handle, mode="r:") as archive:
        return safe_extract_tar(archive, target)


def extract_rootfs2(path: Path, target: Path) -> int:
    try:
        return extract_lzma_tar(path, target)
    except lzma.LZMAError:
        if target.exists():
            shutil.rmtree(target)
        return extract_tar(path, target)


def extract_tar(path: Path, target: Path) -> int:
    with tarfile.open(path, mode="r:*") as archive:
        return safe_extract_tar(archive, target)


def run_debugfs_rdump(image: Path, target: Path, timeout: int) -> tuple[int, str]:
    target.mkdir(parents=True, exist_ok=True)
    command = ["debugfs", "-R", f"rdump / {target}", str(image)]
    result = subprocess.run(command, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout)
    return result.returncode, (result.stdout + result.stderr)[:4000]


def count_tree(path: Path) -> tuple[int, int]:
    files = 0
    size = 0
    if not path.exists():
        return 0, 0
    for item in path.rglob("*"):
        try:
            info = item.lstat()
        except OSError:
            continue
        if stat.S_ISREG(info.st_mode):
            files += 1
            size += info.st_size
    return files, size


def safe_name(value: str) -> str:
    cleaned = "".join(ch if ch.isalnum() or ch in "._-" else "_" for ch in value)
    return cleaned.strip("._")[:180] or "payload"


def process_row(row: dict[str, Any], output_root: Path, *, timeout: int, nested_qpkg: bool) -> dict[str, Any]:
    started_at = utcnow()
    ubi_index = int(row.get("ubi_index") or 0)
    record_id = str(row.get("record_id") or "")
    work_id = f"ubi_{ubi_index:06d}_{safe_name(record_id)}"
    source_root = Path(str(row.get("output_dir") or ""))
    output_dir = output_root / work_id
    shutil.rmtree(output_dir, ignore_errors=True)
    output_dir.mkdir(parents=True, exist_ok=True)

    failures: list[str] = []
    extracted_payloads: list[str] = []

    if not source_root.exists():
        failures.append(f"missing_ubi_output:{source_root}")
    else:
        rootfs2 = sorted(source_root.rglob("rootfs2.tgz"))
        if rootfs2:
            try:
                extract_rootfs2(rootfs2[0], output_dir / "rootfs2")
                extracted_payloads.append(str(rootfs2[0]))
            except Exception as exc:  # noqa: BLE001 - preserve row and continue.
                failures.append(f"rootfs2_extract_failed:{type(exc).__name__}:{exc}")
        else:
            failures.append("missing_rootfs2_tgz")

        rootfs_ext = sorted(source_root.rglob("rootfs_ext.tgz"))
        if rootfs_ext:
            try:
                ext_outer = output_dir / "rootfs_ext_outer"
                extract_tar(rootfs_ext[0], ext_outer)
                extracted_payloads.append(str(rootfs_ext[0]))
                for image in ext_outer.rglob("*.img"):
                    rc, message = run_debugfs_rdump(image, output_dir / "rootfs_ext" / image.stem, timeout)
                    if rc != 0:
                        failures.append(f"rootfs_ext_debugfs_failed:{image.name}:{message}")
            except Exception as exc:  # noqa: BLE001
                failures.append(f"rootfs_ext_failed:{type(exc).__name__}:{exc}")

        qpkg = sorted(source_root.rglob("qpkg.tar"))
        if qpkg:
            try:
                qpkg_outer = output_dir / "qpkg_outer"
                extract_tar(qpkg[0], qpkg_outer)
                extracted_payloads.append(str(qpkg[0]))
                if nested_qpkg:
                    package_root = output_dir / "qpkg_packages"
                    for package in sorted(qpkg_outer.glob("*.tgz")):
                        try:
                            extract_tar(package, package_root / safe_name(package.stem))
                        except Exception as exc:  # noqa: BLE001
                            failures.append(f"qpkg_nested_failed:{package.name}:{type(exc).__name__}:{exc}")
            except Exception as exc:  # noqa: BLE001
                failures.append(f"qpkg_outer_failed:{type(exc).__name__}:{exc}")

    files, size = count_tree(output_dir)
    if files == 0:
        status = "FAILED"
    elif failures:
        status = "PARTIAL"
    else:
        status = "FULL"

    return {
        "ubi_index": ubi_index,
        "record_id": record_id,
        "extraction_id": f"qnap_ubi_second_stage_{ubi_index:06d}",
        "job_id": f"qnap_ubi_second_stage_{ubi_index:06d}",
        "vendor": row.get("vendor") or "QNAP",
        "product": row.get("product") or "QTS",
        "model": row.get("model") or "",
        "firmware_version": row.get("firmware_version") or "",
        "release_date": row.get("release_date") or "",
        "download_url": row.get("download_url") or "",
        "firmware_path": row.get("firmware_path") or "",
        "firmware_sha256": row.get("firmware_sha256") or "",
        "source_output_dir": str(source_root),
        "output_dir": str(output_dir),
        "extraction_status": status,
        "failure_reason": "; ".join(failures),
        "filesystem_type": "QNAP_UBIFS_PAYLOADS",
        "number_of_files": files,
        "extracted_size": size,
        "started_at": started_at,
        "finished_at": utcnow(),
        "recursive_depth": 2,
        "extracted_payloads": extracted_payloads,
    }


def summarize(rows: list[dict[str, Any]], *, name: str, output_dir: Path, extraction_root: Path, results_path: Path) -> dict[str, Any]:
    statuses = Counter(str(row.get("extraction_status") or "UNKNOWN") for row in rows)
    failures = Counter(str(row.get("failure_reason") or "") for row in rows if row.get("failure_reason"))
    return {
        "name": name,
        "generated_at": utcnow(),
        "output_dir": str(output_dir),
        "extraction_root": str(extraction_root),
        "result_count": len(rows),
        "status_counts": dict(sorted(statuses.items())),
        "failure_counts": dict(failures.most_common(25)),
        "filesystem_counts": {"QNAP_UBIFS_PAYLOADS": len(rows)},
        "total_number_of_files": sum(int(row.get("number_of_files") or 0) for row in rows),
        "total_extracted_size": sum(int(row.get("extracted_size") or 0) for row in rows),
        "outputs": {
            "results_jsonl": str(results_path),
            "summary_json": str(output_dir / "extraction_manifest_run_summary.json"),
        },
    }


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input-results", required=True, type=Path)
    parser.add_argument("--output-dir", required=True, type=Path)
    parser.add_argument("--extraction-root", required=True, type=Path)
    parser.add_argument("--name", default="qnap_ubi_payload_second_stage")
    parser.add_argument("--limit", type=int)
    parser.add_argument("--timeout", type=int, default=900)
    parser.add_argument("--no-nested-qpkg", dest="nested_qpkg", action="store_false")
    parser.set_defaults(nested_qpkg=True)
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    args.output_dir.mkdir(parents=True, exist_ok=True)
    args.extraction_root.mkdir(parents=True, exist_ok=True)

    rows = read_jsonl(args.input_results)
    if args.limit is not None:
        rows = rows[: args.limit]

    result_rows: list[dict[str, Any]] = []
    results_path = args.output_dir / "extraction_results.jsonl"
    progress_path = args.output_dir / "qnap_ubi_payload_second_stage_progress.log"
    with results_path.open("w", encoding="utf-8") as result_handle, progress_path.open("w", encoding="utf-8") as progress:
        for row in rows:
            result = process_row(row, args.extraction_root, timeout=args.timeout, nested_qpkg=args.nested_qpkg)
            result_rows.append(result)
            result_handle.write(json.dumps(result, sort_keys=True) + "\n")
            result_handle.flush()
            progress.write(
                f"{utcnow()} ubi_index={result['ubi_index']} status={result['extraction_status']} "
                f"files={result['number_of_files']} size={result['extracted_size']} reason={result['failure_reason']}\n"
            )
            progress.flush()

    summary = summarize(
        result_rows,
        name=args.name,
        output_dir=args.output_dir,
        extraction_root=args.extraction_root,
        results_path=results_path,
    )
    (args.output_dir / "extraction_manifest_run_summary.json").write_text(
        json.dumps(summary, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
