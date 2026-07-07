#!/usr/bin/env python3
"""Audit QNAP escalation outputs before raw extracted trees are discarded."""

from __future__ import annotations

import argparse
import csv
import json
import os
from collections import Counter
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional


ARCHIVE_SUFFIXES = (
    ".zip",
    ".tgz",
    ".tbz",
    ".tbz2",
    ".tar",
    ".tar.gz",
    ".tar.bz2",
    ".tar.xz",
    ".qfix",
    ".qpkg",
    ".img",
    ".bin",
)

QNAP_MARKERS = {
    "qfix": ".qfix",
    "qpkg": ".qpkg",
    "qpkg_cfg": "qpkg.cfg",
    "qnap_update_pkg": "/update_pkg/",
    "tgz_payload": ".tgz",
    "tbz_payload": ".tbz",
    "ulinux_conf": "ulinux.conf",
}

USERSPACE_LANDMARKS = {
    "etc/passwd": "etc/passwd",
    "etc/init.d": "etc/init.d/",
    "bin/sh": "bin/sh",
    "bin/busybox": "bin/busybox",
    "sbin/init": "sbin/init",
    "usr/bin": "usr/bin/",
    "usr/lib": "usr/lib/",
    "lib/libc": "lib/libc",
}

COMPONENT_MARKERS = {
    "OpenSSL": ("libssl", "libcrypto", "openssl"),
    "curl": ("libcurl", "/curl", "curl."),
    "Samba": ("smbd", "nmbd", "samba", "libsmbclient", "libwbclient"),
    "BusyBox": ("busybox",),
    "zlib": ("libz.so", "zlib"),
    "SQLite": ("sqlite", "libsqlite"),
    "libxml2": ("libxml2",),
}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", required=True, help="component_manifest.jsonl or extraction_results.jsonl")
    parser.add_argument("--output-dir", required=True)
    parser.add_argument("--name", default="qnap_content_audit")
    parser.add_argument("--limit", type=int)
    parser.add_argument("--max-sample-paths", type=int, default=25)
    args = parser.parse_args()

    rows = load_jsonl(Path(args.manifest))
    if args.limit is not None:
        rows = rows[: args.limit]
    audits = [
        audit_manifest_row(row, max_sample_paths=args.max_sample_paths)
        for row in rows
    ]
    write_outputs(
        audits,
        manifest=Path(args.manifest),
        output_dir=Path(args.output_dir),
        name=args.name,
    )
    return 0


def load_jsonl(path: Path) -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []
    with path.open("r", encoding="utf-8", errors="replace") as handle:
        for line in handle:
            if line.strip():
                rows.append(json.loads(line))
    return rows


def audit_manifest_row(row: Dict[str, Any], *, max_sample_paths: int = 25) -> Dict[str, Any]:
    source_root = source_root_from_row(row)
    audit = {
        "record_id": row.get("record_id") or "",
        "vendor": row.get("vendor") or "",
        "product": row.get("product") or "",
        "model": row.get("model") or "",
        "firmware_version": row.get("firmware_version") or "",
        "extraction_status": row.get("extraction_status") or "",
        "filesystem_type": row.get("filesystem_type") or "",
        "source_root": str(source_root) if source_root else "",
        "source_exists": bool(source_root and source_root.exists()),
        "file_count": 0,
        "dir_count": 0,
        "total_size": 0,
        "elf_count": 0,
        "shared_library_count": 0,
        "archive_count": 0,
        "qnap_marker_count": 0,
        "userspace_landmark_count": 0,
        "component_marker_count": 0,
        "classification": "missing_source",
        "classification_reason": "source root is missing",
        "qnap_markers_json": "{}",
        "userspace_landmarks_json": "{}",
        "component_markers_json": "{}",
        "top_suffixes_json": "{}",
        "top_dirs_json": "{}",
        "sample_paths_json": "[]",
    }
    if not source_root or not source_root.exists():
        return audit

    files: List[str] = []
    suffixes: Counter[str] = Counter()
    top_dirs: Counter[str] = Counter()
    qnap_markers: Counter[str] = Counter()
    userspace_landmarks: Counter[str] = Counter()
    component_markers: Counter[str] = Counter()

    for current_root, dirnames, filenames in os.walk(source_root):
        audit["dir_count"] += len(dirnames)
        for filename in filenames:
            path = Path(current_root) / filename
            relative = safe_relative(source_root, path)
            lowered = relative.casefold()
            audit["file_count"] += 1
            files.append(relative)
            try:
                audit["total_size"] += path.stat().st_size
            except OSError:
                pass
            suffixes[compound_suffix(filename)] += 1
            top_dirs[first_dir(relative)] += 1
            if is_elf(path):
                audit["elf_count"] += 1
            if ".so" in filename.casefold():
                audit["shared_library_count"] += 1
            if lowered.endswith(ARCHIVE_SUFFIXES):
                audit["archive_count"] += 1
            for marker_name, needle in QNAP_MARKERS.items():
                if needle in lowered:
                    qnap_markers[marker_name] += 1
            for marker_name, needle in USERSPACE_LANDMARKS.items():
                if lowered == needle or needle in lowered:
                    userspace_landmarks[marker_name] += 1
            for component, needles in COMPONENT_MARKERS.items():
                if any(needle in lowered for needle in needles):
                    component_markers[component] += 1

    audit["qnap_marker_count"] = sum(qnap_markers.values())
    audit["userspace_landmark_count"] = len(userspace_landmarks)
    audit["component_marker_count"] = sum(component_markers.values())
    audit["qnap_markers_json"] = json.dumps(dict(qnap_markers), sort_keys=True)
    audit["userspace_landmarks_json"] = json.dumps(dict(userspace_landmarks), sort_keys=True)
    audit["component_markers_json"] = json.dumps(dict(component_markers), sort_keys=True)
    audit["top_suffixes_json"] = json.dumps(dict(suffixes.most_common(10)), sort_keys=True)
    audit["top_dirs_json"] = json.dumps(dict(top_dirs.most_common(10)), sort_keys=True)
    audit["sample_paths_json"] = json.dumps(files[:max_sample_paths], sort_keys=True)
    classification, reason = classify_audit(audit)
    audit["classification"] = classification
    audit["classification_reason"] = reason
    return audit


def source_root_from_row(row: Dict[str, Any]) -> Optional[Path]:
    value = row.get("source_root") or row.get("output_dir")
    return Path(str(value)) if value else None


def classify_audit(audit: Dict[str, Any]) -> tuple[str, str]:
    if not audit["source_exists"]:
        return "missing_source", "source root is missing"
    if int(audit["userspace_landmark_count"]) >= 3 and int(audit["elf_count"]) >= 5:
        return "userspace_rootfs", "multiple userspace landmarks and ELF files"
    if int(audit["qnap_marker_count"]) >= 3 and int(audit["userspace_landmark_count"]) == 0:
        return "qnap_package_payload", "QNAP package/update markers without rootfs landmarks"
    if int(audit["archive_count"]) >= max(3, int(audit["file_count"]) // 2):
        return "nested_archive_wrapper", "archive-like files dominate extracted output"
    if int(audit["elf_count"]) > 0 or int(audit["component_marker_count"]) > 0:
        return "partial_userspace", "some ELF/component markers but weak rootfs landmarks"
    if int(audit["file_count"]) <= 5:
        return "thin_wrapper", "very few files after extraction"
    return "unknown_payload", "no strong userspace or QNAP package signature"


def write_outputs(
    audits: List[Dict[str, Any]],
    *,
    manifest: Path,
    output_dir: Path,
    name: str,
) -> None:
    output_dir.mkdir(parents=True, exist_ok=True)
    fields = list(audits[0].keys()) if audits else []
    write_csv(output_dir / "qnap_content_audit.csv", audits, fields)
    write_jsonl(output_dir / "qnap_content_audit.jsonl", audits)

    class_counts = Counter(row["classification"] for row in audits)
    fs_counts = Counter(row["filesystem_type"] or "UNKNOWN" for row in audits)
    summary = {
        "name": name,
        "manifest": str(manifest),
        "output_dir": str(output_dir),
        "firmware_rows": len(audits),
        "source_exists": sum(1 for row in audits if row["source_exists"]),
        "classification_counts": dict(class_counts),
        "filesystem_counts": dict(fs_counts),
        "total_files": sum(int(row["file_count"]) for row in audits),
        "total_dirs": sum(int(row["dir_count"]) for row in audits),
        "total_size": sum(int(row["total_size"]) for row in audits),
        "total_elf_files": sum(int(row["elf_count"]) for row in audits),
        "total_shared_libraries": sum(int(row["shared_library_count"]) for row in audits),
        "total_archives": sum(int(row["archive_count"]) for row in audits),
        "total_qnap_markers": sum(int(row["qnap_marker_count"]) for row in audits),
        "total_userspace_landmarks": sum(int(row["userspace_landmark_count"]) for row in audits),
        "total_component_markers": sum(int(row["component_marker_count"]) for row in audits),
    }
    (output_dir / "qnap_content_audit_summary.json").write_text(
        json.dumps(summary, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    (output_dir / "qnap_content_audit.md").write_text(markdown_summary(summary), encoding="utf-8")


def write_csv(path: Path, rows: List[Dict[str, Any]], fields: List[str]) -> None:
    if not fields:
        path.write_text("", encoding="utf-8")
        return
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)


def write_jsonl(path: Path, rows: Iterable[Dict[str, Any]]) -> None:
    with path.open("w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, sort_keys=True) + "\n")


def markdown_summary(summary: Dict[str, Any]) -> str:
    lines = [
        f"# QNAP Content Audit: {summary['name']}",
        "",
        f"- Firmware rows: `{summary['firmware_rows']}`",
        f"- Existing source roots: `{summary['source_exists']}`",
        f"- Total files: `{summary['total_files']}`",
        f"- Total ELF files: `{summary['total_elf_files']}`",
        f"- Total QNAP markers: `{summary['total_qnap_markers']}`",
        f"- Total userspace landmarks: `{summary['total_userspace_landmarks']}`",
        "",
        "## Classifications",
        "",
    ]
    for label, count in sorted(summary["classification_counts"].items()):
        lines.append(f"- `{label}`: `{count}`")
    lines.append("")
    return "\n".join(lines)


def safe_relative(root: Path, path: Path) -> str:
    try:
        return path.relative_to(root).as_posix()
    except ValueError:
        return path.as_posix()


def is_elf(path: Path) -> bool:
    try:
        with path.open("rb") as handle:
            return handle.read(4) == b"\x7fELF"
    except OSError:
        return False


def compound_suffix(filename: str) -> str:
    lowered = filename.casefold()
    for suffix in (".tar.gz", ".tar.bz2", ".tar.xz", ".tbz2"):
        if lowered.endswith(suffix):
            return suffix
    suffix = Path(filename).suffix.casefold()
    return suffix or "[none]"


def first_dir(relative_path: str) -> str:
    return relative_path.split("/", 1)[0] if "/" in relative_path else "."


if __name__ == "__main__":
    raise SystemExit(main())
