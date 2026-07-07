"""QNAP inner payload second-stage extraction helpers.

QNAP firmware commonly arrives as an outer ZIP that contains either a QFIX
shell wrapper or an encrypted ``.img`` container.  The generic archive pass can
unpack the ZIP, but it often stops before the payload that contains the files
useful for component identification.  This module handles those vendor-specific
containers without executing vendor scripts.
"""

from __future__ import annotations

import csv
import json
import os
from dataclasses import dataclass, field
from pathlib import Path
import re
import shutil
import struct
import subprocess
import tarfile
from typing import Any, Dict, Iterable, List, Optional, Sequence
import zipfile

from firmtrace.collection.hashing import hash_file
from firmtrace.collection.records import utc_now_iso
from firmtrace.extraction.records import EXTRACTION_FAILED, EXTRACTION_FULL, EXTRACTION_PARTIAL
from firmtrace.extraction.stats import success_rate


QNAP_FOOTER_MAGIC = b"icpnas"
QNAP_PC1_KEYS = ("QNAPNASVERSION4", "QNAPNASVERSION5")
QFIX_DD_RE = re.compile(rb"dd\s+if=\$\{?0\}?\s+bs=(\d+)\s+skip=(\d+)")

RESULT_FIELDS = [
    "record_id",
    "job_id",
    "vendor",
    "product",
    "model",
    "firmware_version",
    "release_date",
    "firmware_path",
    "firmware_sha256",
    "output_dir",
    "extraction_status",
    "failure_reason",
    "filesystem_type",
    "number_of_files",
    "extracted_size",
    "started_at",
    "finished_at",
    "qnap_candidates_found",
    "qnap_qfix_payloads",
    "qnap_encrypted_images",
    "qnap_decrypted_images",
    "qnap_deferred_payloads",
]


@dataclass
class QnapFooter:
    """Metadata footer embedded in encrypted QNAP ``.img`` payloads."""

    encrypted_len: int
    model: str
    version: str
    release_date: str
    build: str
    offset: int

    def to_dict(self) -> Dict[str, Any]:
        return {
            "encrypted_len": self.encrypted_len,
            "model": self.model,
            "version": self.version,
            "release_date": self.release_date,
            "build": self.build,
            "offset": self.offset,
        }


@dataclass
class QnapInnerExtractionSummary:
    """Summary of QNAP-specific second-stage extraction for one firmware."""

    candidates_found: int = 0
    qfix_payloads: int = 0
    encrypted_images: int = 0
    decrypted_images: int = 0
    deferred_payloads: int = 0
    extracted_files: int = 0
    extracted_size: int = 0
    outputs: List[str] = field(default_factory=list)
    failures: List[str] = field(default_factory=list)
    detections: List[Dict[str, Any]] = field(default_factory=list)
    tool_versions: Dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "candidates_found": self.candidates_found,
            "qfix_payloads": self.qfix_payloads,
            "encrypted_images": self.encrypted_images,
            "decrypted_images": self.decrypted_images,
            "deferred_payloads": self.deferred_payloads,
            "extracted_files": self.extracted_files,
            "extracted_size": self.extracted_size,
            "outputs": self.outputs,
            "failures": self.failures,
            "detections": self.detections,
            "tool_versions": self.tool_versions,
        }


class QnapInnerPayloadExtractor:
    """Extract QNAP QFIX and encrypted IMG payloads from firmware archives."""

    def __init__(self, pc1_path: Optional[str | Path] = None, keys: Sequence[str] = QNAP_PC1_KEYS) -> None:
        self.pc1_path = _resolve_pc1(pc1_path)
        self.keys = tuple(keys)

    def extract(self, firmware_path: Path, output_dir: Path) -> QnapInnerExtractionSummary:
        firmware_path = Path(firmware_path)
        output_dir = Path(output_dir)
        output_dir.mkdir(parents=True, exist_ok=True)
        summary = QnapInnerExtractionSummary()
        if self.pc1_path:
            summary.tool_versions["qnap_pc1"] = str(self.pc1_path)

        payload_dir = output_dir / "_payloads"
        if zipfile.is_zipfile(firmware_path):
            with zipfile.ZipFile(firmware_path) as archive:
                for info in archive.infolist():
                    if info.is_dir():
                        continue
                    name = Path(info.filename).name
                    if not _is_qnap_candidate(name):
                        continue
                    payload_path = payload_dir / _safe_name(name)
                    payload_path.parent.mkdir(parents=True, exist_ok=True)
                    with archive.open(info) as src, payload_path.open("wb") as dst:
                        shutil.copyfileobj(src, dst, length=1024 * 1024)
                    _extract_payload(payload_path, output_dir, summary, self.pc1_path, self.keys)
        elif _is_qnap_candidate(firmware_path.name):
            _extract_payload(firmware_path, output_dir, summary, self.pc1_path, self.keys)

        _refresh_counts(output_dir, summary)
        return summary


def run_qnap_inner_manifest(
    *,
    manifest_path: str,
    output_dir: str,
    extraction_root: str,
    name: str = "qnap_inner_payload_extraction",
    vendor: Optional[str] = "QNAP",
    record_ids: Optional[Sequence[str]] = None,
    limit: Optional[int] = None,
    sample_strategy: str = "first",
    pc1_path: Optional[str] = None,
) -> Dict[str, Any]:
    """Run QNAP second-stage extraction for rows in an extraction input manifest."""

    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    extraction_root_path = Path(extraction_root)
    extraction_root_path.mkdir(parents=True, exist_ok=True)

    all_rows = _load_jsonl(Path(manifest_path))
    selected = _select_rows(
        all_rows,
        vendor=vendor,
        record_ids=set(record_ids or []),
        limit=limit,
        sample_strategy=sample_strategy,
    )
    extractor = QnapInnerPayloadExtractor(pc1_path=pc1_path)
    outputs = {
        "summary_json": str(out / "qnap_inner_extraction_summary.json"),
        "results_jsonl": str(out / "extraction_results.jsonl"),
        "results_csv": str(out / "extraction_results.csv"),
        "selected_manifest_jsonl": str(out / "selected_manifest.jsonl"),
        "selected_manifest_csv": str(out / "selected_manifest.csv"),
        "vendor_success_csv": str(out / "extraction_success_by_vendor.csv"),
        "failures_csv": str(out / "extraction_failures.csv"),
        "markdown": str(out / "qnap_inner_extraction.md"),
    }

    started_at = utc_now_iso()
    result_rows: List[Dict[str, Any]] = []
    with Path(outputs["results_jsonl"]).open("w", encoding="utf-8") as handle:
        for index, manifest_row in enumerate(selected, start=1):
            row = _run_one(index, manifest_row, extraction_root_path, extractor)
            result_rows.append(row)
            handle.write(json.dumps(row, sort_keys=True) + "\n")
            handle.flush()

    finished_at = utc_now_iso()
    vendor_rows = success_rate(result_rows, "vendor")
    failure_rows = [
        {
            "record_id": row.get("record_id"),
            "job_id": row.get("job_id"),
            "vendor": row.get("vendor"),
            "model": row.get("model"),
            "firmware_path": row.get("firmware_path"),
            "failure_reason": row.get("failure_reason"),
        }
        for row in result_rows
        if row.get("extraction_status") == EXTRACTION_FAILED
    ]
    report = {
        "name": name,
        "generated_at": finished_at,
        "started_at": started_at,
        "finished_at": finished_at,
        "manifest_path": str(Path(manifest_path)),
        "output_dir": str(out),
        "extraction_root": str(extraction_root_path),
        "filters": {
            "vendor": vendor,
            "record_ids": list(record_ids or []),
            "limit": limit,
            "sample_strategy": sample_strategy,
        },
        "execution": {
            "pc1_path": str(extractor.pc1_path) if extractor.pc1_path else None,
        },
        "input_record_rows": len(all_rows),
        "selected_record_rows": len(selected),
        "attempted_record_rows": len(result_rows),
        "full": sum(1 for row in result_rows if row["extraction_status"] == EXTRACTION_FULL),
        "partial": sum(1 for row in result_rows if row["extraction_status"] == EXTRACTION_PARTIAL),
        "failed": sum(1 for row in result_rows if row["extraction_status"] == EXTRACTION_FAILED),
        "success_rate": _success_rate(result_rows),
        "total_number_of_files": sum(int(row["number_of_files"] or 0) for row in result_rows),
        "total_extracted_size": sum(int(row["extracted_size"] or 0) for row in result_rows),
        "qnap_decrypted_images": sum(int(row["qnap_decrypted_images"] or 0) for row in result_rows),
        "qnap_qfix_payloads": sum(int(row["qnap_qfix_payloads"] or 0) for row in result_rows),
        "qnap_deferred_payloads": sum(int(row["qnap_deferred_payloads"] or 0) for row in result_rows),
        "vendor_success": vendor_rows,
        "outputs": outputs,
    }

    _write_json(Path(outputs["summary_json"]), report)
    _write_jsonl(Path(outputs["selected_manifest_jsonl"]), selected)
    _write_csv(Path(outputs["selected_manifest_csv"]), selected)
    _write_csv(Path(outputs["results_csv"]), [_csv_safe(row) for row in result_rows], RESULT_FIELDS)
    _write_csv(Path(outputs["vendor_success_csv"]), vendor_rows)
    _write_csv(Path(outputs["failures_csv"]), failure_rows)
    Path(outputs["markdown"]).write_text(_markdown(report), encoding="utf-8")
    return report


def parse_qnap_footer(path: Path) -> Optional[QnapFooter]:
    """Parse the ``icpnas`` footer from a QNAP encrypted IMG file."""

    path = Path(path)
    if not path.exists() or path.stat().st_size < 74:
        return None
    read_size = min(path.stat().st_size, 4096)
    with path.open("rb") as handle:
        handle.seek(path.stat().st_size - read_size)
        tail = handle.read(read_size)
    relative = tail.rfind(QNAP_FOOTER_MAGIC)
    if relative < 0 or relative + 74 > len(tail):
        return None
    offset = path.stat().st_size - read_size + relative
    footer = tail[relative:relative + 74]
    return QnapFooter(
        encrypted_len=struct.unpack("<i", footer[6:10])[0],
        model=_c_string(footer[10:26]),
        version=_c_string(footer[26:42]),
        release_date=_c_string(footer[42:58]),
        build=_c_string(footer[58:74]),
        offset=offset,
    )


def _run_one(
    index: int,
    manifest_row: Dict[str, Any],
    extraction_root: Path,
    extractor: QnapInnerPayloadExtractor,
) -> Dict[str, Any]:
    started_at = utc_now_iso()
    firmware_path = Path(str(manifest_row.get("target_path") or ""))
    record_id = str(manifest_row.get("record_id") or firmware_path.stem)
    output_dir = extraction_root / _safe_name(record_id)
    failures: List[str] = []
    if not firmware_path.exists():
        summary = QnapInnerExtractionSummary(failures=["firmware file does not exist"])
        firmware_sha256 = None
    else:
        firmware_sha256 = hash_file(firmware_path).sha256
        try:
            summary = extractor.extract(firmware_path, output_dir)
        except Exception as exc:  # pragma: no cover - defensive artifact preservation
            summary = QnapInnerExtractionSummary(
                failures=[f"qnap_inner_exception:{type(exc).__name__}:{exc}"]
            )
    failures.extend(summary.failures)
    if summary.extracted_files == 0:
        status = EXTRACTION_FAILED
        if not failures:
            failures.append("no QNAP inner payload extracted")
    elif failures:
        status = EXTRACTION_PARTIAL
    else:
        status = EXTRACTION_FULL
    return {
        "extraction_index": index,
        "record_id": record_id,
        "job_id": manifest_row.get("job_id"),
        "vendor": manifest_row.get("vendor"),
        "product": manifest_row.get("product"),
        "model": manifest_row.get("model"),
        "firmware_version": manifest_row.get("firmware_version"),
        "release_date": manifest_row.get("release_date"),
        "download_url": manifest_row.get("download_url"),
        "materialization_status": manifest_row.get("materialization_status"),
        "actual_file_size": manifest_row.get("actual_file_size"),
        "expected_file_size": manifest_row.get("expected_file_size"),
        "source_run_dir": manifest_row.get("source_run_dir"),
        "firmware_path": str(firmware_path),
        "firmware_sha256": firmware_sha256,
        "output_dir": str(output_dir),
        "extraction_status": status,
        "failure_reason": "; ".join(failures) if failures else None,
        "filesystem_type": "QNAP_INNER",
        "number_of_files": summary.extracted_files,
        "extracted_size": summary.extracted_size,
        "started_at": started_at,
        "finished_at": utc_now_iso(),
        "binwalk_used": False,
        "recursive_depth": 1,
        "extraction_id": "",
        "qnap_candidates_found": summary.candidates_found,
        "qnap_qfix_payloads": summary.qfix_payloads,
        "qnap_encrypted_images": summary.encrypted_images,
        "qnap_decrypted_images": summary.decrypted_images,
        "qnap_deferred_payloads": summary.deferred_payloads,
        "qnap_inner_metadata": summary.to_dict(),
    }


def _extract_payload(
    payload_path: Path,
    output_dir: Path,
    summary: QnapInnerExtractionSummary,
    pc1_path: Optional[Path],
    keys: Sequence[str],
) -> None:
    summary.candidates_found += 1
    lower = payload_path.name.lower()
    if lower.endswith(".qfix") or _starts_with(payload_path, b"#!/"):
        _extract_qfix(payload_path, output_dir, summary)
        return
    if lower.endswith(".img") or parse_qnap_footer(payload_path):
        _extract_img(payload_path, output_dir, summary, pc1_path, keys)
        return
    summary.deferred_payloads += 1
    summary.detections.append({"path": str(payload_path), "kind": "qnap_unknown_payload"})


def _extract_qfix(payload_path: Path, output_dir: Path, summary: QnapInnerExtractionSummary) -> None:
    script_head = payload_path.read_bytes()[:4096]
    match = QFIX_DD_RE.search(script_head)
    offset = int(match.group(1)) * int(match.group(2)) if match else _first_gzip_offset(payload_path)
    if offset is None:
        summary.failures.append(f"QFIX payload offset not found: {payload_path}")
        return
    target = output_dir / f"{payload_path.name}.qfix.extracted"
    try:
        with payload_path.open("rb") as handle:
            handle.seek(offset)
            with tarfile.open(fileobj=handle, mode="r:gz") as archive:
                _safe_extract_tar(archive, target)
        summary.qfix_payloads += 1
        summary.outputs.append(str(target))
        summary.detections.append({"path": str(payload_path), "kind": "qfix", "payload_offset": offset})
    except Exception as exc:
        summary.failures.append(f"QFIX extraction failed for {payload_path}: {type(exc).__name__}:{exc}")


def _extract_img(
    payload_path: Path,
    output_dir: Path,
    summary: QnapInnerExtractionSummary,
    pc1_path: Optional[Path],
    keys: Sequence[str],
) -> None:
    footer = parse_qnap_footer(payload_path)
    if not footer:
        summary.deferred_payloads += 1
        summary.detections.append({"path": str(payload_path), "kind": "qnap_img_without_footer"})
        return
    summary.encrypted_images += 1
    summary.detections.append({"path": str(payload_path), "kind": "qnap_encrypted_img", "footer": footer.to_dict()})
    if not pc1_path:
        summary.failures.append(f"QNAP PC1 helper unavailable for encrypted image: {payload_path}")
        return
    decrypted = _decrypt_with_pc1(payload_path, output_dir, pc1_path, keys)
    if not decrypted:
        summary.failures.append(f"QNAP PC1 decrypt did not produce a gzip tarball: {payload_path}")
        return
    target = output_dir / f"{payload_path.name}.tgz.extracted"
    try:
        with tarfile.open(decrypted, mode="r:gz") as archive:
            _safe_extract_tar(archive, target)
        summary.decrypted_images += 1
        summary.outputs.append(str(target))
    except Exception as exc:
        summary.failures.append(f"QNAP decrypted IMG extraction failed for {payload_path}: {type(exc).__name__}:{exc}")


def _decrypt_with_pc1(
    payload_path: Path,
    output_dir: Path,
    pc1_path: Path,
    keys: Sequence[str],
) -> Optional[Path]:
    decrypt_dir = output_dir / "_decrypted"
    decrypt_dir.mkdir(parents=True, exist_ok=True)
    for key in keys:
        target = decrypt_dir / f"{payload_path.name}.{key}.tgz"
        command = [str(pc1_path), "d", key, str(payload_path), str(target)]
        result = subprocess.run(command, text=True, capture_output=True, timeout=900)
        if result.returncode == 0 and _starts_with(target, b"\x1f\x8b\x08"):
            return target
        if target.exists():
            target.unlink()
    return None


def _safe_extract_tar(archive: tarfile.TarFile, target: Path) -> None:
    target.mkdir(parents=True, exist_ok=True)
    root = target.resolve()
    for member in archive.getmembers():
        destination = (target / member.name).resolve()
        if not str(destination).startswith(str(root)):
            raise ValueError(f"tar member escapes extraction root: {member.name}")
        archive.extract(member, target)


def _refresh_counts(output_dir: Path, summary: QnapInnerExtractionSummary) -> None:
    files = [path for path in output_dir.rglob("*") if path.is_file()]
    summary.extracted_files = len(files)
    summary.extracted_size = sum(path.stat().st_size for path in files)
    for path in files:
        if path.suffix.lower() in {".ubi", ".ubifs"}:
            summary.deferred_payloads += 1
            summary.detections.append({"path": str(path), "kind": "qnap_deferred_ubi"})


def _resolve_pc1(pc1_path: Optional[str | Path]) -> Optional[Path]:
    candidates: List[Optional[str]] = [str(pc1_path) if pc1_path else None, os.environ.get("FIRMTRACE_QNAP_PC1")]
    path_candidate = shutil.which("PC1") or shutil.which("pc1")
    candidates.append(path_candidate)
    for candidate in candidates:
        if not candidate:
            continue
        path = Path(candidate)
        if path.exists() and os.access(path, os.X_OK):
            return path
    return None


def _is_qnap_candidate(name: str) -> bool:
    lower = name.lower()
    return lower.endswith((".qfix", ".img"))


def _safe_name(name: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]+", "_", name).strip("._") or "firmware"


def _starts_with(path: Path, prefix: bytes) -> bool:
    if not path.exists():
        return False
    with path.open("rb") as handle:
        return handle.read(len(prefix)) == prefix


def _first_gzip_offset(path: Path) -> Optional[int]:
    with path.open("rb") as handle:
        offset = 0
        previous = b""
        while True:
            chunk = handle.read(1024 * 1024)
            if not chunk:
                return None
            data = previous + chunk
            index = data.find(b"\x1f\x8b\x08")
            if index >= 0:
                return offset - len(previous) + index
            offset += len(chunk)
            previous = data[-2:]


def _c_string(value: bytes) -> str:
    return value.split(b"\0", 1)[0].decode("ascii", errors="replace")


def _load_jsonl(path: Path) -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []
    with path.open("r", encoding="utf-8") as handle:
        for line in handle:
            if line.strip():
                rows.append(json.loads(line))
    return rows


def _select_rows(
    rows: List[Dict[str, Any]],
    *,
    vendor: Optional[str],
    record_ids: set[str],
    limit: Optional[int],
    sample_strategy: str,
) -> List[Dict[str, Any]]:
    if sample_strategy not in {"first", "round-robin"}:
        raise ValueError("sample_strategy must be one of: first, round-robin")
    filtered = [
        row for row in rows
        if (not vendor or row.get("vendor") == vendor)
        and (not record_ids or row.get("record_id") in record_ids)
    ]
    if sample_strategy == "round-robin":
        filtered = _round_robin_by_vendor(filtered)
    if limit is not None:
        return filtered[:limit]
    return filtered


def _round_robin_by_vendor(rows: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    by_vendor: Dict[str, List[Dict[str, Any]]] = {}
    for row in rows:
        by_vendor.setdefault(str(row.get("vendor") or "UNKNOWN"), []).append(row)
    ordered: List[Dict[str, Any]] = []
    vendors = sorted(by_vendor)
    while any(by_vendor.values()):
        for vendor in vendors:
            if by_vendor[vendor]:
                ordered.append(by_vendor[vendor].pop(0))
    return ordered


def _success_rate(rows: List[Dict[str, Any]]) -> float:
    if not rows:
        return 0.0
    ok = sum(1 for row in rows if row.get("extraction_status") in {EXTRACTION_FULL, EXTRACTION_PARTIAL})
    return ok / len(rows)


def _write_json(path: Path, data: Dict[str, Any]) -> None:
    path.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def _write_jsonl(path: Path, rows: Iterable[Dict[str, Any]]) -> None:
    with path.open("w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, sort_keys=True) + "\n")


def _write_csv(path: Path, rows: Iterable[Dict[str, Any]], fields: Optional[Sequence[str]] = None) -> None:
    rows = list(rows)
    if fields is None:
        fields = _fieldnames(rows)
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(fields), extrasaction="ignore")
        writer.writeheader()
        for row in rows:
            writer.writerow(row)


def _fieldnames(rows: Sequence[Dict[str, Any]]) -> List[str]:
    fields: List[str] = []
    for row in rows:
        for key in row:
            if key not in fields:
                fields.append(key)
    return fields


def _csv_safe(row: Dict[str, Any]) -> Dict[str, Any]:
    safe: Dict[str, Any] = {}
    for key, value in row.items():
        if isinstance(value, (dict, list)):
            safe[key] = json.dumps(value, sort_keys=True)
        else:
            safe[key] = value
    return safe


def _markdown(report: Dict[str, Any]) -> str:
    return "\n".join(
        [
            f"# {report['name']}",
            "",
            f"- Generated at: {report['generated_at']}",
            f"- Selected rows: {report['selected_record_rows']}",
            f"- Attempted rows: {report['attempted_record_rows']}",
            f"- FULL: {report['full']}",
            f"- PARTIAL: {report['partial']}",
            f"- FAILED: {report['failed']}",
            f"- Success rate: {report['success_rate']:.4f}",
            f"- QNAP QFIX payloads: {report['qnap_qfix_payloads']}",
            f"- QNAP decrypted images: {report['qnap_decrypted_images']}",
            f"- QNAP deferred payloads: {report['qnap_deferred_payloads']}",
        ]
    )
