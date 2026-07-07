"""End-to-end firmware extraction pipeline."""

from __future__ import annotations

from pathlib import Path
import re
from typing import Dict, List, Optional

from firmtrace.collection.hashing import hash_file
from firmtrace.collection.records import utc_now_iso
from firmtrace.extraction.archives import RecursiveArchiveExtractor
from firmtrace.extraction.binwalk import BinwalkExtractor
from firmtrace.extraction.detection import (
    FileSystemDetection,
    detect_binwalk_signatures,
    detect_filesystem,
    detect_filesystems_in_paths,
    dominant_filesystem,
)
from firmtrace.extraction.embedded import EmbeddedFilesystemExtractor
from firmtrace.extraction.qnap import QnapInnerPayloadExtractor
from firmtrace.extraction.records import (
    EXTRACTION_FAILED,
    EXTRACTION_FULL,
    EXTRACTION_PARTIAL,
    ExtractionResult,
)


class FirmwareExtractionPipeline:
    """Run binwalk plus recursive archive extraction and summarize results."""

    def __init__(
        self,
        output_root: Path,
        run_binwalk: bool = True,
        max_depth: int = 4,
        binwalk_timeout: int = 900,
        qnap_pc1_path: Optional[str] = None,
    ) -> None:
        self.output_root = Path(output_root)
        self.run_binwalk = run_binwalk
        self.max_depth = max_depth
        self.binwalk = BinwalkExtractor(timeout=binwalk_timeout)
        self.archives = RecursiveArchiveExtractor(max_depth=max_depth)
        self.embedded = EmbeddedFilesystemExtractor(timeout=binwalk_timeout)
        self.qnap = QnapInnerPayloadExtractor(pc1_path=qnap_pc1_path)

    def extract(self, firmware_path: Path, record_id: Optional[str] = None) -> ExtractionResult:
        firmware_path = Path(firmware_path)
        started_at = utc_now_iso()
        output_dir = self._output_dir(firmware_path, record_id)
        output_dir.mkdir(parents=True, exist_ok=True)

        failures: List[str] = []
        tool_versions: Dict[str, str] = {}
        metadata: Dict[str, object] = {}

        if not firmware_path.exists():
            return ExtractionResult(
                record_id=record_id,
                firmware_path=str(firmware_path),
                firmware_sha256=None,
                output_dir=str(output_dir),
                extraction_status=EXTRACTION_FAILED,
                failure_reason="firmware file does not exist",
                filesystem_type="UNKNOWN",
                number_of_files=0,
                extracted_size=0,
                started_at=started_at,
                finished_at=utc_now_iso(),
                recursive_depth=0,
            )

        original_hash = hash_file(firmware_path)
        initial_detection = detect_filesystem(firmware_path)
        metadata["initial_detection"] = initial_detection.__dict__

        binwalk_used = False
        if self.run_binwalk:
            scan_result = self.binwalk.scan(firmware_path, output_dir / "binwalk_scan")
            binwalk_result = self.binwalk.extract(firmware_path, output_dir / "binwalk")
            binwalk_used = scan_result.attempted or binwalk_result.attempted
            scan_detections = detect_binwalk_signatures(scan_result.stdout, scan_result.stderr)
            extract_detections = detect_binwalk_signatures(binwalk_result.stdout, binwalk_result.stderr)
            binwalk_detections = scan_detections + extract_detections
            tool_versions.update(scan_result.tool_versions)
            tool_versions.update(binwalk_result.tool_versions)
            metadata["binwalk"] = {
                "available": binwalk_result.available,
                "attempted": binwalk_result.attempted,
                "success": binwalk_result.success,
                "returncode": binwalk_result.returncode,
                "stdout_excerpt": binwalk_result.stdout[:4000],
                "stderr_excerpt": binwalk_result.stderr[:4000],
                "detections": [detection.__dict__ for detection in extract_detections],
            }
            metadata["binwalk_signature_scan"] = {
                "available": scan_result.available,
                "attempted": scan_result.attempted,
                "success": scan_result.success,
                "returncode": scan_result.returncode,
                "stdout_excerpt": scan_result.stdout[:4000],
                "stderr_excerpt": scan_result.stderr[:4000],
                "detections": [detection.__dict__ for detection in scan_detections],
            }
            if binwalk_result.failure_reason and binwalk_result.attempted:
                failures.append(binwalk_result.failure_reason)
        else:
            binwalk_detections = []

        archive_summary = self.archives.extract(firmware_path, output_dir / "recursive")
        metadata["recursive_archive_extraction"] = {
            "archives_processed": archive_summary.archives_processed,
            "extracted_files": archive_summary.extracted_files,
            "failures": archive_summary.failures,
            "max_depth_reached": archive_summary.max_depth_reached,
        }
        failures.extend(archive_summary.failures)

        qnap_summary = self.qnap.extract(firmware_path, output_dir / "qnap_inner")
        metadata["qnap_inner_payload_extraction"] = qnap_summary.to_dict()
        tool_versions.update(qnap_summary.tool_versions)
        if qnap_summary.candidates_found and qnap_summary.failures:
            failures.extend(qnap_summary.failures)

        pre_embedded_files = [path for path in output_dir.rglob("*") if path.is_file()]
        embedded_candidates = pre_embedded_files or [firmware_path]
        embedded_summary = self.embedded.extract_from_paths(
            embedded_candidates,
            output_dir / "embedded",
        )
        metadata["embedded_filesystem_extraction"] = {
            "filesystems_found": embedded_summary.filesystems_found,
            "filesystems_extracted": embedded_summary.filesystems_extracted,
            "extracted_files": embedded_summary.extracted_files,
            "failures": embedded_summary.failures,
            "detections": [detection.__dict__ for detection in embedded_summary.detections],
        }
        tool_versions.update(embedded_summary.tool_versions)
        if embedded_summary.filesystems_found and embedded_summary.filesystems_extracted == 0:
            failures.extend(embedded_summary.failures)

        extracted_files = [path for path in output_dir.rglob("*") if path.is_file()]
        number_of_files = len(extracted_files)
        extracted_size = sum(path.stat().st_size for path in extracted_files)
        detections = [initial_detection] + binwalk_detections + detect_filesystems_in_paths(extracted_files)
        filesystem_type = _resolved_filesystem_type(detections, embedded_summary.detections)

        if number_of_files == 0:
            status = EXTRACTION_FAILED
            if not failures:
                failures.append(_unhandled_failure_reason(filesystem_type, binwalk_used))
        elif failures:
            status = EXTRACTION_PARTIAL
        else:
            status = EXTRACTION_FULL

        return ExtractionResult(
            record_id=record_id,
            firmware_path=str(firmware_path),
            firmware_sha256=original_hash.sha256,
            output_dir=str(output_dir),
            extraction_status=status,
            failure_reason="; ".join(failures) if failures else None,
            filesystem_type=filesystem_type,
            number_of_files=number_of_files,
            extracted_size=extracted_size,
            started_at=started_at,
            finished_at=utc_now_iso(),
            binwalk_used=binwalk_used,
            recursive_depth=archive_summary.max_depth_reached,
            tool_versions=tool_versions,
            extracted_files_sample=_sample_paths(output_dir, extracted_files),
            metadata=metadata,
        )

    def _output_dir(self, firmware_path: Path, record_id: Optional[str]) -> Path:
        name = record_id or firmware_path.stem
        return self.output_root / _safe_name(name)


def _safe_name(name: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]+", "_", name).strip("._") or "firmware"


def _resolved_filesystem_type(
    detections: List[FileSystemDetection],
    embedded_detections: List[FileSystemDetection],
) -> str:
    embedded_type = dominant_filesystem(
        detection for detection in embedded_detections if detection.filesystem_type != "UNKNOWN"
    )
    if embedded_type != "UNKNOWN":
        return embedded_type
    return dominant_filesystem(
        detection for detection in detections if detection.filesystem_type != "UNKNOWN"
    )


def _unhandled_failure_reason(filesystem_type: str, binwalk_attempted: bool) -> str:
    if filesystem_type == "UNKNOWN" and binwalk_attempted:
        return "no extractor handled filesystem type UNKNOWN (no known magic or binwalk signature)"
    return f"no extractor handled filesystem type {filesystem_type}"


def _sample_paths(root: Path, paths: List[Path], limit: int = 100) -> List[str]:
    sample = []
    for path in paths[:limit]:
        try:
            sample.append(str(path.relative_to(root)))
        except ValueError:
            sample.append(str(path))
    return sample
