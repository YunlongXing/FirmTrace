"""Release-date backfill artifacts for firmware metadata manifests."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import date, datetime, timezone
from email.utils import parsedate_to_datetime
import json
import re
from pathlib import Path
from time import sleep
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple
from urllib.parse import unquote, urlparse

from bs4 import BeautifulSoup

from firmtrace.collection.download_runs import load_jsonl, write_csv, write_json, write_jsonl
from firmtrace.collection.http import HttpClient
from firmtrace.collection.records import utc_now_iso
from firmtrace.collectors.generic import _normalize_date


BACKFILL_FIELDS = [
    "record_id",
    "vendor",
    "product",
    "model",
    "firmware_version",
    "download_url",
    "original_release_date",
    "backfilled_release_date",
    "date_source",
    "date_confidence",
    "date_evidence",
    "candidate_count",
    "candidates_json",
]

SUMMARY_FIELDS = [
    "vendor",
    "input_rows",
    "existing_release_date_rows",
    "backfilled_rows",
    "still_missing_rows",
    "release_date_rows_after",
    "high_confidence_rows",
    "medium_confidence_rows",
    "low_confidence_rows",
]

TEXT_FILE_SUFFIXES = {
    ".htm",
    ".html",
    ".log",
    ".md",
    ".nfo",
    ".rst",
    ".text",
    ".txt",
    ".xml",
}

DATE_CONTEXT_RE = re.compile(
    r"(?i)\b(?:release(?:d)?|publish(?:ed)?|date|firmware|version|build|created|updated)\b"
)
SOURCE_PAGE_STRONG_DATE_RE = re.compile(
    r"(?i)\b(?:release(?:d)?(?:\s*(?:date|on))?|publish(?:ed)?(?:\s*date)?|date)\b"
)
COMPACT_DATE_RE = re.compile(r"(?<!\d)(20\d{2}|19\d{2})([01]\d)([0-3]\d)(?!\d)")
YYMMDD_BUILD_RE = re.compile(r"(?i)\b(?:build|rel(?:ease)?)[ _.-]*([0-9]{6})(?!\d)")
YYMMDD_BRACKET_RE = re.compile(r"\[(\d{6})[-_a-z0-9]*\]", re.I)
MONTH_DATE_RE = re.compile(
    r"(?i)\b("
    r"jan(?:uary)?|feb(?:ruary)?|mar(?:ch)?|apr(?:il)?|may|jun(?:e)?|"
    r"jul(?:y)?|aug(?:ust)?|sep(?:tember)?|sept|oct(?:ober)?|nov(?:ember)?|dec(?:ember)?"
    r")\s+([0-3]?\d),?\s+((?:19|20)\d{2})\b"
)


@dataclass(frozen=True)
class DateCandidate:
    """One candidate release date with provenance and confidence."""

    release_date: str
    source: str
    confidence: float
    evidence: str
    evidence_path: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def backfill_release_dates(
    *,
    manifest: str,
    output_dir: str,
    name: str = "release_date_backfill",
    plan_records: Optional[str] = None,
    extracted_root: Optional[str] = None,
    vendors: Optional[Sequence[str]] = None,
    max_records: Optional[int] = None,
    as_of_date: Optional[str] = None,
    enable_http: bool = False,
    request_delay_seconds: float = 0.0,
    timeout: float = 20.0,
    max_text_files_per_record: int = 12,
    max_text_bytes: int = 256 * 1024,
    fixture_file: Optional[str] = None,
    use_manifest_source_root: bool = True,
) -> Dict[str, Any]:
    """Backfill missing manifest release dates and emit reproducible artifacts."""

    if max_records is not None and max_records < 0:
        raise ValueError("max_records must be non-negative")
    if request_delay_seconds < 0:
        raise ValueError("request_delay_seconds must be non-negative")
    if max_text_files_per_record < 0:
        raise ValueError("max_text_files_per_record must be non-negative")
    if max_text_bytes <= 0:
        raise ValueError("max_text_bytes must be positive")

    manifest_path = Path(manifest)
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    allowed_vendors = {vendor.casefold() for vendor in vendors or []}
    cutoff = _parse_cutoff(as_of_date)
    plan_by_record = _load_plan_records(Path(plan_records)) if plan_records else {}
    fixtures = _load_fixture(Path(fixture_file)) if fixture_file else {}
    http_client = HttpClient(timeout=timeout) if enable_http else None

    all_rows = load_jsonl(manifest_path)
    selected_rows = [
        row
        for row in all_rows
        if not allowed_vendors or str(row.get("vendor") or "").casefold() in allowed_vendors
    ]
    if max_records is not None:
        selected_rows = selected_rows[:max_records]

    selected_ids = {row.get("record_id") for row in selected_rows}
    backfill_rows: List[Dict[str, Any]] = []
    updated_manifest_rows: List[Dict[str, Any]] = []
    source_counts: Dict[str, int] = {}
    started_at = utc_now_iso()

    for index, row in enumerate(selected_rows):
        record_id = str(row.get("record_id") or "")
        plan_row = plan_by_record.get(record_id, {})
        enriched = _merge_row(row, plan_row)
        candidates = collect_release_date_candidates(
            enriched,
            extracted_root=Path(extracted_root) if extracted_root else None,
            http_client=http_client,
            fixtures=fixtures,
            cutoff=cutoff,
            max_text_files=max_text_files_per_record,
            max_text_bytes=max_text_bytes,
            use_manifest_source_root=use_manifest_source_root,
        )
        best = _best_candidate(candidates)
        original = _valid_date(row.get("release_date"), cutoff) or ""
        chosen = best.release_date if best else ""
        date_source = best.source if best else ""
        confidence = best.confidence if best else 0.0
        evidence = best.evidence if best else ""
        source_counts[date_source or "missing"] = source_counts.get(date_source or "missing", 0) + 1
        backfill_rows.append(
            {
                "record_id": record_id,
                "vendor": row.get("vendor") or "",
                "product": row.get("product") or "",
                "model": row.get("model") or "",
                "firmware_version": row.get("firmware_version") or "",
                "download_url": row.get("download_url") or "",
                "original_release_date": original,
                "backfilled_release_date": chosen,
                "date_source": date_source,
                "date_confidence": confidence,
                "date_evidence": evidence,
                "candidate_count": len(candidates),
                "candidates_json": json.dumps([candidate.to_dict() for candidate in candidates], sort_keys=True),
            }
        )
        if http_client and request_delay_seconds and index < len(selected_rows) - 1:
            sleep(request_delay_seconds)

    backfill_by_record = {row["record_id"]: row for row in backfill_rows}
    for row in all_rows:
        record_id = row.get("record_id")
        if selected_ids and record_id not in selected_ids:
            updated_manifest_rows.append(dict(row))
            continue
        backfill = backfill_by_record.get(record_id)
        if not backfill:
            updated_manifest_rows.append(dict(row))
            continue
        updated = dict(row)
        original_value = row.get("release_date") or ""
        backfilled_value = backfill["backfilled_release_date"]
        if backfilled_value and not _valid_date(original_value, cutoff):
            updated["release_date"] = backfilled_value
        updated["original_release_date"] = original_value
        updated["date_source"] = backfill["date_source"]
        updated["date_confidence"] = backfill["date_confidence"]
        updated["date_evidence"] = backfill["date_evidence"]
        updated["date_candidates_json"] = backfill["candidates_json"]
        updated_manifest_rows.append(updated)

    vendor_summary = _vendor_summary(selected_rows, backfill_rows)
    outputs = {
        "summary_json": str(out / "release_date_backfill_summary.json"),
        "backfill_jsonl": str(out / "release_date_backfill.jsonl"),
        "backfill_csv": str(out / "release_date_backfill.csv"),
        "vendor_summary_csv": str(out / "release_date_backfill_by_vendor.csv"),
        "updated_manifest_jsonl": str(out / "selected_component_manifest.backfilled.jsonl"),
        "updated_manifest_csv": str(out / "selected_component_manifest.backfilled.csv"),
        "markdown": str(out / "release_date_backfill.md"),
    }
    finished_at = utc_now_iso()
    summary = {
        "name": name,
        "generated_at": finished_at,
        "started_at": started_at,
        "finished_at": finished_at,
        "manifest": str(manifest_path),
        "plan_records": str(Path(plan_records)) if plan_records else None,
        "extracted_root": str(Path(extracted_root)) if extracted_root else None,
        "filters": {
            "vendors": list(vendors or []),
            "max_records": max_records,
            "as_of_date": cutoff.isoformat(),
            "enable_http": enable_http,
            "request_delay_seconds": request_delay_seconds,
            "max_text_files_per_record": max_text_files_per_record,
            "max_text_bytes": max_text_bytes,
            "use_manifest_source_root": use_manifest_source_root,
        },
        "input_rows": len(all_rows),
        "selected_rows": len(selected_rows),
        "existing_release_date_rows": sum(1 for row in selected_rows if _valid_date(row.get("release_date"), cutoff)),
        "backfilled_rows": sum(1 for row in backfill_rows if row.get("backfilled_release_date")),
        "newly_backfilled_rows": sum(
            1
            for row in backfill_rows
            if row.get("backfilled_release_date") and not row.get("original_release_date")
        ),
        "still_missing_rows": sum(1 for row in backfill_rows if not row.get("backfilled_release_date")),
        "updated_manifest_rows": len(updated_manifest_rows),
        "release_date_rows_after": sum(1 for row in updated_manifest_rows if _valid_date(row.get("release_date"), cutoff)),
        "source_counts": source_counts,
        "outputs": outputs,
    }
    write_json(Path(outputs["summary_json"]), summary)
    write_jsonl(Path(outputs["backfill_jsonl"]), backfill_rows)
    write_csv(Path(outputs["backfill_csv"]), backfill_rows, BACKFILL_FIELDS)
    write_csv(Path(outputs["vendor_summary_csv"]), vendor_summary, SUMMARY_FIELDS)
    write_jsonl(Path(outputs["updated_manifest_jsonl"]), updated_manifest_rows)
    write_csv(Path(outputs["updated_manifest_csv"]), updated_manifest_rows, _union_fields(updated_manifest_rows))
    Path(outputs["markdown"]).write_text(_markdown(summary, vendor_summary), encoding="utf-8")
    return summary


def collect_release_date_candidates(
    row: Dict[str, Any],
    *,
    extracted_root: Optional[Path] = None,
    http_client: Optional[HttpClient] = None,
    fixtures: Optional[Dict[str, Any]] = None,
    cutoff: Optional[date] = None,
    max_text_files: int = 12,
    max_text_bytes: int = 256 * 1024,
    use_manifest_source_root: bool = True,
) -> List[DateCandidate]:
    """Collect release-date candidates for one manifest row."""

    cutoff = cutoff or date.today()
    candidates: List[DateCandidate] = []
    existing = _valid_date(row.get("release_date"), cutoff)
    if existing:
        candidates.append(
            DateCandidate(
                release_date=existing,
                source="existing_metadata",
                confidence=1.0,
                evidence="existing manifest release_date",
            )
        )

    for field in ("firmware_version", "download_url", "firmware_path", "source_url", "product", "model"):
        value = _date_context_value(field, str(row.get(field) or ""))
        candidates.extend(_candidates_from_text(value, source=f"{field}_date", confidence=_field_confidence(field), cutoff=cutoff))
        candidates.extend(_build_date_candidates(value, field=field, cutoff=cutoff))

    extracted_dir = _resolve_extracted_dir(row, extracted_root, use_manifest_source_root=use_manifest_source_root)
    if extracted_dir and extracted_dir.exists():
        candidates.extend(
            _candidates_from_extracted_files(
                extracted_dir,
                cutoff=cutoff,
                max_text_files=max_text_files,
                max_text_bytes=max_text_bytes,
            )
        )

    fixture_candidates = _candidates_from_fixture(row, fixtures or {}, cutoff=cutoff)
    candidates.extend(fixture_candidates)

    if http_client:
        candidates.extend(_candidates_from_http(row, http_client=http_client, cutoff=cutoff))

    return _dedupe_candidates(candidates)


def _load_plan_records(path: Path) -> Dict[str, Dict[str, Any]]:
    return {str(row.get("record_id")): row for row in load_jsonl(path) if row.get("record_id")}


def _load_fixture(path: Path) -> Dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def _merge_row(row: Dict[str, Any], plan_row: Dict[str, Any]) -> Dict[str, Any]:
    enriched = dict(plan_row)
    enriched.update({key: value for key, value in row.items() if value not in (None, "")})
    for key in ("source_url", "plugin_name", "batch_id", "job_id", "target_path"):
        if not enriched.get(key) and plan_row.get(key):
            enriched[key] = plan_row.get(key)
    return enriched


def _parse_cutoff(as_of_date: Optional[str]) -> date:
    if not as_of_date:
        return date.today()
    return datetime.strptime(as_of_date, "%Y-%m-%d").date()


def _valid_date(value: Any, cutoff: date) -> Optional[str]:
    normalized = _normalize_date(str(value or ""))
    if not normalized:
        return None
    try:
        parsed = datetime.strptime(normalized, "%Y-%m-%d").date()
    except ValueError:
        return None
    if parsed > cutoff:
        return None
    return normalized


def _field_confidence(field: str) -> float:
    if field in {"download_url", "firmware_path"}:
        return 0.72
    if field == "firmware_version":
        return 0.68
    if field == "source_url":
        return 0.6
    return 0.45


def _date_context_value(field: str, value: str) -> str:
    if field != "firmware_path":
        return value
    parsed = urlparse(value)
    path = parsed.path if parsed.scheme else value
    # Local storage roots often contain collection dates such as
    # metadata_baseline_v2_20260602. Only the actual firmware filename is useful
    # release-date evidence.
    return Path(path).name


def _candidates_from_text(
    text: str,
    *,
    source: str,
    confidence: float,
    cutoff: date,
    evidence_path: str = "",
) -> List[DateCandidate]:
    if not text:
        return []
    candidates: List[DateCandidate] = []
    decoded = unquote(text)
    for candidate in _dates_in_text(decoded, cutoff=cutoff):
        candidates.append(
            DateCandidate(
                release_date=candidate,
                source=source,
                confidence=confidence,
                evidence=_clip(decoded),
                evidence_path=evidence_path,
            )
        )
    return candidates


def _build_date_candidates(text: str, *, field: str, cutoff: date) -> List[DateCandidate]:
    candidates: List[DateCandidate] = []
    decoded = unquote(text or "")
    for pattern in (YYMMDD_BUILD_RE, YYMMDD_BRACKET_RE):
        for match in pattern.finditer(decoded):
            normalized = _normalize_yymmdd(match.group(1), cutoff)
            if normalized:
                candidates.append(
                    DateCandidate(
                        release_date=normalized,
                        source=f"{field}_build_date",
                        confidence=0.68,
                        evidence=_clip(decoded),
                    )
                )
    return candidates


def _dates_in_text(text: str, *, cutoff: date) -> List[str]:
    dates: List[str] = []
    for normalized in _generic_dates_in_text(text, cutoff=cutoff):
        dates.append(normalized)
    for match in COMPACT_DATE_RE.finditer(text):
        normalized = _normalize_yyyymmdd(match.group(0), cutoff)
        if normalized:
            dates.append(normalized)
    for match in MONTH_DATE_RE.finditer(text):
        normalized = _valid_date(match.group(0), cutoff)
        if normalized:
            dates.append(normalized)
    return _unique(dates)


def _generic_dates_in_text(text: str, *, cutoff: date) -> List[str]:
    dates: List[str] = []
    lines = re.split(r"[\r\n]+", text)
    snippets = lines if len(lines) > 1 else re.split(r"[;|]", text)
    for snippet in snippets:
        if len(snippet) > 600:
            continue
        normalized = _valid_date(snippet, cutoff)
        if normalized:
            dates.append(normalized)
    if not dates:
        normalized = _valid_date(text[:1000], cutoff)
        if normalized:
            dates.append(normalized)
    return _unique(dates)


def _normalize_yyyymmdd(value: str, cutoff: date) -> Optional[str]:
    if not re.fullmatch(r"(?:19|20)\d{6}", value):
        return None
    year, month, day = int(value[:4]), int(value[4:6]), int(value[6:8])
    return _date_or_none(year, month, day, cutoff)


def _normalize_yymmdd(value: str, cutoff: date) -> Optional[str]:
    if not re.fullmatch(r"\d{6}", value):
        return None
    year = int(value[:2])
    full_year = 2000 + year if year < 80 else 1900 + year
    month, day = int(value[2:4]), int(value[4:6])
    return _date_or_none(full_year, month, day, cutoff)


def _date_or_none(year: int, month: int, day: int, cutoff: date) -> Optional[str]:
    try:
        parsed = date(year, month, day)
    except ValueError:
        return None
    if parsed > cutoff:
        return None
    return parsed.isoformat()


def _resolve_extracted_dir(
    row: Dict[str, Any],
    extracted_root: Optional[Path],
    *,
    use_manifest_source_root: bool = True,
) -> Optional[Path]:
    if extracted_root:
        record_id = str(row.get("record_id") or "")
        direct = extracted_root / record_id
        if direct.exists():
            return direct
        archive_relative = str(row.get("archive_relative_path") or "")
        if archive_relative:
            parts = Path(archive_relative).parts
            for index, part in enumerate(parts):
                if part == record_id:
                    candidate = extracted_root / Path(*parts[index:])
                    if candidate.exists():
                        return candidate
    if not use_manifest_source_root:
        return None
    source_root = row.get("source_root")
    if source_root:
        candidate = Path(str(source_root))
        if candidate.exists():
            return candidate
    return None


def _candidates_from_extracted_files(
    extracted_dir: Path,
    *,
    cutoff: date,
    max_text_files: int,
    max_text_bytes: int,
) -> List[DateCandidate]:
    candidates: List[DateCandidate] = []
    text_files = 0
    for path in _iter_interesting_files(extracted_dir):
        rel = str(path.relative_to(extracted_dir))
        decoded_name = unquote(path.name)
        confidence = 0.82 if _looks_release_note(path) else 0.76
        source = "extracted_release_note_filename" if _looks_release_note(path) else "extracted_filename_date"
        candidates.extend(
            _candidates_from_text(
                decoded_name,
                source=source,
                confidence=confidence,
                cutoff=cutoff,
                evidence_path=rel,
            )
        )
        if text_files >= max_text_files or not _is_text_file(path):
            continue
        try:
            if path.stat().st_size > max_text_bytes:
                continue
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        text_files += 1
        for candidate in _release_note_text_candidates(text, cutoff=cutoff, evidence_path=rel):
            candidates.append(candidate)
    return candidates


def _iter_interesting_files(root: Path) -> Iterable[Path]:
    try:
        paths = [path for path in root.rglob("*") if path.is_file()]
    except OSError:
        return []
    return sorted(paths, key=lambda path: (0 if _looks_release_note(path) else 1, len(path.parts), str(path)))


def _is_text_file(path: Path) -> bool:
    return path.suffix.casefold() in TEXT_FILE_SUFFIXES or _looks_release_note(path)


def _looks_release_note(path: Path) -> bool:
    name = path.name.casefold()
    return any(token in name for token in ("release", "releasenote", "release_note", "readme", "changelog", "change_log"))


def _release_note_text_candidates(text: str, *, cutoff: date, evidence_path: str) -> List[DateCandidate]:
    candidates: List[DateCandidate] = []
    for line in re.split(r"[\r\n]+", text):
        cleaned = re.sub(r"\s+", " ", line).strip()
        if not cleaned or len(cleaned) > 500:
            continue
        normalized_dates = _dates_in_text(cleaned, cutoff=cutoff)
        if not normalized_dates:
            continue
        strong_context = SOURCE_PAGE_STRONG_DATE_RE.search(cleaned)
        weak_context = DATE_CONTEXT_RE.search(cleaned)
        confidence = 0.9 if strong_context else (0.55 if weak_context else 0.45)
        source = "extracted_release_note_text" if strong_context else "extracted_text_date"
        for normalized in normalized_dates:
            candidates.append(
                DateCandidate(
                    release_date=normalized,
                    source=source,
                    confidence=confidence,
                    evidence=_clip(cleaned),
                    evidence_path=evidence_path,
                )
            )
    return candidates


def _candidates_from_fixture(row: Dict[str, Any], fixtures: Dict[str, Any], *, cutoff: date) -> List[DateCandidate]:
    record_id = str(row.get("record_id") or "")
    download_url = str(row.get("download_url") or "")
    entries = []
    if isinstance(fixtures.get("records"), dict):
        entries.extend(_listify(fixtures["records"].get(record_id)))
    if isinstance(fixtures.get("urls"), dict):
        entries.extend(_listify(fixtures["urls"].get(download_url)))
    candidates: List[DateCandidate] = []
    for entry in entries:
        if isinstance(entry, str):
            normalized = _valid_date(entry, cutoff)
            if normalized:
                candidates.append(DateCandidate(normalized, "fixture", 0.95, entry))
            continue
        if not isinstance(entry, dict):
            continue
        text = entry.get("text") or entry.get("body") or ""
        for candidate in _release_note_text_candidates(str(text), cutoff=cutoff, evidence_path="fixture"):
            candidates.append(
                DateCandidate(candidate.release_date, entry.get("source") or "fixture_text", float(entry.get("confidence", 0.9)), candidate.evidence)
            )
        headers = entry.get("headers") or {}
        last_modified = _last_modified_candidate(headers, cutoff=cutoff, source="fixture_last_modified")
        if last_modified:
            candidates.append(last_modified)
    return candidates


def _candidates_from_http(row: Dict[str, Any], *, http_client: HttpClient, cutoff: date) -> List[DateCandidate]:
    candidates: List[DateCandidate] = []
    synology_row = _is_synology_row(row)
    synology_download_candidate = None
    download_url = row.get("download_url")
    if download_url:
        try:
            response = http_client.head(str(download_url))
        except Exception as exc:
            candidates.append(
                DateCandidate(
                    release_date="",
                    source="http_head_error",
                    confidence=0.0,
                    evidence=str(exc),
                )
            )
        else:
            candidate = _last_modified_candidate(response.headers, cutoff=cutoff, source="http_last_modified")
            if candidate:
                candidates.append(candidate)
                if synology_row:
                    synology_download_candidate = DateCandidate(
                        release_date=candidate.release_date,
                        source="synology_download_last_modified",
                        confidence=0.78,
                        evidence=f"{download_url} Last-Modified: {candidate.evidence}",
                    )
                    candidates.append(synology_download_candidate)

    # Synology DSM archive entries expose object Last-Modified timestamps on the
    # firmware URL itself. Treat that as vendor-specific date evidence and avoid
    # fetching hundreds of duplicate archive index pages when the direct object
    # timestamp is already available.
    if synology_row and synology_download_candidate:
        return candidates

    source_url = row.get("source_url")
    if source_url and str(source_url).startswith(("http://", "https://")):
        try:
            response = http_client.get(str(source_url))
        except Exception:
            response = None
        if response and response.status_code < 400 and response.text:
            if synology_row:
                candidates.extend(
                    _synology_archive_page_candidates(
                        response.text,
                        row=row,
                        cutoff=cutoff,
                        source_url=response.url,
                    )
                )
            candidates.extend(_source_page_candidates(response.text, row=row, cutoff=cutoff, source_url=response.url))
    return candidates


def _is_synology_row(row: Dict[str, Any]) -> bool:
    vendor = str(row.get("vendor") or row.get("plugin_name") or "").casefold()
    urls = " ".join(str(row.get(field) or "") for field in ("download_url", "source_url")).casefold()
    return "synology" in vendor or "synology.com" in urls or "synologydownload.com" in urls


def _synology_archive_page_candidates(
    text: str,
    *,
    row: Dict[str, Any],
    cutoff: date,
    source_url: str,
) -> List[DateCandidate]:
    """Extract exact-file Last modified dates from Synology archive listings."""

    target_names = _synology_target_names(row)
    if not text or not target_names:
        return []
    soup = BeautifulSoup(text, "html.parser")
    candidates: List[DateCandidate] = []
    for table_row in soup.find_all("tr"):
        link = table_row.find("a", href=True)
        if link is None:
            continue
        link_names = _synology_link_names(str(link.get("href") or ""), link.get_text(" ", strip=True))
        if not target_names.intersection(link_names):
            continue
        row_text = table_row.get_text(" | ", strip=True)
        modified_text = _synology_last_modified_text(table_row)
        candidate = _last_modified_candidate(
            {"Last-Modified": modified_text or row_text},
            cutoff=cutoff,
            source="synology_archive_last_modified",
        )
        if candidate:
            matched_name = sorted(target_names.intersection(link_names))[0]
            candidates.append(
                DateCandidate(
                    release_date=candidate.release_date,
                    source="synology_archive_last_modified",
                    confidence=0.88,
                    evidence=f"{matched_name} | Last modified: {candidate.evidence}",
                    evidence_path=source_url,
                )
            )
    return candidates


def _synology_target_names(row: Dict[str, Any]) -> set[str]:
    names: set[str] = set()
    for field in ("download_url", "firmware_path", "target_path"):
        value = str(row.get(field) or "")
        if not value:
            continue
        parsed = urlparse(value)
        path = parsed.path if parsed.scheme else value
        name = unquote(Path(path).name).strip()
        if name:
            names.add(name.casefold())
    return names


def _synology_link_names(href: str, text: str) -> set[str]:
    names: set[str] = set()
    for value in (href, text):
        parsed = urlparse(value)
        path = parsed.path if parsed.scheme else value
        name = unquote(Path(path).name).strip()
        if name:
            names.add(name.casefold())
    return names


def _synology_last_modified_text(table_row: Any) -> str:
    cells = table_row.find_all(["td", "th"])
    for cell in cells:
        text = cell.get_text(" ", strip=True)
        if re.search(r"(?i)\b(?:mon|tue|wed|thu|fri|sat|sun),\s+\d{1,2}\s+[a-z]{3}\s+\d{4}\b", text):
            return text
    return ""


def _source_page_candidates(text: str, *, row: Dict[str, Any], cutoff: date, source_url: str) -> List[DateCandidate]:
    candidates: List[DateCandidate] = []
    needles = [row.get("firmware_version"), row.get("model"), Path(urlparse(str(row.get("download_url") or "")).path).name]
    for snippet in _context_snippets(text, [str(value) for value in needles if value]):
        for candidate in _release_note_text_candidates(snippet, cutoff=cutoff, evidence_path=source_url):
            if SOURCE_PAGE_STRONG_DATE_RE.search(candidate.evidence):
                candidates.append(DateCandidate(candidate.release_date, "source_page_context", 0.84, candidate.evidence, source_url))
            elif re.search(r"(?i)\bbuild\b", candidate.evidence):
                candidates.append(DateCandidate(candidate.release_date, "source_page_build_date", 0.68, candidate.evidence, source_url))
    return candidates


def _context_snippets(text: str, needles: Sequence[str], radius: int = 500) -> List[str]:
    snippets: List[str] = []
    lowered = text.casefold()
    for needle in needles:
        if not needle:
            continue
        start = 0
        needle_lower = needle.casefold()
        while True:
            index = lowered.find(needle_lower, start)
            if index < 0:
                break
            snippets.append(text[max(0, index - radius) : index + len(needle) + radius])
            start = index + len(needle)
            if len(snippets) >= 5:
                return snippets
    return snippets


def _last_modified_candidate(headers: Dict[str, Any], *, cutoff: date, source: str) -> Optional[DateCandidate]:
    value = _header_value(headers, "last-modified")
    if not value:
        return None
    try:
        parsed = parsedate_to_datetime(str(value))
    except (TypeError, ValueError):
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    parsed_date = parsed.astimezone(timezone.utc).date()
    if parsed_date > cutoff:
        return None
    return DateCandidate(parsed_date.isoformat(), source, 0.4, str(value))


def _header_value(headers: Dict[str, Any], name: str) -> Optional[Any]:
    lowered = name.casefold()
    for key, value in headers.items():
        if str(key).casefold() == lowered:
            return value
    return None


def _best_candidate(candidates: Sequence[DateCandidate]) -> Optional[DateCandidate]:
    valid = [candidate for candidate in candidates if candidate.release_date]
    if not valid:
        return None
    return sorted(valid, key=lambda candidate: (-candidate.confidence, candidate.release_date, candidate.source))[0]


def _dedupe_candidates(candidates: Iterable[DateCandidate]) -> List[DateCandidate]:
    best: Dict[Tuple[str, str, str], DateCandidate] = {}
    for candidate in candidates:
        if not candidate.release_date:
            continue
        key = (candidate.release_date, candidate.source, candidate.evidence_path)
        current = best.get(key)
        if current is None or candidate.confidence > current.confidence:
            best[key] = candidate
    return sorted(best.values(), key=lambda candidate: (-candidate.confidence, candidate.release_date, candidate.source))


def _vendor_summary(input_rows: Sequence[Dict[str, Any]], backfill_rows: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
    input_by_vendor: Dict[str, List[Dict[str, Any]]] = {}
    result_by_vendor: Dict[str, List[Dict[str, Any]]] = {}
    for row in input_rows:
        input_by_vendor.setdefault(str(row.get("vendor") or ""), []).append(row)
    for row in backfill_rows:
        result_by_vendor.setdefault(str(row.get("vendor") or ""), []).append(row)
    rows: List[Dict[str, Any]] = []
    for vendor in sorted(set(input_by_vendor) | set(result_by_vendor)):
        inputs = input_by_vendor.get(vendor, [])
        results = result_by_vendor.get(vendor, [])
        confidences = [float(row.get("date_confidence") or 0.0) for row in results if row.get("backfilled_release_date")]
        rows.append(
            {
                "vendor": vendor,
                "input_rows": len(inputs),
                "existing_release_date_rows": sum(1 for row in inputs if row.get("release_date")),
                "backfilled_rows": sum(1 for row in results if row.get("backfilled_release_date")),
                "still_missing_rows": sum(1 for row in results if not row.get("backfilled_release_date")),
                "release_date_rows_after": sum(1 for row in results if row.get("backfilled_release_date")),
                "high_confidence_rows": sum(1 for value in confidences if value >= 0.8),
                "medium_confidence_rows": sum(1 for value in confidences if 0.6 <= value < 0.8),
                "low_confidence_rows": sum(1 for value in confidences if value < 0.6),
            }
        )
    return rows


def _markdown(summary: Dict[str, Any], vendor_summary: Sequence[Dict[str, Any]]) -> str:
    lines = [
        f"# Release Date Backfill: {summary['name']}",
        "",
        f"- input rows: {summary['input_rows']}",
        f"- selected rows: {summary['selected_rows']}",
        f"- existing release-date rows: {summary['existing_release_date_rows']}",
        f"- backfilled rows: {summary['backfilled_rows']}",
        f"- newly backfilled rows: {summary['newly_backfilled_rows']}",
        f"- still missing rows: {summary['still_missing_rows']}",
        f"- release-date rows after: {summary['release_date_rows_after']}",
        f"- source counts: `{json.dumps(summary['source_counts'], sort_keys=True)}`",
        "",
        "## Vendor Summary",
        "",
        "| vendor | input | existing | backfilled | missing | high | medium | low |",
        "|---|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for row in vendor_summary:
        lines.append(
            "| {vendor} | {input_rows} | {existing_release_date_rows} | {backfilled_rows} | "
            "{still_missing_rows} | {high_confidence_rows} | {medium_confidence_rows} | {low_confidence_rows} |".format(**row)
        )
    lines.extend(
        [
            "",
            "Backfilled dates are written into `selected_component_manifest.backfilled.jsonl` for downstream date-aware timeline runs. ",
            "Rows also preserve `original_release_date`, `date_source`, `date_confidence`, and `date_evidence`.",
            "",
        ]
    )
    return "\n".join(lines)


def _unique(values: Iterable[str]) -> List[str]:
    seen = set()
    result = []
    for value in values:
        if value in seen:
            continue
        seen.add(value)
        result.append(value)
    return result


def _clip(text: str, limit: int = 240) -> str:
    cleaned = re.sub(r"\s+", " ", text).strip()
    return cleaned[:limit]


def _listify(value: Any) -> List[Any]:
    if value is None:
        return []
    if isinstance(value, list):
        return value
    return [value]


def _union_fields(rows: Sequence[Dict[str, Any]]) -> List[str]:
    fields: List[str] = []
    for row in rows:
        for key in row:
            if key not in fields:
                fields.append(key)
    return fields
