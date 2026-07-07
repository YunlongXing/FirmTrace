"""NETGEAR-specific release-date backfill artifacts."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import date, datetime
import json
import re
from pathlib import Path
from time import sleep
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple
from urllib.parse import quote, unquote, urlparse
import zipfile

from bs4 import BeautifulSoup

from firmtrace.collection.download_runs import load_jsonl, write_csv, write_json, write_jsonl
from firmtrace.collection.http import HttpClient
from firmtrace.collection.records import utc_now_iso
from firmtrace.collectors.generic import _normalize_date
from firmtrace.collectors.vendors import NETGEAR_APEX_ENDPOINT, NETGEAR_DOWNLOAD_BASE_URL, _absolute_url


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
    "api_product",
    "release_notes_url",
]

PRODUCT_FIELDS = [
    "api_product",
    "requested_rows",
    "api_status",
    "api_download_rows",
    "matched_rows",
    "release_date_rows",
    "release_notes_rows",
    "zip_release_note_rows",
    "missing_rows",
]

TEXTUAL_KB_DATE_RE = re.compile(
    r"(?i)\b(?:release(?:d)?(?:\s*(?:date|on))?|publish(?:ed)?(?:\s*(?:date|on))?)"
    r"[:\s-]{0,20}([0-1]?\d/[0-3]?\d/(?:19|20)\d{2}|(?:19|20)\d{2}-[0-1]?\d-[0-3]?\d|"
    r"(?:jan(?:uary)?|feb(?:ruary)?|mar(?:ch)?|apr(?:il)?|may|jun(?:e)?|jul(?:y)?|aug(?:ust)?|"
    r"sep(?:tember)?|sept|oct(?:ober)?|nov(?:ember)?|dec(?:ember)?)\s+[0-3]?\d,?\s+(?:19|20)\d{2})"
)
LAST_UPDATED_RE = re.compile(r"(?i)\blast\s+updated\s*:\s*([0-1]?\d/[0-3]?\d/(?:19|20)\d{2})")


@dataclass(frozen=True)
class NetgearDateCandidate:
    """One NETGEAR date candidate with provenance."""

    release_date: str
    source: str
    confidence: float
    evidence: str
    evidence_path: str = ""
    api_product: str = ""
    release_notes_url: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class NetgearProductPayload:
    """Cached NETGEAR product-detail API response."""

    api_product: str
    status_code: int
    error: str = ""
    download_rows: List[Dict[str, Any]] | None = None

    @property
    def firmware_rows(self) -> List[Dict[str, Any]]:
        rows = self.download_rows or []
        return [row for row in rows if str(row.get("DownloadType") or "").casefold() == "firmware"]


def backfill_netgear_release_dates(
    *,
    manifest: str,
    output_dir: str,
    name: str = "netgear_release_date_backfill",
    plan_records: Optional[str] = None,
    max_records: Optional[int] = None,
    as_of_date: Optional[str] = None,
    request_delay_seconds: float = 0.0,
    timeout: float = 20.0,
    min_confidence: float = 0.7,
    enable_api: bool = True,
    enable_kb: bool = True,
    enable_zip: bool = True,
    http_client: Optional[HttpClient] = None,
) -> Dict[str, Any]:
    """Backfill missing NETGEAR release dates using vendor-specific evidence."""

    if max_records is not None and max_records < 0:
        raise ValueError("max_records must be non-negative")
    if request_delay_seconds < 0:
        raise ValueError("request_delay_seconds must be non-negative")
    if min_confidence < 0 or min_confidence > 1:
        raise ValueError("min_confidence must be in [0, 1]")

    manifest_path = Path(manifest)
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    cutoff = _parse_cutoff(as_of_date)
    plan_by_record = _load_plan_records(Path(plan_records)) if plan_records else {}
    client = http_client or HttpClient(timeout=timeout)

    all_rows = load_jsonl(manifest_path)
    selected_rows = [
        row
        for row in all_rows
        if str(row.get("vendor") or "").casefold() == "netgear" and not _valid_date(row.get("release_date"), cutoff)
    ]
    if max_records is not None:
        selected_rows = selected_rows[:max_records]
    selected_ids = {row.get("record_id") for row in selected_rows}

    started_at = utc_now_iso()
    product_cache: Dict[str, NetgearProductPayload] = {}
    kb_cache: Dict[str, List[NetgearDateCandidate]] = {}
    backfill_rows: List[Dict[str, Any]] = []
    source_counts: Dict[str, int] = {}

    for index, row in enumerate(selected_rows):
        record_id = str(row.get("record_id") or "")
        enriched = _merge_row(row, plan_by_record.get(record_id, {}))
        candidates: List[NetgearDateCandidate] = []
        api_products = _api_product_candidates(enriched)
        api_match: Optional[Tuple[str, Dict[str, Any]]] = None

        if enable_api:
            for product in api_products:
                payload = _product_payload(product, client=client, cache=product_cache)
                api_row = _matching_api_row(enriched, payload.firmware_rows)
                if api_row:
                    api_match = (product, api_row)
                    candidates.extend(_candidates_from_api_row(api_row, row=enriched, api_product=product, cutoff=cutoff))
                    break
                if request_delay_seconds:
                    sleep(request_delay_seconds)

        if enable_kb and api_match:
            product, api_row = api_match
            release_notes_url = str(api_row.get("ReleaseNotesKB") or "")
            if release_notes_url:
                candidates.extend(
                    _kb_candidates(
                        release_notes_url,
                        client=client,
                        cache=kb_cache,
                        cutoff=cutoff,
                        api_product=product,
                    )
                )
                if request_delay_seconds:
                    sleep(request_delay_seconds)

        if enable_zip:
            candidates.extend(_zip_release_note_candidates(enriched, cutoff=cutoff))

        candidates = _dedupe_candidates(candidates)
        best = _best_candidate(candidates, min_confidence=min_confidence)
        chosen = best.release_date if best else ""
        source = best.source if best else ""
        source_counts[source or "missing"] = source_counts.get(source or "missing", 0) + 1
        api_product = api_match[0] if api_match else (api_products[0] if api_products else "")
        release_notes_url = ""
        if api_match:
            release_notes_url = str(api_match[1].get("ReleaseNotesKB") or "")
        backfill_rows.append(
            {
                "record_id": record_id,
                "vendor": row.get("vendor") or "",
                "product": row.get("product") or "",
                "model": row.get("model") or "",
                "firmware_version": row.get("firmware_version") or "",
                "download_url": row.get("download_url") or "",
                "original_release_date": row.get("release_date") or "",
                "backfilled_release_date": chosen,
                "date_source": source,
                "date_confidence": best.confidence if best else 0.0,
                "date_evidence": best.evidence if best else "",
                "candidate_count": len(candidates),
                "candidates_json": json.dumps([candidate.to_dict() for candidate in candidates], sort_keys=True),
                "api_product": api_product,
                "release_notes_url": release_notes_url,
            }
        )
        if request_delay_seconds and index < len(selected_rows) - 1:
            sleep(request_delay_seconds)

    backfill_by_record = {row["record_id"]: row for row in backfill_rows}
    updated_manifest_rows: List[Dict[str, Any]] = []
    for row in all_rows:
        record_id = row.get("record_id")
        if record_id not in selected_ids:
            updated_manifest_rows.append(dict(row))
            continue
        backfill = backfill_by_record.get(str(record_id))
        updated = dict(row)
        if backfill and backfill.get("backfilled_release_date"):
            updated["release_date"] = backfill["backfilled_release_date"]
        if backfill:
            updated["netgear_original_release_date"] = row.get("release_date") or ""
            updated["date_source"] = backfill["date_source"]
            updated["date_confidence"] = backfill["date_confidence"]
            updated["date_evidence"] = backfill["date_evidence"]
            updated["date_candidates_json"] = backfill["candidates_json"]
            updated["netgear_release_notes_url"] = backfill["release_notes_url"]
        updated_manifest_rows.append(updated)

    product_summary = _product_summary(selected_rows, backfill_rows, product_cache)
    outputs = {
        "summary_json": str(out / "netgear_release_date_backfill_summary.json"),
        "backfill_jsonl": str(out / "netgear_release_date_backfill.jsonl"),
        "backfill_csv": str(out / "netgear_release_date_backfill.csv"),
        "product_summary_csv": str(out / "netgear_release_date_backfill_by_product.csv"),
        "updated_manifest_jsonl": str(out / "selected_component_manifest.netgear_backfilled.jsonl"),
        "updated_manifest_csv": str(out / "selected_component_manifest.netgear_backfilled.csv"),
        "markdown": str(out / "netgear_release_date_backfill.md"),
    }
    finished_at = utc_now_iso()
    summary = {
        "name": name,
        "started_at": started_at,
        "finished_at": finished_at,
        "generated_at": finished_at,
        "manifest": str(manifest_path),
        "plan_records": str(Path(plan_records)) if plan_records else None,
        "filters": {
            "as_of_date": cutoff.isoformat(),
            "max_records": max_records,
            "request_delay_seconds": request_delay_seconds,
            "timeout": timeout,
            "min_confidence": min_confidence,
            "enable_api": enable_api,
            "enable_kb": enable_kb,
            "enable_zip": enable_zip,
        },
        "input_rows": len(all_rows),
        "selected_rows": len(selected_rows),
        "backfilled_rows": sum(1 for row in backfill_rows if row.get("backfilled_release_date")),
        "still_missing_rows": sum(1 for row in backfill_rows if not row.get("backfilled_release_date")),
        "release_date_rows_after": sum(1 for row in updated_manifest_rows if _valid_date(row.get("release_date"), cutoff)),
        "netgear_release_date_rows_after": sum(
            1
            for row in updated_manifest_rows
            if str(row.get("vendor") or "").casefold() == "netgear" and _valid_date(row.get("release_date"), cutoff)
        ),
        "queried_products": len(product_cache),
        "source_counts": source_counts,
        "outputs": outputs,
    }
    write_json(Path(outputs["summary_json"]), summary)
    write_jsonl(Path(outputs["backfill_jsonl"]), backfill_rows)
    write_csv(Path(outputs["backfill_csv"]), backfill_rows, BACKFILL_FIELDS)
    write_csv(Path(outputs["product_summary_csv"]), product_summary, PRODUCT_FIELDS)
    write_jsonl(Path(outputs["updated_manifest_jsonl"]), updated_manifest_rows)
    write_csv(Path(outputs["updated_manifest_csv"]), updated_manifest_rows, _union_fields(updated_manifest_rows))
    Path(outputs["markdown"]).write_text(_markdown(summary, product_summary), encoding="utf-8")
    return summary


def _product_payload(
    api_product: str,
    *,
    client: HttpClient,
    cache: Dict[str, NetgearProductPayload],
) -> NetgearProductPayload:
    key = api_product.casefold()
    if key in cache:
        return cache[key]
    payload = {
        "namespace": "",
        "classname": "sw_nfb_downloadCenterController",
        "method": "getProductDetailSection",
        "isContinuation": False,
        "params": {"productName": api_product, "selectedLanguage": "en_US"},
        "cacheable": False,
    }
    try:
        response = client.post_json(
            NETGEAR_APEX_ENDPOINT,
            payload,
            headers={
                "Accept": "application/json",
                "Referer": f"https://www.netgear.com/support/product/{quote(api_product, safe='-_.~')}",
                "Origin": "https://www.netgear.com",
            },
        )
    except Exception as exc:
        result = NetgearProductPayload(api_product=api_product, status_code=0, error=str(exc), download_rows=[])
        cache[key] = result
        return result
    rows: List[Dict[str, Any]] = []
    error = ""
    if response.status_code < 400:
        try:
            outer = json.loads(response.text or "{}")
            inner = json.loads(outer.get("returnValue") or "{}")
            downloads = inner.get("Downloads") if isinstance(inner, dict) else []
            if isinstance(downloads, list):
                rows = [row for row in downloads if isinstance(row, dict)]
        except json.JSONDecodeError as exc:
            error = str(exc)
    result = NetgearProductPayload(
        api_product=api_product,
        status_code=response.status_code,
        error=error,
        download_rows=rows,
    )
    cache[key] = result
    return result


def _matching_api_row(row: Dict[str, Any], api_rows: Sequence[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    target_url = _canonical_url(row.get("download_url"))
    target_name = _filename(row.get("download_url"))
    version = _canonical_version(row.get("firmware_version"))
    for api_row in api_rows:
        api_url = _canonical_url(_absolute_url(str(api_row.get("DownloadURL") or ""), NETGEAR_DOWNLOAD_BASE_URL))
        if target_url and api_url == target_url:
            return api_row
    for api_row in api_rows:
        api_name = _filename(_absolute_url(str(api_row.get("DownloadURL") or ""), NETGEAR_DOWNLOAD_BASE_URL))
        if target_name and api_name.casefold() == target_name.casefold():
            return api_row
    if version:
        for api_row in api_rows:
            haystack = " ".join(str(api_row.get(key) or "") for key in ("Title", "DownloadURL"))
            if version in _canonical_version(haystack):
                return api_row
    return None


def _candidates_from_api_row(
    api_row: Dict[str, Any],
    *,
    row: Dict[str, Any],
    api_product: str,
    cutoff: date,
) -> List[NetgearDateCandidate]:
    candidates: List[NetgearDateCandidate] = []
    release_date = _valid_date(api_row.get("ReleaseDate"), cutoff)
    if release_date:
        candidates.append(
            NetgearDateCandidate(
                release_date=release_date,
                source="netgear_product_detail_api_release_date",
                confidence=0.98,
                evidence=_clip(json.dumps(_api_evidence(api_row), sort_keys=True)),
                api_product=api_product,
                release_notes_url=str(api_row.get("ReleaseNotesKB") or ""),
            )
        )
    return candidates


def _kb_candidates(
    url: str,
    *,
    client: HttpClient,
    cache: Dict[str, List[NetgearDateCandidate]],
    cutoff: date,
    api_product: str,
) -> List[NetgearDateCandidate]:
    if url in cache:
        return cache[url]
    candidates: List[NetgearDateCandidate] = []
    try:
        response = client.get(url)
    except Exception as exc:
        candidates.append(NetgearDateCandidate("", "netgear_kb_error", 0.0, str(exc), api_product=api_product, release_notes_url=url))
        cache[url] = candidates
        return candidates
    if response.status_code >= 400:
        candidates.append(
            NetgearDateCandidate(
                "",
                "netgear_kb_http_error",
                0.0,
                f"HTTP {response.status_code}",
                api_product=api_product,
                release_notes_url=url,
            )
        )
        cache[url] = candidates
        return candidates
    text = BeautifulSoup(response.text or "", "html.parser").get_text(" ", strip=True)
    for match in TEXTUAL_KB_DATE_RE.finditer(text):
        release_date = _valid_date(match.group(1), cutoff)
        if release_date:
            candidates.append(
                NetgearDateCandidate(
                    release_date=release_date,
                    source="netgear_release_notes_kb_text",
                    confidence=0.9,
                    evidence=_clip(match.group(0)),
                    api_product=api_product,
                    release_notes_url=url,
                )
            )
    for match in LAST_UPDATED_RE.finditer(text):
        release_date = _valid_date(match.group(1), cutoff)
        if release_date:
            candidates.append(
                NetgearDateCandidate(
                    release_date=release_date,
                    source="netgear_kb_last_updated",
                    confidence=0.45,
                    evidence=_clip(match.group(0)),
                    api_product=api_product,
                    release_notes_url=url,
                )
            )
    cache[url] = _dedupe_candidates(candidates)
    return cache[url]


def _zip_release_note_candidates(row: Dict[str, Any], *, cutoff: date) -> List[NetgearDateCandidate]:
    path = Path(str(row.get("firmware_path") or ""))
    if not path.exists() or not zipfile.is_zipfile(path):
        return []
    candidates: List[NetgearDateCandidate] = []
    try:
        with zipfile.ZipFile(path) as archive:
            for info in archive.infolist():
                if not _looks_netgear_release_note(info.filename):
                    continue
                release_date = _zip_date(info.date_time, cutoff)
                if not release_date:
                    continue
                candidates.append(
                    NetgearDateCandidate(
                        release_date=release_date,
                        source="netgear_zip_release_note_mtime",
                        confidence=0.76,
                        evidence=f"{Path(info.filename).name} mtime {release_date}",
                        evidence_path=info.filename,
                    )
                )
    except (OSError, zipfile.BadZipFile):
        return []
    return candidates


def _api_product_candidates(row: Dict[str, Any]) -> List[str]:
    candidates: List[str] = []
    source_url = str(row.get("source_url") or "")
    fragment = urlparse(source_url).fragment
    if fragment.startswith("product="):
        candidates.append(unquote(fragment.split("=", 1)[1]))
    for field in ("model",):
        value = str(row.get(field) or "").strip()
        if value:
            candidates.append(value)
    parsed = urlparse(str(row.get("download_url") or ""))
    parts = [unquote(part) for part in parsed.path.split("/") if part]
    for index, part in enumerate(parts):
        if part.casefold() == "gdc" and index + 1 < len(parts):
            candidates.append(parts[index + 1])
    return _unique(_normalize_api_product(value) for value in candidates if value)


def _normalize_api_product(value: str) -> str:
    return value.strip().strip("/").casefold()


def _load_plan_records(path: Path) -> Dict[str, Dict[str, Any]]:
    return {str(row.get("record_id")): row for row in load_jsonl(path) if row.get("record_id")}


def _merge_row(row: Dict[str, Any], plan_row: Dict[str, Any]) -> Dict[str, Any]:
    merged = dict(plan_row)
    merged.update({key: value for key, value in row.items() if value not in (None, "")})
    for key in ("source_url", "plugin_name", "firmware_path"):
        if not merged.get(key) and plan_row.get(key):
            merged[key] = plan_row.get(key)
    return merged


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


def _zip_date(date_time: Tuple[int, int, int, int, int, int], cutoff: date) -> Optional[str]:
    year, month, day, *_ = date_time
    if year <= 1980:
        return None
    try:
        parsed = date(year, month, day)
    except ValueError:
        return None
    if parsed > cutoff:
        return None
    return parsed.isoformat()


def _looks_netgear_release_note(path: str) -> bool:
    name = Path(path).name.casefold()
    if not any(token in name for token in ("release", "releasenote", "release_note", "relnotes")):
        return False
    return Path(name).suffix in {"", ".htm", ".html", ".txt", ".pdf", ".doc", ".docx", ".rtf"}


def _canonical_url(value: Any) -> str:
    url = str(value or "").strip()
    if not url:
        return ""
    parsed = urlparse(url)
    path = unquote(parsed.path).casefold()
    return f"{parsed.netloc.casefold()}{path}"


def _filename(value: Any) -> str:
    return Path(unquote(urlparse(str(value or "")).path)).name


def _canonical_version(value: Any) -> str:
    return re.sub(r"[^a-z0-9.]", "", str(value or "").casefold().lstrip("v"))


def _api_evidence(row: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "Title": row.get("Title"),
        "ReleaseDate": row.get("ReleaseDate"),
        "DownloadURL": row.get("DownloadURL"),
        "ReleaseNotesKB": row.get("ReleaseNotesKB"),
    }


def _best_candidate(candidates: Sequence[NetgearDateCandidate], *, min_confidence: float) -> Optional[NetgearDateCandidate]:
    valid = [candidate for candidate in candidates if candidate.release_date and candidate.confidence >= min_confidence]
    if not valid:
        return None
    return sorted(valid, key=lambda candidate: (-candidate.confidence, candidate.release_date, candidate.source))[0]


def _dedupe_candidates(candidates: Iterable[NetgearDateCandidate]) -> List[NetgearDateCandidate]:
    best: Dict[Tuple[str, str, str, str], NetgearDateCandidate] = {}
    for candidate in candidates:
        if not candidate.release_date:
            continue
        key = (candidate.release_date, candidate.source, candidate.evidence_path, candidate.release_notes_url)
        current = best.get(key)
        if current is None or candidate.confidence > current.confidence:
            best[key] = candidate
    return sorted(best.values(), key=lambda candidate: (-candidate.confidence, candidate.release_date, candidate.source))


def _product_summary(
    selected_rows: Sequence[Dict[str, Any]],
    backfill_rows: Sequence[Dict[str, Any]],
    product_cache: Dict[str, NetgearProductPayload],
) -> List[Dict[str, Any]]:
    requested: Dict[str, int] = {}
    for row in selected_rows:
        product = _api_product_candidates(row)[0] if _api_product_candidates(row) else ""
        requested[product] = requested.get(product, 0) + 1
    results: Dict[str, List[Dict[str, Any]]] = {}
    for row in backfill_rows:
        results.setdefault(str(row.get("api_product") or ""), []).append(row)
    rows: List[Dict[str, Any]] = []
    for product in sorted(set(requested) | set(results) | set(product_cache)):
        payload = product_cache.get(product.casefold()) or NetgearProductPayload(product, 0, "not queried", [])
        product_rows = results.get(product, [])
        rows.append(
            {
                "api_product": product,
                "requested_rows": requested.get(product, 0),
                "api_status": payload.status_code,
                "api_download_rows": len(payload.firmware_rows),
                "matched_rows": len(product_rows),
                "release_date_rows": sum(1 for row in product_rows if row.get("date_source") == "netgear_product_detail_api_release_date"),
                "release_notes_rows": sum(1 for row in product_rows if str(row.get("date_source") or "").startswith("netgear_release_notes")),
                "zip_release_note_rows": sum(1 for row in product_rows if row.get("date_source") == "netgear_zip_release_note_mtime"),
                "missing_rows": sum(1 for row in product_rows if not row.get("backfilled_release_date")),
            }
        )
    return rows


def _union_fields(rows: Sequence[Dict[str, Any]]) -> List[str]:
    fields: List[str] = []
    seen = set()
    for row in rows:
        for key in row:
            if key not in seen:
                seen.add(key)
                fields.append(key)
    return fields


def _markdown(summary: Dict[str, Any], product_summary: Sequence[Dict[str, Any]]) -> str:
    lines = [
        f"# NETGEAR Release-Date Backfill: {summary['name']}",
        "",
        f"- selected rows: {summary['selected_rows']}",
        f"- backfilled rows: {summary['backfilled_rows']}",
        f"- still missing rows: {summary['still_missing_rows']}",
        f"- NETGEAR rows with dates after: {summary['netgear_release_date_rows_after']}",
        f"- queried products: {summary['queried_products']}",
        f"- source counts: `{json.dumps(summary['source_counts'], sort_keys=True)}`",
        "",
        "## Product Summary",
        "",
        "| api product | requested | api status | api downloads | backfilled | missing |",
        "|---|---:|---:|---:|---:|---:|",
    ]
    for row in product_summary:
        backfilled = int(row["release_date_rows"]) + int(row["release_notes_rows"]) + int(row["zip_release_note_rows"])
        lines.append(
            "| {api_product} | {requested_rows} | {api_status} | {api_download_rows} | "
            "{backfilled} | {missing_rows} |".format(backfilled=backfilled, **row)
        )
    lines.extend(
        [
            "",
            "The runner only updates rows whose best candidate meets `min_confidence`. ",
            "NETGEAR KB `Last Updated` values are retained as low-confidence candidates and do not enter the conservative manifest by default.",
            "",
        ]
    )
    return "\n".join(lines)


def _clip(value: str, limit: int = 500) -> str:
    text = re.sub(r"\s+", " ", value or "").strip()
    return text[:limit]


def _unique(values: Iterable[str]) -> List[str]:
    seen = set()
    result = []
    for value in values:
        if value and value not in seen:
            seen.add(value)
            result.append(value)
    return result
