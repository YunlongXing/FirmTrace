"""Compare Synology download headers with exact-file archive timestamps."""

from __future__ import annotations

import argparse
import csv
from datetime import date
import json
from pathlib import Path
from statistics import median
from time import sleep

import requests

from firmtrace.collection.release_dates import _synology_archive_page_candidates


FIELDS = [
    "record_id", "model", "firmware_version", "download_url", "source_url",
    "head_date", "head_source", "head_confidence", "archive_date",
    "archive_source", "archive_evidence", "archive_page_status",
    "day_delta_head_minus_archive", "audit_status",
]


def audit(manifest: Path, backfill: Path, output_dir: Path, *, max_pages: int = 100,
          delay: float = 0.3, timeout: float = 20.0, as_of_date: date | None = None,
          get=None) -> dict:
    """Write a comparison without changing either input or assigning release dates."""
    if max_pages < 1 or delay < 0 or timeout <= 0:
        raise ValueError("max_pages and timeout must be positive; delay cannot be negative")
    cutoff = as_of_date or date.today()
    by_id = {row["record_id"]: row for row in csv.DictReader(backfill.open(newline="", encoding="utf-8"))}
    rows = []
    with manifest.open(encoding="utf-8") as handle:
        for line in handle:
            row = json.loads(line)
            if str(row.get("vendor", "")).casefold() == "synology" and row.get("record_id") in by_id:
                rows.append(row)
    sources = {str(row.get("source_url") or "") for row in rows if row.get("source_url")}
    if len(sources) > max_pages:
        raise ValueError(f"{len(sources)} archive pages exceed --max-pages={max_pages}")

    if get is None:
        session = requests.Session()
        session.headers.update({"User-Agent": "FIRMTRACE date-source audit"})
        get = lambda url: session.get(url, timeout=timeout)

    cache = {}
    for index, url in enumerate(sorted(sources)):
        try:
            response = get(url)
            cache[url] = (response.status_code, response.text if response.status_code == 200 else "")
        except requests.RequestException as exc:
            cache[url] = (f"ERROR:{type(exc).__name__}", "")
        if delay and index < len(sources) - 1:
            sleep(delay)

    output = []
    deltas = []
    for row in rows:
        old = by_id[row["record_id"]]
        url = str(row.get("source_url") or "")
        status, body = cache.get(url, ("NO_SOURCE_URL", ""))
        candidates = _synology_archive_page_candidates(
            body, row=row, cutoff=cutoff, source_url=url
        ) if body else []
        archive_dates = {candidate.release_date for candidate in candidates}
        archive_date = next(iter(archive_dates)) if len(archive_dates) == 1 else ""
        head_date = old.get("backfilled_release_date") or ""
        delta = ""
        audit_status = "NO_EXACT_ARCHIVE_MATCH" if not archive_dates else "AMBIGUOUS_ARCHIVE_DATE"
        if archive_date and head_date:
            delta = (date.fromisoformat(head_date) - date.fromisoformat(archive_date)).days
            deltas.append(delta)
            audit_status = "MATCH" if delta == 0 else "DIFFERENT"
        output.append({
            "record_id": row["record_id"], "model": row.get("model") or "",
            "firmware_version": row.get("firmware_version") or "",
            "download_url": row.get("download_url") or "", "source_url": url,
            "head_date": head_date, "head_source": old.get("date_source") or "",
            "head_confidence": old.get("date_confidence") or "",
            "archive_date": archive_date,
            "archive_source": "synology_archive_last_modified" if archive_date else "",
            "archive_evidence": candidates[0].evidence if archive_date else "",
            "archive_page_status": status, "day_delta_head_minus_archive": delta,
            "audit_status": audit_status,
        })
    summary = {
        "as_of_date": cutoff.isoformat(),
        "input_rows": len(rows), "source_pages": len(sources),
        "exact_archive_matches": sum(bool(row["archive_date"]) for row in output),
        "same_date": sum(row["audit_status"] == "MATCH" for row in output),
        "different_date": sum(row["audit_status"] == "DIFFERENT" for row in output),
        "unresolved": sum(row["audit_status"] not in {"MATCH", "DIFFERENT"} for row in output),
        "median_day_delta_head_minus_archive": median(deltas) if deltas else None,
        "min_day_delta": min(deltas) if deltas else None,
        "max_day_delta": max(deltas) if deltas else None,
        "interpretation": "Both values are file-modification proxies, not verified public release dates.",
    }
    output_dir.mkdir(parents=True, exist_ok=True)
    with (output_dir / "synology_date_source_audit.csv").open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=FIELDS)
        writer.writeheader()
        writer.writerows(output)
    (output_dir / "summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    return summary


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--backfill", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--max-pages", type=int, default=100)
    parser.add_argument("--delay", type=float, default=0.3)
    parser.add_argument("--timeout", type=float, default=20.0)
    parser.add_argument("--as-of-date", type=date.fromisoformat, required=True)
    args = parser.parse_args()
    print(json.dumps(audit(args.manifest, args.backfill, args.output_dir,
                           max_pages=args.max_pages, delay=args.delay, timeout=args.timeout,
                           as_of_date=args.as_of_date), indent=2))


if __name__ == "__main__":
    main()
