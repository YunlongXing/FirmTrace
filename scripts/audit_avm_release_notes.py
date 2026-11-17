"""Bounded audit of AVM firmware release notes; never mutates metadata."""

from __future__ import annotations

import argparse
from datetime import date, datetime, timezone
from hashlib import sha256
import json
from pathlib import Path
import re
from urllib.parse import urlsplit

import requests


NOTE_NAME = "info_en.txt"
VERSION_RE = re.compile(r"^\s*Version:\s*(?:FRITZ!OS\s*)?([0-9]+\.[0-9]+)\s*$", re.I | re.M)
DATE_RE = re.compile(r"^\s*Release\s+date:\s*([0-9./-]+)\s*$", re.I | re.M)
PRODUCT_RE = re.compile(r"^\s*(?:Product|Produkt):\s*(.+?)\s*$", re.I | re.M)
MODEL_RE = re.compile(r"\b[0-9]{3,4}\s*(?:AX|E|XGS|Fiber)?\b", re.I)


def model_token(value: str) -> str | None:
    match = MODEL_RE.search(value)
    if not match:
        return None
    suffix = value[match.start():].casefold()
    return re.sub(r"[^a-z0-9]", "", suffix)


def parse_note(text: str) -> dict[str, str | None]:
    version_match = VERSION_RE.search(text)
    date_match = DATE_RE.search(text)
    product_match = PRODUCT_RE.search(text)
    published = None
    if date_match:
        raw = date_match.group(1)
        for fmt in ("%m/%d/%Y", "%m/%d/%y", "%d.%m.%Y", "%Y-%m-%d"):
            try:
                published = datetime.strptime(raw, fmt).date().isoformat()
                break
            except ValueError:
                continue
    return {
        "version": version_match.group(1) if version_match else None,
        "release_date": published,
        "product": product_match.group(1) if product_match else None,
    }


def assess(row: dict, note: dict[str, str | None], cutoff: date) -> str:
    if not note["version"] or not note["release_date"]:
        return "INCOMPLETE_NOTE"
    if date.fromisoformat(note["release_date"]) > cutoff:
        return "FUTURE_NOTE"
    version = str(row.get("firmware_version") or "")
    if version == "unknown" or not version:
        return "UNKNOWN_VERSION"
    if not re.fullmatch(r"[0-9]+\.[0-9]+", version):
        return "NONSTANDARD_VERSION"
    if tuple(map(int, version.split("."))) != tuple(map(int, note["version"].split("."))):
        return "VERSION_MISMATCH"
    expected = model_token(str(row.get("model") or ""))
    observed = model_token(str(note["product"] or ""))
    if not expected or not observed or expected != observed:
        return "MODEL_MISMATCH"
    return "EXACT_CANDIDATE"


def audit(plan: Path, output_dir: Path, *, limit: int, offset: int = 0, cutoff: date,
          session: requests.Session | None = None) -> dict:
    if limit < 1 or offset < 0:
        raise ValueError("limit must be positive and offset nonnegative")
    rows = [json.loads(line) for line in plan.read_text(encoding="utf-8").splitlines()]
    candidates = [row for row in rows if row.get("vendor") == "AVM"]
    # Prefer versioned rows, where an exact match can be assessed.
    candidates.sort(key=lambda row: (row.get("firmware_version") in (None, "unknown"),
                                      str(row.get("record_id") or "")))
    output_dir.mkdir(parents=True, exist_ok=True)
    snapshot_dir = output_dir / "note_snapshots"
    snapshot_dir.mkdir(exist_ok=True)
    client = session or requests.Session()
    fetched: dict[str, tuple[int, bytes]] = {}
    audit_rows = []
    for row in candidates[offset:offset + limit]:
        url = str(row["download_url"]).rsplit("/", 1)[0] + "/" + NOTE_NAME
        if urlsplit(url).hostname != "download.avm.de":
            raise ValueError("unexpected note host")
        if url not in fetched:
            try:
                response = client.get(url, timeout=10)
                fetched[url] = (response.status_code, response.content)
            except requests.RequestException:
                fetched[url] = (0, b"")
        status, content = fetched[url]
        digest = sha256(content).hexdigest() if status == 200 else None
        if digest:
            (snapshot_dir / f"{digest}.txt").write_bytes(content)
        note = parse_note(content.decode("utf-8", errors="replace")) if status == 200 else {}
        outcome = assess(row, note, cutoff) if status == 200 else "HTTP_OR_NETWORK_ERROR"
        audit_rows.append({
            "record_id": row.get("record_id"), "model": row.get("model"),
            "firmware_version": row.get("firmware_version"), "note_url": url,
            "http_status": status, "note_sha256": digest,
            "note_product": note.get("product"), "note_version": note.get("version"),
            "note_release_date": note.get("release_date"), "outcome": outcome,
        })
    (output_dir / "audit.jsonl").write_text(
        "".join(json.dumps(row, sort_keys=True) + "\n" for row in audit_rows), encoding="utf-8"
    )
    counts: dict[str, int] = {}
    for row in audit_rows:
        counts[row["outcome"]] = counts.get(row["outcome"], 0) + 1
    summary = {"source": "AVM info_en.txt", "as_of_date": cutoff.isoformat(),
               "offset": offset, "limit": limit,
               "plan_avm_rows": len(candidates), "audited_rows": len(audit_rows),
               "unique_note_urls": len(fetched), "outcomes": counts,
               "generated_at": datetime.now(timezone.utc).isoformat()}
    (output_dir / "summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    return summary


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--plan", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--limit", type=int, default=30)
    parser.add_argument("--offset", type=int, default=0)
    parser.add_argument("--as-of-date", type=date.fromisoformat, required=True)
    args = parser.parse_args()
    print(json.dumps(audit(args.plan, args.output_dir, limit=args.limit, offset=args.offset,
                           cutoff=args.as_of_date), indent=2))


if __name__ == "__main__":
    main()
