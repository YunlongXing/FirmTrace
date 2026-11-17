"""Backfill RouterOS release dates from an archived official changelog page."""

from __future__ import annotations

import argparse
from collections import Counter
from datetime import date, datetime, timezone
from hashlib import sha256
import json
from pathlib import Path
import re

from bs4 import BeautifulSoup
import requests


SOURCE_URL = "https://mikrotik.com/download/changelogs?channelFilter="
VERSION = re.compile(r"\d+\.\d+(?:\.\d+)?")
DATE = re.compile(r"\d{4}-\d{2}-\d{2}")
CHANNELS = {"Stable", "Long-term", "Testing", "Development"}


def parse_changelog(html: bytes, cutoff: date) -> dict[str, list[dict[str, str]]]:
    index: dict[str, list[dict[str, str]]] = {}
    soup = BeautifulSoup(html, "html.parser")
    for container in soup.select("div.flex.items-center.justify-between"):
        spans = container.find_all("span", recursive=True)
        if len(spans) != 2:
            continue
        version, published = (span.get_text(" ", strip=True) for span in spans)
        if not VERSION.fullmatch(version) or not DATE.fullmatch(published):
            continue
        try:
            parsed = date.fromisoformat(published)
        except ValueError:
            continue
        if parsed > cutoff:
            continue
        channels = [text for text in container.stripped_strings if text in CHANNELS]
        if len(channels) != 1:
            continue
        item = {"date": published, "channel": channels[0]}
        if item not in index.setdefault(version, []):
            index[version].append(item)
    return index


def build(manifest: Path, snapshot: Path, output_dir: Path, cutoff: date) -> dict:
    raw = snapshot.read_bytes()
    digest = sha256(raw).hexdigest()
    index = parse_changelog(raw, cutoff)
    updated = []
    audit = []
    for line in manifest.read_text(encoding="utf-8").splitlines():
        original = json.loads(line)
        row = dict(original)
        if row.get("vendor") == "MikroTik":
            version = str(row.get("firmware_version") or "")
            matches = index.get(version, [])
            status = "EXACT" if len(matches) == 1 else ("AMBIGUOUS" if matches else "NO_MATCH")
            match = matches[0] if status == "EXACT" else None
            audit.append({"record_id": row.get("record_id"), "version": version,
                          "status": status, "matches": matches,
                          "prior_release_date": row.get("release_date")})
            if match and not row.get("release_date"):
                row.update({
                    "release_date": match["date"],
                    "date_source": "mikrotik_official_changelog",
                    "date_confidence": 0.9,
                    "date_evidence": (
                        f"RouterOS {version} ({match['channel']}) published={match['date']}; "
                        f"{SOURCE_URL}; sha256={digest}"
                    ),
                })
        updated.append(row)
    output_dir.mkdir(parents=True, exist_ok=True)
    output_name = "extraction_input_manifest.mikrotik_changelog.jsonl"
    with (output_dir / output_name).open("w", encoding="utf-8") as handle:
        for row in updated:
            handle.write(json.dumps(row, sort_keys=True) + "\n")
    (output_dir / "mikrotik_date_audit.json").write_text(
        json.dumps(audit, indent=2) + "\n", encoding="utf-8"
    )
    summary = {
        "source_url": SOURCE_URL, "snapshot_sha256": digest,
        "as_of_date": cutoff.isoformat(), "input_rows": len(updated),
        "mikrotik_rows": len(audit),
        "status_counts": dict(Counter(item["status"] for item in audit)),
        "newly_dated": sum(
            item["status"] == "EXACT" and not item["prior_release_date"] for item in audit
        ),
        "generated_at": datetime.now(timezone.utc).isoformat(),
    }
    (output_dir / "summary.json").write_text(
        json.dumps(summary, indent=2) + "\n", encoding="utf-8"
    )
    return summary


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fetch-snapshot", type=Path)
    parser.add_argument("--manifest", type=Path)
    parser.add_argument("--snapshot", type=Path)
    parser.add_argument("--output-dir", type=Path)
    parser.add_argument("--as-of-date", type=date.fromisoformat)
    args = parser.parse_args()
    if args.fetch_snapshot:
        response = requests.get(SOURCE_URL, timeout=30)
        response.raise_for_status()
        args.fetch_snapshot.parent.mkdir(parents=True, exist_ok=True)
        args.fetch_snapshot.write_bytes(response.content)
        return
    if not all((args.manifest, args.snapshot, args.output_dir, args.as_of_date)):
        parser.error("--manifest, --snapshot, --output-dir, and --as-of-date are required")
    print(json.dumps(build(args.manifest, args.snapshot, args.output_dir, args.as_of_date), indent=2))


if __name__ == "__main__":
    main()
