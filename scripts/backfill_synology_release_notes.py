"""Match Synology DSM firmware builds to vendor-published release-note dates."""

from __future__ import annotations

import argparse
import csv
from datetime import date, datetime, timezone
from hashlib import sha256
import json
from pathlib import Path
import re

import requests


API_URL = "https://www.synology.com/api/releaseNote/findChangeLog"
BUILD_RE = re.compile(r"^(\d{5})-(\d+)$")
NOTE_RE = re.compile(r"-([0-9]{5}) Update ([0-9]+)$")
FIELDS = [
    "record_id", "model", "firmware_version", "release_date", "date_source",
    "date_confidence", "official_note_version", "api_url", "api_snapshot_sha256",
    "head_date", "archive_date", "status",
]


def fetch_snapshot(path: Path, *, timeout: float = 30.0) -> None:
    """Save the vendor API response verbatim for reproducibility."""
    response = requests.get(API_URL, params={"identify": "DSM", "lang": "enu"}, timeout=timeout)
    response.raise_for_status()
    response.json()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(response.content)


def note_index(payload: dict, cutoff: date) -> dict[tuple[str, str], list[dict]]:
    notes = payload["info"]["versions"]["DSM"]["all_versions"]
    index: dict[tuple[str, str], list[dict]] = {}
    for note in notes:
        match = NOTE_RE.search(str(note.get("version") or ""))
        published = str(note.get("publish_date") or "")
        if not match or not published:
            continue
        try:
            parsed = date.fromisoformat(published)
        except ValueError:
            continue
        if parsed > cutoff:
            continue
        index.setdefault(match.groups(), []).append(note)
    return index


def build(manifest: Path, audit_csv: Path, api_json: Path, output_dir: Path,
          *, cutoff: date) -> dict:
    """Write a new manifest; preserve prior proxy evidence and original inputs."""
    api_bytes = api_json.read_bytes()
    api_hash = sha256(api_bytes).hexdigest()
    index = note_index(json.loads(api_bytes), cutoff)
    with audit_csv.open(newline="", encoding="utf-8") as handle:
        audited = {row["record_id"]: row for row in csv.DictReader(handle)}
    rows = []
    with manifest.open(encoding="utf-8") as handle:
        rows = [json.loads(line) for line in handle]

    outputs = []
    updated = []
    status_counts: dict[str, int] = {}
    for original in rows:
        row = dict(original)
        if str(row.get("vendor") or "").casefold() != "synology":
            updated.append(row)
            continue
        version = str(row.get("firmware_version") or "")
        match = BUILD_RE.fullmatch(version)
        notes = index.get(match.groups(), []) if match else []
        audit = audited.get(str(row.get("record_id") or ""), {})
        status = "EXACT_NOTE" if len(notes) == 1 else ("AMBIGUOUS_NOTE" if notes else "NO_NOTE")
        status_counts[status] = status_counts.get(status, 0) + 1
        note = notes[0] if len(notes) == 1 else {}
        published = str(note.get("publish_date") or "")
        outputs.append({
            "record_id": row.get("record_id") or "", "model": row.get("model") or "",
            "firmware_version": version, "release_date": published,
            "date_source": "synology_dsm_release_note_api" if published else "",
            "date_confidence": 0.9 if published else 0.0,
            "official_note_version": note.get("version") or "",
            "api_url": API_URL + "?identify=DSM&lang=enu",
            "api_snapshot_sha256": api_hash, "head_date": audit.get("head_date") or "",
            "archive_date": audit.get("archive_date") or "", "status": status,
        })
        if published and not row.get("release_date"):
            row["release_date"] = published
            row["date_source"] = "synology_dsm_release_note_api"
            row["date_confidence"] = 0.9
            row["date_evidence"] = (
                f"{note['version']} publish_date={published}; "
                f"{API_URL}?identify=DSM&lang=enu; sha256={api_hash}"
            )
            row["date_candidates_json"] = json.dumps([
                {"source": "synology_dsm_release_note_api", "date": published,
                 "version": note["version"], "confidence": 0.9},
                {"source": "synology_download_last_modified", "date": audit.get("head_date") or ""},
                {"source": "synology_archive_last_modified", "date": audit.get("archive_date") or ""},
            ], sort_keys=True)
        updated.append(row)

    output_dir.mkdir(parents=True, exist_ok=True)
    with (output_dir / "synology_release_note_dates.csv").open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=FIELDS)
        writer.writeheader()
        writer.writerows(outputs)
    with (output_dir / "extraction_input_manifest.release_notes.jsonl").open("w", encoding="utf-8") as handle:
        for row in updated:
            handle.write(json.dumps(row, sort_keys=True) + "\n")
    summary = {
        "as_of_date": cutoff.isoformat(), "input_manifest_rows": len(rows),
        "synology_rows": len(outputs), "matched_rows": status_counts.get("EXACT_NOTE", 0),
        "status_counts": status_counts, "api_snapshot_sha256": api_hash,
        "official_vs_head_different": sum(
            bool(row["release_date"] and row["head_date"] and row["release_date"] != row["head_date"])
            for row in outputs
        ),
        "official_vs_archive_different": sum(
            bool(row["release_date"] and row["archive_date"] and row["release_date"] != row["archive_date"])
            for row in outputs
        ),
        "generated_at": datetime.now(timezone.utc).isoformat(),
    }
    (output_dir / "summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    return summary


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fetch-snapshot", type=Path)
    parser.add_argument("--manifest", type=Path)
    parser.add_argument("--audit-csv", type=Path)
    parser.add_argument("--api-json", type=Path)
    parser.add_argument("--output-dir", type=Path)
    parser.add_argument("--as-of-date", type=date.fromisoformat)
    args = parser.parse_args()
    if args.fetch_snapshot:
        fetch_snapshot(args.fetch_snapshot)
        return
    if not all((args.manifest, args.audit_csv, args.api_json, args.output_dir, args.as_of_date)):
        parser.error("--manifest, --audit-csv, --api-json, --output-dir, and --as-of-date are required")
    print(json.dumps(build(args.manifest, args.audit_csv, args.api_json, args.output_dir,
                           cutoff=args.as_of_date), indent=2))


if __name__ == "__main__":
    main()
