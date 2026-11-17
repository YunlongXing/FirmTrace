"""Apply strictly verified AVM note dates to a new materialization manifest."""

from __future__ import annotations

import argparse
from collections import Counter
from datetime import date, datetime, timezone
from hashlib import sha256
import json
from pathlib import Path
from urllib.parse import urlsplit

from scripts.audit_avm_release_notes import assess, parse_note


DATE_SOURCE = "avm_official_release_note"


def load_audits(paths: list[Path]) -> dict[str, dict]:
    audits = {}
    for path in paths:
        for line in path.read_text(encoding="utf-8").splitlines():
            row = json.loads(line)
            record_id = row["record_id"]
            if record_id in audits:
                raise ValueError(f"duplicate AVM audit record: {record_id}")
            audits[record_id] = {**row, "snapshot_dir": path.parent / "note_snapshots"}
    return audits


def verified_date(record: dict, audit: dict, cutoff: date) -> tuple[str | None, str]:
    if audit.get("http_status") != 200:
        return None, "NO_NOTE"
    digest = audit.get("note_sha256")
    if not digest:
        return None, "NO_SNAPSHOT_HASH"
    snapshot = audit["snapshot_dir"] / f"{digest}.txt"
    if not snapshot.is_file():
        return None, "MISSING_SNAPSHOT"
    raw = snapshot.read_bytes()
    if sha256(raw).hexdigest() != digest:
        return None, "SNAPSHOT_HASH_MISMATCH"
    note = parse_note(raw.decode("utf-8", errors="replace"))
    if any(note.get(field) != audit.get("note_" + field)
           for field in ("version", "release_date", "product")):
        return None, "AUDIT_SNAPSHOT_MISMATCH"
    if audit.get("note_url") != str(record.get("download_url") or "").rsplit("/", 1)[0] + "/info_en.txt":
        return None, "URL_MISMATCH"
    if assess(record, note, cutoff) != "EXACT_CANDIDATE":
        return None, "NOT_EXACT"
    filename = Path(urlsplit(str(record.get("download_url") or "")).path).name
    if str(record.get("firmware_version")) not in filename:
        return None, "FILENAME_VERSION_MISMATCH"
    return str(note["release_date"]), "VERIFIED"


def build(plan: Path, materialized: Path, audits: list[Path], output_dir: Path,
          cutoff: date) -> dict:
    audit_by_id = load_audits(audits)
    planned = {r["record_id"]: r for r in
               (json.loads(line) for line in plan.read_text(encoding="utf-8").splitlines())}
    rows = [json.loads(line) for line in materialized.read_text(encoding="utf-8").splitlines()]
    if len({r["record_id"] for r in rows}) != len(rows):
        raise ValueError("duplicate materialized record IDs")
    avm_ids = {record_id for record_id, row in planned.items() if row.get("vendor") == "AVM"}
    if set(audit_by_id) != avm_ids:
        raise ValueError("AVM audit does not cover all planned AVM records")
    updated = []
    outcomes = []
    for original in rows:
        row = dict(original)
        if row.get("vendor") == "AVM":
            record_id = row["record_id"]
            plan_row = planned[record_id]
            if row.get("download_url") != plan_row.get("download_url"):
                raise ValueError(f"changed download URL for {record_id}")
            published, outcome = verified_date(plan_row, audit_by_id[record_id], cutoff)
            if published and not row.get("release_date"):
                digest = audit_by_id[record_id]["note_sha256"]
                url = audit_by_id[record_id]["note_url"]
                row.update({
                    "release_date": published,
                    "date_source": DATE_SOURCE,
                    "date_confidence": 0.9,
                    "date_evidence": (
                        f"product={audit_by_id[record_id]['note_product']}; "
                        f"version={audit_by_id[record_id]['note_version']}; "
                        f"Release Date={published}; {url}; sha256={digest}"
                    ),
                })
            outcomes.append({"record_id": record_id, "outcome": outcome,
                             "release_date": published,
                             "original_release_date": original.get("release_date")})
        updated.append(row)
    output_dir.mkdir(parents=True, exist_ok=True)
    (output_dir / "avm_date_audit.jsonl").write_text(
        "".join(json.dumps(item, sort_keys=True) + "\n" for item in outcomes),
        encoding="utf-8",
    )
    (output_dir / "extraction_input_manifest.avm_release_notes.jsonl").write_text(
        "".join(json.dumps(item, sort_keys=True) + "\n" for item in updated),
        encoding="utf-8",
    )
    summary = {
        "as_of_date": cutoff.isoformat(), "input_rows": len(rows),
        "planned_avm_rows": len(avm_ids), "materialized_avm_rows": len(outcomes),
        "outcomes": dict(Counter(item["outcome"] for item in outcomes)),
        "newly_dated": sum(item["outcome"] == "VERIFIED" and
                           not item["original_release_date"] for item in outcomes),
        "generated_at": datetime.now(timezone.utc).isoformat(),
    }
    (output_dir / "summary.json").write_text(
        json.dumps(summary, indent=2) + "\n", encoding="utf-8"
    )
    return summary


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--plan", type=Path, required=True)
    parser.add_argument("--materialized", type=Path, required=True)
    parser.add_argument("--audit", type=Path, action="append", required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--as-of-date", type=date.fromisoformat, required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.plan, args.materialized, args.audit,
                           args.output_dir, args.as_of_date), indent=2))


if __name__ == "__main__":
    main()
