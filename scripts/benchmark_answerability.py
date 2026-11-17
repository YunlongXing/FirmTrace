"""Measure which frozen firmware records can support evidence-backed queries."""

from __future__ import annotations

import argparse
import csv
from hashlib import sha256
import json
from pathlib import Path
import sqlite3


def benchmark(database: Path, audit_summary: Path, audit_cases: Path, output: Path) -> dict:
    if output.exists():
        raise FileExistsError(output)
    output.mkdir(parents=True)
    db = sqlite3.connect(f"file:{database}?mode=ro", uri=True)
    try:
        records = db.execute("SELECT COUNT(*) FROM firmware_records").fetchone()[0]
        hashes = db.execute("""SELECT COUNT(*) FROM firmware_records f
            LEFT JOIN firmware_artifact_summary a ON a.record_id=f.record_id
            WHERE COALESCE(a.firmware_sha256,f.actual_sha256) IS NOT NULL""").fetchone()[0]
        official = db.execute("SELECT COUNT(*) FROM release_date_quality WHERE quality=?",
                              ("OFFICIAL_EXPLICIT",)).fetchone()[0]
        component = db.execute("SELECT COUNT(DISTINCT record_id) FROM component_versions").fetchone()[0]
        versioned = db.execute("SELECT COUNT(DISTINCT record_id) FROM component_versions WHERE version!=''").fetchone()[0]
        official_versioned = db.execute("""SELECT COUNT(DISTINCT c.record_id)
            FROM component_versions c JOIN release_date_quality q ON q.record_id=c.record_id
            WHERE c.version!='' AND q.quality=?""", ("OFFICIAL_EXPLICIT",)).fetchone()[0]
        fully_observed = db.execute("""SELECT COUNT(DISTINCT c.record_id)
            FROM component_versions c JOIN release_date_quality q ON q.record_id=c.record_id
            JOIN firmware_records f ON f.record_id=c.record_id
            LEFT JOIN firmware_artifact_summary a ON a.record_id=c.record_id
            WHERE c.version!='' AND q.quality=?
              AND COALESCE(a.firmware_sha256,f.actual_sha256) IS NOT NULL""",
            ("OFFICIAL_EXPLICIT",)).fetchone()[0]
    finally:
        db.close()
    ranked = json.loads(audit_summary.read_text(encoding="utf-8"))["ranked_candidate_date_audit"]
    cases = [json.loads(line) for line in audit_cases.read_text(encoding="utf-8").splitlines() if line]
    rows = [
        ("metadata_record", records), ("verified_hash", hashes),
        ("official_explicit_date", official), ("tracked_component", component),
        ("versioned_tracked_component", versioned),
        ("official_date_and_versioned_component", official_versioned),
        ("official_date_versioned_component_and_hash", fully_observed),
    ]
    with (output / "answerability.csv").open("w", newline="", encoding="utf-8") as stream:
        writer = csv.writer(stream)
        writer.writerow(["evidence_requirement", "record_count", "fraction_of_metadata_records"])
        writer.writerows((name, value, f"{value / records:.6f}") for name, value in rows)
    with (output / "case_dispositions.csv").open("w", newline="", encoding="utf-8") as stream:
        writer = csv.writer(stream)
        writer.writerow(["case_id", "candidate_span_days", "date_assessment", "version_assessment",
                         "applicability_assessment", "disposition"])
        for case in cases:
            item = case["case"]
            writer.writerow([item["id"], case["observed_span_days_unvalidated"], item["date_assessment"],
                             item["version_assessment"], item["applicability_assessment"], item["disposition"]])
    report = {
        "counts": dict(rows),
        "ranked_candidate_rows": ranked["ranked_rows"],
        "ranked_candidates_with_invalid_embedded_scm_start": ranked["rows_whose_all_first_date_records_are_embedded_scm_dates"],
        "audited_cases": len(cases),
        "cases_supporting_validated_vulnerability_survival": sum(
            case["case"]["disposition"] == "VALIDATED_VULNERABILITY_SURVIVAL" for case in cases),
        "scope": "Bounded answerability and error-audit pilot, not a population precision estimate or external baseline win.",
    }
    (output / "summary.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    with (output / "SHA256SUMS").open("w", encoding="utf-8") as stream:
        for name in ("answerability.csv", "case_dispositions.csv", "summary.json"):
            stream.write(f"{sha256((output / name).read_bytes()).hexdigest()}  {name}\n")
    return report


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--database", type=Path, required=True)
    parser.add_argument("--audit-summary", type=Path, required=True)
    parser.add_argument("--audit-cases", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(benchmark(args.database, args.audit_summary, args.audit_cases, args.output), indent=2))


if __name__ == "__main__":
    main()
