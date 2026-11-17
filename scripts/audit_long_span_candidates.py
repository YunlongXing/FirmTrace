"""Build a read-only, provenance-preserving audit of selected long-span candidates.

The output describes advisory associations, not demonstrated vulnerable devices.
Human review decisions live in a separate case file and are never inferred from a
version-range match.
"""

from __future__ import annotations

import argparse
from collections import Counter
import csv
from datetime import date
import hashlib
import json
from pathlib import Path
import re
import sqlite3
import subprocess


SCM_DATE = re.compile(r"\$Date:\s*\d{4}[/.-]\d{1,2}[/.-]\d{1,2}")
URL_DATE = re.compile(r"/(20\d{6})/")


def date_flags(release_date: str | None, date_evidence: str | None, download_url: str | None) -> list[str]:
    flags: list[str] = []
    if date_evidence and SCM_DATE.search(date_evidence):
        flags.append("EMBEDDED_SCM_DATE_NOT_RELEASE_DATE")
    if release_date and download_url:
        for token in URL_DATE.findall(download_url):
            try:
                path_date = date.fromisoformat(f"{token[:4]}-{token[4:6]}-{token[6:]}")
                listed = date.fromisoformat(release_date[:10])
            except ValueError:
                continue
            if (listed - path_date).days > 365:
                flags.append("DOWNLOAD_PATH_DATE_MORE_THAN_ONE_YEAR_EARLIER")
                break
    return flags


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def _episode(db: sqlite3.Connection, case: dict) -> dict:
    rows = db.execute(
        """SELECT f.record_id, f.firmware_version, q.release_date, q.date_source,
                  q.quality, f.actual_sha256, f.raw_json, a.version, a.mapping_status,
                  a.match_method, a.backport_status, a.unresolved_conditions_json
           FROM advisory_associations a
           JOIN firmware_records f ON f.record_id = a.record_id
           JOIN release_date_quality q ON q.record_id = f.record_id
           WHERE f.vendor = ? AND f.product = ? AND f.model = ?
             AND a.canonical_id = ? AND a.vulnerability_id = ?
           ORDER BY q.release_date, f.record_id, a.version""",
        (case["vendor"], case["product"], case["model"], case["canonical_id"], case["cve"]),
    ).fetchall()
    releases: dict[str, dict] = {}
    for row in rows:
        (record_id, firmware_version, release_date, date_source, quality, digest,
         raw_json, version, status, method, backport, conditions) = row
        raw = json.loads(raw_json)
        entry = releases.setdefault(record_id, {
            "record_id": record_id,
            "firmware_version": firmware_version,
            "release_date": release_date,
            "date_source": date_source,
            "date_quality": quality,
            "date_evidence": raw.get("date_evidence"),
            "source_url": raw.get("source_url"),
            "download_url": raw.get("download_url"),
            "sha256": digest,
            "versions": set(),
            "mapping_statuses": set(),
            "match_methods": set(),
            "backport_statuses": set(),
            "unresolved_conditions": set(),
        })
        entry["versions"].add(version)
        entry["mapping_statuses"].add(status)
        entry["match_methods"].add(method)
        if backport:
            entry["backport_statuses"].add(backport)
        if conditions:
            entry["unresolved_conditions"].add(conditions)
    if not releases:
        raise ValueError(f"no association rows for case {case['id']}")
    for entry in releases.values():
        for key in ("versions", "mapping_statuses", "match_methods", "backport_statuses", "unresolved_conditions"):
            entry[key] = sorted(entry[key])
        entry["date_flags"] = date_flags(entry["release_date"], entry["date_evidence"], entry["download_url"])
    ordered = sorted(releases.values(), key=lambda r: (r["release_date"] or "", r["record_id"]))
    first, last = ordered[0], ordered[-1]
    span = (date.fromisoformat(last["release_date"]) - date.fromisoformat(first["release_date"])).days
    if span != case["expected_span_days"]:
        raise ValueError(f"case {case['id']} expected {case['expected_span_days']} days, got {span}")
    return {
        "case": case,
        "association_rows": len(rows),
        "distinct_releases": len(ordered),
        "observed_span_days_unvalidated": span,
        "date_quality_counts": dict(Counter(row["date_quality"] for row in ordered)),
        "versions": sorted({version for row in ordered for version in row["versions"]}),
        "first": first,
        "last": last,
        "releases": ordered,
    }


def _attach_stage3_evidence(episodes: list[dict], archive: Path) -> None:
    wanted = {}
    for episode in episodes:
        for endpoint in ("first", "last"):
            wanted.setdefault(episode[endpoint]["record_id"], []).append((episode, endpoint))
            episode[endpoint]["stage3_evidence"] = []
    process = subprocess.Popen(["zstd", "-dc", str(archive)], stdout=subprocess.PIPE, text=True)
    assert process.stdout is not None
    for line in process.stdout:
        row = json.loads(line)
        targets = wanted.get(row.get("record_id"), [])
        for episode, endpoint in targets:
            if row.get("component_name", "").casefold() != episode["case"]["component_name"].casefold():
                continue
            evidence = json.loads(row.get("evidence_json") or "[]")
            episode[endpoint]["stage3_evidence"].append({
                "identified_version": row.get("version"),
                "source_root": row.get("source_root"),
                "evidence": [{k: item.get(k) for k in ("file_path", "source_type", "version", "matched_text")}
                             for item in evidence],
            })
    if process.wait() != 0:
        raise RuntimeError(f"could not decompress {archive}")


def _attach_static_checks(episodes: list[dict]) -> None:
    for episode in episodes:
        for check in episode["case"].get("static_checks", []):
            endpoint = episode[check["endpoint"]]
            roots = {Path(row["source_root"]).resolve() for row in endpoint["stage3_evidence"]
                     if row["identified_version"] == check["identified_version"]}
            if len(roots) != 1:
                raise ValueError(f"case {episode['case']['id']} has no unique source root for static check")
            root = roots.pop()
            target = (root / check["relative_path"]).resolve()
            if not target.is_relative_to(root) or not target.is_file():
                raise ValueError(f"unsafe or missing static check file: {target}")
            result = subprocess.run(["readelf", "-d", str(target)], capture_output=True, text=True, check=True)
            needed = sorted(re.findall(r"\(NEEDED\).*?\[([^]]+)\]", result.stdout))
            endpoint.setdefault("static_checks", []).append({
                "tool": "readelf -d",
                "relative_path": check["relative_path"],
                "sha256": _sha256(target),
                "needed_libraries": needed,
            })


def _ranked_date_audit(db: sqlite3.Connection, ranked_path: Path) -> dict:
    with ranked_path.open(newline="", encoding="utf-8") as stream:
        candidates = list(csv.DictReader(stream))
    invalid_start = 0
    unresolved_start = 0
    first_record_ids: set[str] = set()
    for candidate in candidates:
        rows = db.execute(
            """SELECT f.record_id, f.raw_json FROM firmware_records f
               JOIN advisory_associations a ON a.record_id = f.record_id
               WHERE f.vendor = ? AND f.product = ? AND f.model = ?
                 AND f.release_date = ? AND a.vulnerability_id = ?
               GROUP BY f.record_id""",
            (candidate["vendor"], candidate["product"], candidate["model"],
             candidate["first_observed_release"], candidate["vulnerability_id"]),
        ).fetchall()
        if not rows:
            unresolved_start += 1
            continue
        first_record_ids.update(row[0] for row in rows)
        if all("EMBEDDED_SCM_DATE_NOT_RELEASE_DATE" in date_flags(
            candidate["first_observed_release"], json.loads(raw).get("date_evidence"),
            json.loads(raw).get("download_url")) for _, raw in rows):
            invalid_start += 1
    return {
        "ranked_rows": len(candidates),
        "vendor_counts": dict(Counter(row["vendor"] for row in candidates)),
        "first_date_counts": dict(Counter(row["first_observed_release"] for row in candidates)),
        "rows_whose_all_first_date_records_are_embedded_scm_dates": invalid_start,
        "rows_without_matching_first_date_records": unresolved_start,
        "distinct_first_date_record_ids": len(first_record_ids),
        "interpretation": "An embedded source-control date cannot establish a firmware release date.",
    }


def build_audit(database: Path, archive: Path, cases_path: Path, output: Path,
                ranked_path: Path | None = None) -> dict:
    cases = json.loads(cases_path.read_text(encoding="utf-8"))
    if not cases or len({case["id"] for case in cases}) != len(cases):
        raise ValueError("case IDs must be unique and non-empty")
    db = sqlite3.connect(f"file:{database}?mode=ro", uri=True)
    try:
        episodes = [_episode(db, case) for case in cases]
        ranked = _ranked_date_audit(db, ranked_path) if ranked_path else None
    finally:
        db.close()
    _attach_stage3_evidence(episodes, archive)
    _attach_static_checks(episodes)
    output.mkdir(parents=True, exist_ok=False)
    report = {
        "source_database": str(database),
        "source_stage3_archive": str(archive),
        "source_case_file": str(cases_path),
        "case_file_sha256": _sha256(cases_path),
        "case_count": len(episodes),
        "dispositions": dict(Counter(ep["case"]["disposition"] for ep in episodes)),
        "ranked_candidate_date_audit": ranked,
        "interpretation": "Audited association candidates only; no verdict proves exploitability or deployed-device exposure.",
    }
    (output / "summary.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    with (output / "cases.jsonl").open("w", encoding="utf-8") as stream:
        for episode in episodes:
            stream.write(json.dumps(episode, sort_keys=True) + "\n")
    with (output / "SHA256SUMS").open("w", encoding="utf-8") as stream:
        for name in ("summary.json", "cases.jsonl"):
            stream.write(f"{_sha256(output / name)}  {name}\n")
    return report


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--database", type=Path, required=True)
    parser.add_argument("--stage3-archive", type=Path, required=True)
    parser.add_argument("--cases", type=Path, required=True)
    parser.add_argument("--ranked-candidates", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(build_audit(args.database, args.stage3_archive, args.cases, args.output,
                                 args.ranked_candidates), indent=2))


if __name__ == "__main__":
    main()
