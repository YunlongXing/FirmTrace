"""Create a reviewable, sanitized metadata-only release from a frozen catalog."""

from __future__ import annotations

import argparse
import csv
import gzip
from hashlib import sha256
import ipaddress
import json
from pathlib import Path
import re
import sqlite3
from urllib.parse import urlsplit, urlunsplit


UNSAFE = re.compile(r"(?i)(/workspace/|/home/|/Users/|OPENAI_API_KEY|PRIVATE KEY)")


def public_url(value: str | None) -> tuple[str, bool]:
    if not value:
        return "", False
    parts = urlsplit(value)
    host = parts.hostname or ""
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        address = None
    if parts.scheme not in ("http", "https") or not host or (address and not address.is_global):
        return "", True
    if host in ("localhost",) or host.endswith((".local", ".internal")):
        return "", True
    path = parts.path or "/"
    if UNSAFE.search(path):
        return "", True
    return urlunsplit((parts.scheme, host.lower(), path, "", "")), bool(parts.query or parts.fragment or parts.username)


def _digest(path: Path) -> str:
    result = sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(4 * 1024 * 1024), b""):
            result.update(block)
    return result.hexdigest()


def _write_gzip_csv(path: Path, fields: list[str], rows) -> int:
    count = 0
    with path.open("wb") as binary:
        with gzip.GzipFile(filename="", mode="wb", fileobj=binary, mtime=0) as compressed:
            import io
            with io.TextIOWrapper(compressed, encoding="utf-8", newline="") as text:
                writer = csv.DictWriter(text, fieldnames=fields)
                writer.writeheader()
                for row in rows:
                    if any(UNSAFE.search(str(value)) for value in row.values() if value is not None):
                        raise ValueError("private path or secret marker in public row")
                    writer.writerow(row)
                    count += 1
    return count


def build(database: Path, output: Path) -> dict:
    if output.exists():
        raise FileExistsError(output)
    output.mkdir(parents=True)
    db = sqlite3.connect(f"file:{database}?mode=ro", uri=True)
    try:
        records = db.execute("""
            SELECT f.record_id, f.vendor, f.product, f.model, f.firmware_version,
                   q.release_date, q.date_source, q.quality, f.raw_json,
                   f.materialization_status, f.extraction_status,
                   COALESCE(a.firmware_sha256, f.actual_sha256),
                   COALESCE(a.best_extraction_status, f.extraction_status),
                   a.filesystem_type, a.number_of_files, a.extracted_size
            FROM firmware_records f
            JOIN release_date_quality q ON q.record_id = f.record_id
            LEFT JOIN firmware_artifact_summary a ON a.record_id = f.record_id
            ORDER BY f.record_id
        """)

        def public_records():
            for (record_id, vendor, product, model, firmware_version, release_date, date_source,
                 date_quality, raw_json, materialization, extraction, digest, best_extraction,
                 filesystem, files, extracted_size) in records:
                raw = json.loads(raw_json)
                source_url, source_redacted = public_url(raw.get("source_url"))
                download_url, download_redacted = public_url(raw.get("download_url"))
                yield {
                    "record_id": record_id, "vendor": vendor, "product": product, "model": model,
                    "firmware_version": firmware_version, "release_date": release_date,
                    "date_source": date_source, "date_quality": date_quality,
                    "source_url": source_url, "source_url_redacted": int(source_redacted),
                    "download_url": download_url, "download_url_redacted": int(download_redacted),
                    "sha256": digest, "advertised_file_size": raw.get("advertised_file_size"),
                    "actual_file_size": raw.get("actual_file_size"),
                    "materialization_status": materialization, "extraction_status": best_extraction,
                    "filesystem_type": filesystem, "number_of_files": files,
                    "extracted_size": extracted_size,
                    "duplicate_of_record_id": raw.get("duplicate_of_record_id"),
                }

        record_fields = ["record_id", "vendor", "product", "model", "firmware_version",
                         "release_date", "date_source", "date_quality", "source_url",
                         "source_url_redacted", "download_url", "download_url_redacted", "sha256",
                         "advertised_file_size", "actual_file_size", "materialization_status",
                         "extraction_status", "filesystem_type", "number_of_files", "extracted_size",
                         "duplicate_of_record_id"]
        counts = {}
        counts["firmware_records"] = _write_gzip_csv(output / "firmware_records.csv.gz", record_fields, public_records())
        counts["firmware_product_links"] = _write_gzip_csv(
            output / "firmware_product_links.csv.gz", ["record_id", "vendor", "product", "model"],
            (dict(zip(("record_id", "vendor", "product", "model"), row)) for row in
             db.execute("SELECT record_id,vendor,product,model FROM firmware_product_links ORDER BY record_id")))
        counts["component_versions"] = _write_gzip_csv(
            output / "component_versions.csv.gz",
            ["record_id", "canonical_id", "version", "component_name", "confidence"],
            (dict(zip(("record_id", "canonical_id", "version", "component_name", "confidence"), row)) for row in
             db.execute("SELECT record_id,canonical_id,version,component_name,confidence FROM component_versions ORDER BY record_id")))
        counts["advisory_associations"] = _write_gzip_csv(
            output / "advisory_associations.csv.gz",
            ["record_id", "canonical_id", "version", "vulnerability_id", "match_method",
             "mapping_status", "published_at", "version_match"],
            (dict(zip(("record_id", "canonical_id", "version", "vulnerability_id", "match_method",
                       "mapping_status", "published_at", "version_match"), row)) for row in
             db.execute("SELECT record_id,canonical_id,version,vulnerability_id,match_method,mapping_status,published_at,version_match FROM advisory_associations ORDER BY record_id")))
    finally:
        db.close()
    summary = {
        "status": "PUBLIC_CANDIDATE_NOT_PUBLISHED",
        "source_database": database.name,
        "row_counts": counts,
        "policy": "No raw firmware, source snapshots, internal paths, API query strings, or free-text failure messages. Advisory rows are associations, not validated vulnerability or exploitability claims.",
    }
    (output / "summary.json").write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    with (output / "SHA256SUMS").open("w", encoding="utf-8") as stream:
        for path in sorted(output.glob("*.gz")) + [output / "summary.json"]:
            stream.write(f"{_digest(path)}  {path.name}\n")
    return summary


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("database", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    print(json.dumps(build(args.database, args.output), indent=2))


if __name__ == "__main__":
    main()
