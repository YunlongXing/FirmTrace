"""Freeze collection metadata, download outcomes, and provenance into a dataset."""

from __future__ import annotations

import argparse
from collections import Counter, defaultdict
import csv
from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path
import shutil
import sqlite3


SCHEMA_VERSION = "1.0.0"
IDENTITY_FIELDS = ("vendor", "product", "model", "firmware_version", "download_url")
DATE_FIELDS = ("release_date", "date_source", "date_confidence", "date_evidence")


def read_jsonl(path: Path):
    with path.open(encoding="utf-8") as handle:
        for number, line in enumerate(handle, 1):
            if line.strip():
                row = json.loads(line)
                if not isinstance(row, dict):
                    raise ValueError(f"non-object row in {path}:{number}")
                yield row


def digest(path: Path) -> str:
    result = sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            result.update(chunk)
    return result.hexdigest()


def parse_source(spec: str) -> tuple[str, Path]:
    label, separator, raw_path = spec.partition("=")
    if not separator or not label or not raw_path:
        raise ValueError(f"expected LABEL=PATH, got {spec!r}")
    return label, Path(raw_path)


def build_dataset(metadata_sources: list[tuple[str, Path]], plan: Path,
                  download_results_root: Path, date_overlay: Path, usable: Path,
                  output_dir: Path) -> dict:
    if not metadata_sources or len({label for label, _ in metadata_sources}) != len(metadata_sources):
        raise ValueError("metadata sources need unique labels")
    output_dir.mkdir(parents=True, exist_ok=True)
    sources_dir = output_dir / "sources"
    sources_dir.mkdir(exist_ok=True)
    source_files = [(label, path) for label, path in metadata_sources]
    source_files += [("download_plan", plan), ("date_overlay", date_overlay), ("usable_manifest", usable)]
    result_files = sorted(download_results_root.glob("vendor_*/download_results.jsonl"))
    if not result_files:
        raise ValueError("no vendor download result files found")
    source_files += [(f"download_{path.parent.name}", path) for path in result_files]
    source_index = []
    for label, path in source_files:
        target = sources_dir / f"{label}.jsonl"
        if target.exists():
            if digest(target) != digest(path):
                raise ValueError(f"frozen source changed: {target}")
        else:
            shutil.copyfile(path, target)
        source_index.append({"label": label, "file": str(target.relative_to(output_dir)),
                             "sha256": digest(target), "size_bytes": target.stat().st_size,
                             "original_path": str(path)})

    observations = defaultdict(list)
    for label, path in metadata_sources:
        for row in read_jsonl(path):
            observations[_record_id(row, label)].append((label, row))
    plan_rows = {_record_id(row, "download_plan"): row for row in read_jsonl(plan)}
    overlay_rows = {_record_id(row, "date_overlay"): row for row in read_jsonl(date_overlay)}
    for record_id, row in overlay_rows.items():
        observations[record_id].append(("date_overlay", row))
    usable_ids = {_record_id(row, "usable_manifest") for row in read_jsonl(usable)}
    download_by_job = {}
    result_count = 0
    for path in result_files:
        for row in read_jsonl(path):
            job_id = row.get("job_id")
            if not job_id:
                raise ValueError(f"download result without job_id: {path}")
            if job_id in download_by_job:
                raise ValueError(f"duplicate download job_id: {job_id}")
            download_by_job[job_id] = row
            result_count += 1

    merged_path = output_dir / "firmware_records.jsonl"
    observation_path = output_dir / "record_observations.jsonl"
    conflict_path = output_dir / "record_conflicts.csv"
    database_path = output_dir / "firmtrace_collection.sqlite"
    if any(path.exists() for path in (merged_path, observation_path, conflict_path, database_path)):
        raise FileExistsError("dataset output exists; use a new versioned directory")
    db = sqlite3.connect(database_path)
    db.executescript("""
        PRAGMA foreign_keys=ON;
        CREATE TABLE firmware_records (
            record_id TEXT PRIMARY KEY, vendor TEXT, product TEXT, model TEXT,
            firmware_version TEXT, release_date TEXT, date_source TEXT,
            download_url TEXT, actual_sha256 TEXT, materialization_status TEXT,
            extraction_status TEXT, raw_json TEXT NOT NULL
        );
        CREATE INDEX ix_release_vendor_date ON firmware_records(vendor, release_date);
        CREATE INDEX ix_release_sha256 ON firmware_records(actual_sha256);
        CREATE TABLE observations (
            observation_id INTEGER PRIMARY KEY, record_id TEXT NOT NULL,
            source_label TEXT NOT NULL, raw_json TEXT NOT NULL,
            FOREIGN KEY(record_id) REFERENCES firmware_records(record_id)
        );
        CREATE INDEX ix_observation_record ON observations(record_id);
        CREATE TABLE firmware_product_links (
            record_id TEXT NOT NULL, vendor TEXT NOT NULL,
            product TEXT NOT NULL, model TEXT NOT NULL,
            source_labels_json TEXT NOT NULL,
            PRIMARY KEY (record_id, vendor, product, model),
            FOREIGN KEY(record_id) REFERENCES firmware_records(record_id)
        );
        CREATE INDEX ix_product_link_model ON firmware_product_links(vendor, product, model);
    """)
    vendor_counts = Counter()
    materialization_counts = Counter()
    conflict_rows = []
    observation_rows = []
    product_link_rows = []
    with merged_path.open("w", encoding="utf-8") as merged_handle:
        for record_id in sorted(set(observations) | set(plan_rows)):
            values = observations.get(record_id, [])
            plan_row = plan_rows.get(record_id, {})
            primary = next((row for label, row in values if label == metadata_sources[0][0]), None)
            if primary is None:
                primary = next((row for label, row in values if label != "date_overlay"), plan_row)
            overlay = overlay_rows.get(record_id, {})
            job = download_by_job.get(plan_row.get("job_id"), {})
            for field in (*IDENTITY_FIELDS, "release_date", "actual_sha256"):
                seen = {json.dumps(row[field], sort_keys=True) for _, row in values
                        if row.get(field) not in (None, "")}
                if len(seen) > 1:
                    conflict_rows.append({"record_id": record_id, "field": field,
                                          "values_json": json.dumps(sorted(seen))})
            date_row = next((row for row in (overlay, primary, *[row for _, row in values])
                             if row.get("release_date")), {})
            date_candidates = [{"source_label": label, **{key: row.get(key) for key in DATE_FIELDS}}
                               for label, row in values if row.get("release_date")]
            collection_timestamps = [{"source_label": label, "collected_at": row["collected_at"]}
                                     for label, row in values if row.get("collected_at")]
            latest_status = job.get("status") or overlay.get("materialization_status")
            old_extraction_sha = (
                primary.get("firmware_sha256")
                if primary.get("firmware_path") and primary.get("extraction_status") else None
            )
            verified_sha = (
                (job.get("actual_sha256") if job.get("status") == "DOWNLOADED" else None)
                or (overlay.get("actual_sha256") if overlay.get("materialization_status") == "DOWNLOADED" else None)
                or primary.get("actual_sha256")
                or old_extraction_sha
            )
            verified_size = (
                (job.get("actual_file_size") if job.get("status") == "DOWNLOADED" else None)
                or (overlay.get("actual_file_size") if overlay.get("materialization_status") == "DOWNLOADED" else None)
                or primary.get("actual_file_size")
            )
            if job.get("status") == "DOWNLOADED" or overlay.get("materialization_status") == "DOWNLOADED":
                status = "DOWNLOADED"
            elif old_extraction_sha:
                status = "EXTRACTION_INPUT"
            else:
                status = latest_status or primary.get("materialization_status")
            links = defaultdict(set)
            for label, row in values:
                key = (row.get("vendor"), row.get("product"), row.get("model"))
                if all(key):
                    links[key].add(label)
            if not links and all(plan_row.get(key) for key in ("vendor", "product", "model")):
                links[(plan_row["vendor"], plan_row["product"], plan_row["model"])].add("download_plan")
            for (vendor, product, model), labels in sorted(links.items()):
                product_link_rows.append((record_id, vendor, product, model, json.dumps(sorted(labels))))
            merged = {
                "record_id": record_id,
                **{field: primary.get(field) or plan_row.get(field) for field in IDENTITY_FIELDS},
                "source_url": primary.get("source_url") or plan_row.get("source_url"),
                "plugin_name": primary.get("plugin_name") or plan_row.get("plugin_name"),
                "collected_at": collection_timestamps[0]["collected_at"] if collection_timestamps else None,
                "collection_timestamps": collection_timestamps,
                **{field: date_row.get(field) for field in DATE_FIELDS},
                "date_candidates": date_candidates,
                "advertised_sha256": (primary.get("expected_sha256") or primary.get("sha256")
                                      or plan_row.get("expected_sha256")),
                "advertised_file_size": (primary.get("expected_file_size") or primary.get("advertised_file_size")
                                         or primary.get("file_size") or primary.get("size_bytes")
                                         or plan_row.get("expected_file_size")),
                "actual_sha256": verified_sha,
                "actual_sha256_source": ("successful_download" if status == "DOWNLOADED" else
                                         "extraction_input" if old_extraction_sha else None),
                "actual_file_size": verified_size,
                "materialization_status": status,
                "latest_download_status": latest_status,
                "download_observed_sha256": job.get("actual_sha256"),
                "download_observed_bytes": job.get("actual_file_size"),
                "download_http_status": job.get("http_status"),
                "download_failure_reason": job.get("failure_reason"),
                "download_final_url": job.get("final_url"),
                "download_started_at": job.get("started_at"),
                "download_finished_at": job.get("finished_at"),
                "duplicate_of_record_id": overlay.get("duplicate_of_record_id") or primary.get("duplicate_of_record_id"),
                "extraction_status": primary.get("extraction_status") or ("USABLE_MANIFEST" if record_id in usable_ids else None),
                "filesystem_type": primary.get("filesystem_type"),
                "number_of_files": primary.get("number_of_files"),
                "extracted_size": primary.get("extracted_size"),
                "extraction_failure_reason": primary.get("failure_reason"),
                "source_labels": sorted({label for label, _ in values}),
                "product_association_count": len(links),
                "planned_in_latest_batch": record_id in plan_rows,
                "usable_in_latest_batch": record_id in usable_ids,
            }
            merged_handle.write(json.dumps(merged, sort_keys=True) + "\n")
            db.execute("INSERT INTO firmware_records VALUES (?,?,?,?,?,?,?,?,?,?,?,?)", (
                record_id, merged["vendor"], merged["product"], merged["model"],
                merged["firmware_version"], merged["release_date"], merged["date_source"],
                merged["download_url"], merged["actual_sha256"], status,
                merged["extraction_status"], json.dumps(merged, sort_keys=True)))
            vendor_counts[merged["vendor"] or "UNKNOWN"] += 1
            materialization_counts[status or "NOT_ATTEMPTED_OR_UNKNOWN"] += 1
            for label, raw in values:
                observation_rows.append((record_id, label, json.dumps(raw, sort_keys=True)))
    db.executemany("INSERT INTO observations(record_id, source_label, raw_json) VALUES (?,?,?)", observation_rows)
    db.executemany("INSERT INTO firmware_product_links VALUES (?,?,?,?,?)", product_link_rows)
    db.commit()
    db.close()
    with observation_path.open("w", encoding="utf-8") as handle:
        for record_id, label, raw in observation_rows:
            handle.write(json.dumps({"record_id": record_id, "source_label": label,
                                     "raw_record": json.loads(raw)}, sort_keys=True) + "\n")
    with conflict_path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=("record_id", "field", "values_json"))
        writer.writeheader()
        writer.writerows(conflict_rows)
    product_links_path = output_dir / "firmware_product_links.jsonl"
    with product_links_path.open("w", encoding="utf-8") as handle:
        for record_id, vendor, product, model, labels in product_link_rows:
            handle.write(json.dumps({"record_id": record_id, "vendor": vendor,
                                     "product": product, "model": model,
                                     "source_labels": json.loads(labels)}, sort_keys=True) + "\n")
    link_counts = Counter(record_id for record_id, _, _, _, _ in product_link_rows)
    summary = {
        "schema_version": SCHEMA_VERSION,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "firmware_records": sum(vendor_counts.values()),
        "vendors": len(vendor_counts),
        "metadata_observations": len(observation_rows),
        "product_associations": len(product_link_rows),
        "multi_model_records": sum(count > 1 for count in link_counts.values()),
        "latest_plan_records": len(plan_rows),
        "latest_download_results": result_count,
        "latest_usable_records": len(usable_ids),
        "conflicting_fields": len(conflict_rows),
        "materialization_status_counts": dict(materialization_counts),
        "vendor_counts": dict(sorted(vendor_counts.items())),
        "policy": "Preserve all source observations; first metadata source owns stable identity, latest explicit date overlay takes precedence. Historical proxy dates remain visible and must be excluded from strict temporal claims using release_date_quality.",
    }
    (output_dir / "dataset_summary.json").write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    (output_dir / "source_index.json").write_text(json.dumps(source_index, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    outputs = [merged_path, observation_path, product_links_path, conflict_path, database_path,
               output_dir / "dataset_summary.json", output_dir / "source_index.json"]
    with (output_dir / "SHA256SUMS").open("w", encoding="utf-8") as handle:
        for path in sorted(outputs + [output_dir / row["file"] for row in source_index]):
            handle.write(f"{digest(path)}  {path.relative_to(output_dir)}\n")
    return summary


def _record_id(row: dict, source: str) -> str:
    value = row.get("record_id")
    if not isinstance(value, str) or not value:
        raise ValueError(f"missing record_id in {source}")
    return value


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--metadata", action="append", required=True, help="LABEL=PATH, in priority order")
    parser.add_argument("--plan", type=Path, required=True)
    parser.add_argument("--download-results-root", type=Path, required=True)
    parser.add_argument("--date-overlay", type=Path, required=True)
    parser.add_argument("--usable", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(build_dataset([parse_source(value) for value in args.metadata],
                                   args.plan, args.download_results_root,
                                   args.date_overlay, args.usable, args.output_dir), indent=2))


if __name__ == "__main__":
    main()
