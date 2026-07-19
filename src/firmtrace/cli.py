"""Command-line interface for FIRMTRACE collection infrastructure."""

from __future__ import annotations

import argparse
import csv
import json
import sys
from pathlib import Path
from typing import Iterable, List, Optional

from firmtrace.collection.hashing import hash_chunks
from firmtrace.collection.http import HttpClient
from firmtrace.collection.archive_reindex import plan_archive_reindex
from firmtrace.collection.archive_sync import archive_sync, EXTRACTED_POLICIES
from firmtrace.collection.baseline import freeze_metadata_baseline, generate_metadata_qa
from firmtrace.collection.download_plan import generate_download_materialization_plan
from firmtrace.collection.download_qa import generate_download_qa_report
from firmtrace.collection.download_select import select_download_jobs
from firmtrace.collection.downloader import materialize_download_plan
from firmtrace.collection.extraction_manifest import generate_extraction_input_manifest
from firmtrace.collection.netgear_release_dates import backfill_netgear_release_dates
from firmtrace.collection.release_dates import backfill_release_dates
from firmtrace.collection.records import CollectionBatch, FirmwareRecord
from firmtrace.components.audit import audit_component_run
from firmtrace.components.identifier import ComponentIdentifier
from firmtrace.components.manifest import generate_component_identification_manifest
from firmtrace.components.manifest_runner import run_component_identification_manifest
from firmtrace.components.merge_runs import merge_component_identification_runs
from firmtrace.collectors.discovery import seeds_to_json_lines, seed_urls as discovered_seed_urls
from firmtrace.collectors.registry import available_collectors, collector_names, get_collector
from firmtrace.evaluation.dataset_quality import generate_dataset_quality_artifacts
from firmtrace.evaluation.component_precision_filter import filter_component_normalization_run
from firmtrace.evaluation.date_evidence import (
    compare_patch_delay_sensitivity,
    triage_netgear_missing_release_dates,
    validate_netgear_zip_release_note_dates,
)
from firmtrace.evaluation.extraction_batch_report import generate_extraction_batch_report
from firmtrace.evaluation.vendor_sensitivity import generate_vendor_sensitivity_artifacts
from firmtrace.extraction.pipeline import FirmwareExtractionPipeline
from firmtrace.extraction.manifest_runner import run_extraction_manifest
from firmtrace.extraction.qnap import run_qnap_inner_manifest
from firmtrace.extraction.scheduler import run_scheduled_extraction_manifest
from firmtrace.figures import ArtifactPublicationFigureGenerator, PublicationFigureGenerator
from firmtrace.measurements import MeasurementRunner, run_artifact_measurements
from firmtrace.normalization.gold_sampling import generate_normalization_gold_sample
from firmtrace.normalization.llm_annotation import run_normalization_llm_annotation
from firmtrace.normalization.metrics import evaluate_normalization
from firmtrace.normalization.normalizer import ComponentNormalizer
from firmtrace.normalization.run_normalizer import normalize_component_identification_run
from firmtrace.propagation.api import PropagationGraphAPI
from firmtrace.propagation.run_artifacts import build_propagation_graph_artifacts
from firmtrace.storage import FirmwareRepository, IngestStats, make_engine, records_to_json_lines, schema_sql
from firmtrace.timelines.api import TimelineAPI
from firmtrace.timelines.run_artifacts import build_timeline_artifacts
from firmtrace.timelines.visualization import write_timeline_dict_html
from firmtrace.vulnerabilities.clients import VulnerabilitySourceBundle
from firmtrace.vulnerabilities.batch_runner import map_vulnerability_component_vendor_batches
from firmtrace.vulnerabilities.gold_review import generate_vulnerability_review_packet
from firmtrace.vulnerabilities.gold_sampling import generate_vulnerability_gold_sample
from firmtrace.vulnerabilities.llm_annotation import run_vulnerability_llm_annotation
from firmtrace.vulnerabilities.mapper import VulnerabilityMapper
from firmtrace.vulnerabilities.metrics import evaluate_vulnerability_mappings
from firmtrace.vulnerabilities.run_mapper import map_vulnerability_run


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="firmtrace")
    parser.add_argument("--db", default="firmtrace.sqlite", help="SQLite path or SQLAlchemy URL")
    subparsers = parser.add_subparsers(dest="command", required=True)

    subparsers.add_parser("init-db", help="Create the SQLite schema")
    subparsers.add_parser("vendors", help="List built-in collector plugins")
    subparsers.add_parser("schema-sql", help="Print SQLite schema DDL")

    baseline_freeze = subparsers.add_parser("baseline-freeze", help="Freeze a metadata DB and write a manifest")
    baseline_freeze.add_argument("--output-db", required=True)
    baseline_freeze.add_argument("--manifest")
    baseline_freeze.add_argument("--name", default="metadata_baseline")
    baseline_freeze.add_argument("--source-log")
    baseline_freeze.add_argument("--code-version")
    baseline_freeze.add_argument("--notes")

    metadata_qa = subparsers.add_parser("metadata-qa", help="Generate metadata QA and collection summary reports")
    metadata_qa.add_argument("--output-dir", required=True)
    metadata_qa.add_argument("--run-log")
    metadata_qa.add_argument("--name", default="metadata_baseline")

    download_plan = subparsers.add_parser(
        "download-plan",
        help="Generate a firmware download materialization plan without downloading blobs",
    )
    download_plan.add_argument("--output-dir", required=True)
    download_plan.add_argument("--blob-root", required=True)
    download_plan.add_argument("--name", default="firmware_download_plan")
    download_plan.add_argument("--batch-size", type=int, default=100)
    download_plan.add_argument("--vendor")
    download_plan.add_argument("--max-records", type=int)

    download_materialize = subparsers.add_parser(
        "download-materialize",
        help="Execute a firmware download plan and write materialization run artifacts",
    )
    download_materialize.add_argument("--jobs", required=True, help="download_jobs.jsonl from download-plan")
    download_materialize.add_argument("--output-dir", required=True)
    download_materialize.add_argument("--max-jobs", type=int)
    download_materialize.add_argument("--vendor")
    download_materialize.add_argument("--batch-id")
    download_materialize.add_argument("--job-id", action="append", dest="job_ids")
    download_materialize.add_argument("--timeout", type=float, default=60.0)
    download_materialize.add_argument("--chunk-size", type=int, default=1024 * 1024)
    download_materialize.add_argument("--retry-limit", type=int)
    download_materialize.add_argument("--retry-backoff", default="5,30,120")
    download_materialize.add_argument("--overwrite", action="store_true")
    download_materialize.add_argument("--dry-run", action="store_true")

    download_select = subparsers.add_parser(
        "download-select-jobs",
        help="Select a size- or byte-budgeted subset from download_jobs.jsonl",
    )
    download_select.add_argument("--jobs", required=True, help="download_jobs.jsonl from download-plan")
    download_select.add_argument("--output-dir", required=True)
    download_select.add_argument("--name", default="download_job_selection")
    download_select.add_argument("--max-jobs", type=int)
    download_select.add_argument("--max-job-bytes", type=int)
    download_select.add_argument("--byte-budget", type=int)
    download_select.add_argument("--vendor")
    download_select.add_argument("--url-contains", action="append", dest="url_contains")
    download_select.add_argument("--url-exclude", action="append", dest="url_excludes")
    download_select.add_argument("--include-unknown-size", action="store_true")

    download_qa = subparsers.add_parser(
        "download-qa",
        help="Generate QA reports and a full-run strategy from download materialization runs",
    )
    download_qa.add_argument("--jobs", required=True, help="download_jobs.jsonl from download-plan")
    download_qa.add_argument("--run-dir", action="append", dest="run_dirs", required=True)
    download_qa.add_argument("--output-dir", required=True)
    download_qa.add_argument("--name", default="download_qa")

    extraction_manifest = subparsers.add_parser(
        "extraction-input-manifest",
        help="Generate the Phase 2 extraction manifest from materialized download runs",
    )
    extraction_manifest.add_argument("--plan-records", required=True, help="download_plan_records.jsonl")
    extraction_manifest.add_argument("--run-dir", action="append", dest="run_dirs", required=True)
    extraction_manifest.add_argument("--output-dir", required=True)
    extraction_manifest.add_argument("--name", default="extraction_input_manifest")

    release_date_backfill = subparsers.add_parser(
        "release-date-backfill",
        help="Backfill missing release dates in a firmware metadata manifest",
    )
    release_date_backfill.add_argument("--manifest", required=True)
    release_date_backfill.add_argument("--output-dir", required=True)
    release_date_backfill.add_argument("--name", default="release_date_backfill")
    release_date_backfill.add_argument("--plan-records")
    release_date_backfill.add_argument("--extracted-root")
    release_date_backfill.add_argument("--vendor", action="append", dest="vendors")
    release_date_backfill.add_argument("--max-records", type=int)
    release_date_backfill.add_argument("--as-of-date")
    release_date_backfill.add_argument("--enable-http", action="store_true")
    release_date_backfill.add_argument("--request-delay-seconds", type=float, default=0.0)
    release_date_backfill.add_argument("--timeout", type=float, default=20.0)
    release_date_backfill.add_argument("--max-text-files-per-record", type=int, default=12)
    release_date_backfill.add_argument("--max-text-bytes", type=int, default=256 * 1024)
    release_date_backfill.add_argument("--fixture-file")
    release_date_backfill.add_argument(
        "--disable-source-root",
        action="store_true",
        help="Do not scan source_root directories embedded in manifest rows",
    )

    netgear_release_date_backfill = subparsers.add_parser(
        "netgear-release-date-backfill",
        help="Backfill missing NETGEAR release dates from vendor API, KB, and firmware package evidence",
    )
    netgear_release_date_backfill.add_argument("--manifest", required=True)
    netgear_release_date_backfill.add_argument("--output-dir", required=True)
    netgear_release_date_backfill.add_argument("--name", default="netgear_release_date_backfill")
    netgear_release_date_backfill.add_argument("--plan-records")
    netgear_release_date_backfill.add_argument("--max-records", type=int)
    netgear_release_date_backfill.add_argument("--as-of-date")
    netgear_release_date_backfill.add_argument("--request-delay-seconds", type=float, default=0.0)
    netgear_release_date_backfill.add_argument("--timeout", type=float, default=20.0)
    netgear_release_date_backfill.add_argument("--min-confidence", type=float, default=0.7)
    netgear_release_date_backfill.add_argument("--disable-api", action="store_true")
    netgear_release_date_backfill.add_argument("--disable-kb", action="store_true")
    netgear_release_date_backfill.add_argument("--disable-zip", action="store_true")

    netgear_zip_date_eval = subparsers.add_parser(
        "netgear-zip-date-eval",
        help="Validate NETGEAR ZIP release-note mtimes against known release dates",
    )
    netgear_zip_date_eval.add_argument("--manifest", required=True)
    netgear_zip_date_eval.add_argument("--output-dir", required=True)
    netgear_zip_date_eval.add_argument("--name", default="netgear_zip_date_validation")
    netgear_zip_date_eval.add_argument("--as-of-date")
    netgear_zip_date_eval.add_argument("--max-records", type=int)
    netgear_zip_date_eval.add_argument("--include-self-evidence", action="store_true")

    netgear_missing_date_triage = subparsers.add_parser(
        "netgear-missing-date-triage",
        help="Classify NETGEAR rows that remain undated after vendor-specific backfill",
    )
    netgear_missing_date_triage.add_argument("--backfill-rows", required=True)
    netgear_missing_date_triage.add_argument("--output-dir", required=True)
    netgear_missing_date_triage.add_argument("--name", default="netgear_missing_date_triage")
    netgear_missing_date_triage.add_argument("--manifest")
    netgear_missing_date_triage.add_argument("--plan-records")

    patch_delay_sensitivity = subparsers.add_parser(
        "patch-delay-sensitivity",
        help="Compare RQ4 patch-delay summaries across date-evidence variants",
    )
    patch_delay_sensitivity.add_argument("--output-dir", required=True)
    patch_delay_sensitivity.add_argument("--name", default="patch_delay_sensitivity")
    patch_delay_sensitivity.add_argument(
        "--variant",
        nargs=2,
        action="append",
        metavar=("LABEL", "RQ4_CSV"),
        required=True,
        help="Variant label and rq4_vendor_patch_delay.csv path; first variant is the baseline",
    )

    vendor_sensitivity = subparsers.add_parser(
        "vendor-sensitivity-artifact-run",
        help="Generate vendor dominance and balanced-sampling sensitivity artifacts",
    )
    vendor_sensitivity.add_argument("--timeline-run-dir", required=True)
    vendor_sensitivity.add_argument("--graph-run-dir", required=True)
    vendor_sensitivity.add_argument("--output-dir", required=True)
    vendor_sensitivity.add_argument("--name", default="vendor_sensitivity")
    vendor_sensitivity.add_argument("--per-vendor-limit", type=int)
    vendor_sensitivity.add_argument("--min-balanced-vendor-firmware", type=int, default=1)
    vendor_sensitivity.add_argument("--top-n", type=int, default=25)

    collect = subparsers.add_parser("collect", help="Run a firmware metadata collector")
    collect.add_argument("--vendor", choices=collector_names() + ["all"], required=True)
    collect.add_argument("--seed-url", action="append", default=None, help="Override or add seed URL")
    collect.add_argument("--limit", type=int, default=None)
    collect.add_argument("--hash-downloads", action="store_true", help="Stream downloads to compute missing hashes")
    collect.add_argument("--timeout", type=float, default=30.0)
    collect.add_argument("--discover-seeds", action="store_true", help="Discover product seed pages before collection")
    collect.add_argument("--discovery-url", action="append", default=None, help="Override or add discovery URL")
    collect.add_argument("--discovery-query", help="Filter discovered seed URLs by text")
    collect.add_argument("--seed-limit", type=int, help="Maximum discovered seed URLs per vendor")

    discover = subparsers.add_parser("discover-seeds", help="Discover product support pages for collection")
    discover.add_argument("--vendor", choices=collector_names() + ["all"], required=True)
    discover.add_argument("--discovery-url", action="append", default=None)
    discover.add_argument("--query")
    discover.add_argument("--limit", type=int, default=100)
    discover.add_argument("--format", choices=["jsonl", "json"], default="jsonl")
    discover.add_argument("--timeout", type=float, default=30.0)

    import_json = subparsers.add_parser("import-json", help="Import firmware records from JSON or JSONL")
    import_json.add_argument("path")
    import_json.add_argument("--plugin-name", default="json-import")
    import_json.add_argument("--vendor", default="Imported")

    list_cmd = subparsers.add_parser("list", help="List firmware records as JSON lines")
    list_cmd.add_argument("--limit", type=int, default=50)
    list_cmd.add_argument("--vendor")

    subparsers.add_parser("stats", help="Print collection database statistics")

    hash_cmd = subparsers.add_parser("hash", help="Download a URL and compute SHA-256")
    hash_cmd.add_argument("url")
    hash_cmd.add_argument("--timeout", type=float, default=30.0)

    extract = subparsers.add_parser("extract", help="Extract one or more firmware files")
    extract.add_argument("firmware_paths", nargs="+")
    extract.add_argument("--record-id", help="Firmware record ID for a single input file")
    extract.add_argument("--output-root", default="extracted", help="Extraction output directory")
    extract.add_argument("--no-binwalk", action="store_true", help="Disable binwalk stage")
    extract.add_argument("--max-depth", type=int, default=4)
    extract.add_argument("--binwalk-timeout", type=int, default=900)
    extract.add_argument("--qnap-pc1-path", help="Optional QNAP PC1 helper for encrypted IMG payloads")

    extract_manifest = subparsers.add_parser(
        "extract-manifest",
        help="Extract firmware listed in a materialized extraction input manifest",
    )
    extract_manifest.add_argument("--manifest", required=True, help="extraction_input_manifest.jsonl")
    extract_manifest.add_argument("--output-dir", required=True, help="Run artifact output directory")
    extract_manifest.add_argument("--extraction-root", required=True, help="Extracted filesystem output root")
    extract_manifest.add_argument("--name", default="extraction_manifest_run")
    extract_manifest.add_argument("--vendor")
    extract_manifest.add_argument("--record-id", action="append", dest="record_ids")
    extract_manifest.add_argument("--limit", type=int)
    extract_manifest.add_argument("--sample-strategy", choices=["first", "round-robin"], default="first")
    extract_manifest.add_argument("--no-binwalk", action="store_true")
    extract_manifest.add_argument("--max-depth", type=int, default=4)
    extract_manifest.add_argument("--binwalk-timeout", type=int, default=900)
    extract_manifest.add_argument("--qnap-pc1-path", help="Optional QNAP PC1 helper for encrypted IMG payloads")
    extract_manifest.add_argument("--store", action="store_true", help="Store extraction rows in --db")

    qnap_inner = subparsers.add_parser(
        "qnap-inner-extract-manifest",
        help="Run QNAP QFIX/IMG second-stage extraction over a materialized manifest",
    )
    qnap_inner.add_argument("--manifest", required=True, help="extraction_input_manifest.jsonl")
    qnap_inner.add_argument("--output-dir", required=True, help="Run artifact output directory")
    qnap_inner.add_argument("--extraction-root", required=True, help="Extracted QNAP payload output root")
    qnap_inner.add_argument("--name", default="qnap_inner_payload_extraction")
    qnap_inner.add_argument("--vendor", default="QNAP")
    qnap_inner.add_argument("--record-id", action="append", dest="record_ids")
    qnap_inner.add_argument("--limit", type=int)
    qnap_inner.add_argument("--sample-strategy", choices=["first", "round-robin"], default="first")
    qnap_inner.add_argument("--pc1-path", help="Path to the QNAP PC1 helper binary")

    extract_scheduled = subparsers.add_parser(
        "extract-scheduled",
        help="Run cheap extraction first, then binwalk-escalate selected failures",
    )
    extract_scheduled.add_argument("--manifest", required=True, help="extraction_input_manifest.jsonl")
    extract_scheduled.add_argument("--output-dir", required=True, help="Scheduled run artifact output directory")
    extract_scheduled.add_argument("--extraction-root", required=True, help="Scheduled extraction output root")
    extract_scheduled.add_argument("--name", default="scheduled_extraction_run")
    extract_scheduled.add_argument("--vendor")
    extract_scheduled.add_argument("--record-id", action="append", dest="record_ids")
    extract_scheduled.add_argument("--limit", type=int)
    extract_scheduled.add_argument("--sample-strategy", choices=["first", "round-robin"], default="first")
    extract_scheduled.add_argument("--escalate-vendor", action="append", dest="escalation_vendors")
    extract_scheduled.add_argument("--escalation-limit", type=int)
    extract_scheduled.add_argument(
        "--escalation-sample-strategy",
        choices=["first", "round-robin"],
        default="round-robin",
    )
    extract_scheduled.add_argument("--max-depth", type=int, default=4)
    extract_scheduled.add_argument("--cheap-timeout", type=int, default=300)
    extract_scheduled.add_argument("--binwalk-timeout", type=int, default=900)
    extract_scheduled.add_argument("--store", action="store_true", help="Store both stage attempts in --db")

    archive = subparsers.add_parser(
        "archive-sync",
        help="Plan or execute rsync archival for extraction run artifacts",
    )
    archive.add_argument("--run-dir", required=True, help="Extraction run directory")
    archive.add_argument("--destination", required=True, help="Archive root, local path or rsync remote destination")
    archive.add_argument("--output-dir", help="Directory for archive sync plan artifacts")
    archive.add_argument("--name", default="archive_sync")
    archive.add_argument("--include-firmware", action="store_true", help="Include materialized firmware blobs")
    archive.add_argument("--firmware-root", help="Root used to preserve relative firmware blob paths")
    archive.add_argument(
        "--include-extracted-policy",
        choices=sorted(EXTRACTED_POLICIES),
        default="none",
        help="Which expanded extracted trees to archive",
    )
    archive.add_argument("--extracted-root", help="Root used to preserve relative extracted tree paths")
    archive.add_argument("--sample-size", type=int, default=10, help="Successful extracted trees to sample")
    archive.add_argument("--checksum", action="store_true", help="Add rsync --checksum and write checksum manifest")
    archive.add_argument("--rsync-delete", action="store_true", help="Pass --delete to rsync")
    archive.add_argument("--rsync-option", action="append", dest="rsync_options", help="Additional rsync option")
    archive.add_argument("--execute", action="store_true", help="Execute rsync commands after writing the plan")
    archive.add_argument("--rsync-dry-run", action="store_true", help="Run rsync with --dry-run when executing")

    archive_reindex = subparsers.add_parser(
        "archive-reindex-plan",
        help="Plan moves from legacy extracted archive layouts into batch/run-prefixed paths",
    )
    archive_reindex.add_argument("--run-dir", action="append", dest="run_dirs", required=True)
    archive_reindex.add_argument("--archive-root", required=True)
    archive_reindex.add_argument("--output-dir", required=True)
    archive_reindex.add_argument("--name", default="archive_reindex")
    archive_reindex.add_argument(
        "--legacy-root",
        action="append",
        dest="legacy_roots",
        help="Legacy path under archive root to search, default: extracted",
    )

    extraction_batch_report = subparsers.add_parser(
        "extraction-batch-report",
        help="Aggregate extraction run directories into batch QA reports",
    )
    extraction_batch_report.add_argument("--run-dir", action="append", dest="run_dirs", required=True)
    extraction_batch_report.add_argument("--output-dir", required=True)
    extraction_batch_report.add_argument("--name", default="extraction_batch_report")
    extraction_batch_report.add_argument("--focus-vendor")

    component_manifest = subparsers.add_parser(
        "component-input-manifest",
        help="Generate a Phase 3 component identification manifest from extraction runs",
    )
    component_manifest.add_argument("--run-dir", action="append", dest="run_dirs", required=True)
    component_manifest.add_argument("--archive-extracted-root", required=True)
    component_manifest.add_argument("--output-dir", required=True)
    component_manifest.add_argument("--name", default="component_identification_manifest")
    component_manifest.add_argument(
        "--include-status",
        action="append",
        dest="include_statuses",
        help="Extraction status to include, default: FULL and PARTIAL",
    )
    component_manifest.add_argument("--full-per-vendor", type=int)
    component_manifest.add_argument("--partial-per-vendor", type=int)
    component_manifest.add_argument("--extra-vendor", action="append", dest="extra_vendors")
    component_manifest.add_argument("--extra-full-per-vendor", type=int, default=0)
    component_manifest.add_argument("--extra-partial-per-vendor", type=int, default=0)
    component_manifest.add_argument("--max-records", type=int)
    component_manifest.add_argument("--require-source-exists", action="store_true")

    identify_manifest = subparsers.add_parser(
        "identify-components-manifest",
        help="Run component identification over a component input manifest",
    )
    identify_manifest.add_argument("--manifest", required=True, help="component_manifest.jsonl")
    identify_manifest.add_argument("--output-dir", required=True)
    identify_manifest.add_argument("--name", default="component_identification_run")
    identify_manifest.add_argument("--vendor")
    identify_manifest.add_argument("--record-id", action="append", dest="record_ids")
    identify_manifest.add_argument("--limit", type=int)
    identify_manifest.add_argument("--min-confidence", type=float, default=0.0)
    identify_manifest.add_argument("--max-file-size", type=int, default=20 * 1024 * 1024)
    identify_manifest.add_argument("--max-string-files", type=int, default=50000)
    identify_manifest.add_argument("--store", action="store_true", help="Store identifications in --db")

    component_audit = subparsers.add_parser(
        "component-run-audit",
        help="Audit a component identification run for suspicious versions and no-component firmware",
    )
    component_audit.add_argument("--run-dir", required=True)
    component_audit.add_argument("--output-dir")
    component_audit.add_argument("--name", default="component_run_audit")

    component_merge = subparsers.add_parser(
        "component-merge-runs",
        help="Merge sharded component identification runs into one standard run artifact",
    )
    component_merge.add_argument("--run-dir", action="append", dest="run_dirs", required=True)
    component_merge.add_argument("--output-dir", required=True)
    component_merge.add_argument("--name", default="merged_component_identification_run")

    extraction_list = subparsers.add_parser("extraction-list", help="List extraction attempts")
    extraction_list.add_argument("--limit", type=int, default=50)
    extraction_list.add_argument("--vendor")
    extraction_list.add_argument("--filesystem-type")

    extraction_stats = subparsers.add_parser("extraction-stats", help="Compute extraction success rates")
    extraction_stats.add_argument("--group-by", choices=["vendor", "filesystem_type"], required=True)
    extraction_stats.add_argument("--format", choices=["json", "csv"], default="json")

    identify = subparsers.add_parser("identify-components", help="Identify components in extracted firmware trees")
    identify.add_argument("source_roots", nargs="+")
    identify.add_argument("--record-id", help="Firmware record ID for a single source root")
    identify.add_argument("--extraction-id", help="Extraction attempt ID for a single source root")
    identify.add_argument("--min-confidence", type=float, default=0.0)
    identify.add_argument("--no-store", action="store_true", help="Print results without storing them")

    component_list = subparsers.add_parser("component-list", help="List stored component identifications")
    component_list.add_argument("--limit", type=int, default=50)
    component_list.add_argument("--component-name")
    component_list.add_argument("--record-id")
    component_list.add_argument("--min-confidence", type=float)

    normalize_one = subparsers.add_parser("normalize-component", help="Normalize one raw component name")
    normalize_one.add_argument("raw_name")
    normalize_one.add_argument("--version")
    normalize_one.add_argument("--top-k", type=int, default=5)
    normalize_one.add_argument("--min-confidence", type=float, default=0.0)

    normalize_many = subparsers.add_parser("normalize-components", help="Normalize stored component identifications")
    normalize_many.add_argument("--limit", type=int, default=1000)
    normalize_many.add_argument("--top-k", type=int, default=5)
    normalize_many.add_argument("--min-confidence", type=float, default=0.0)
    normalize_many.add_argument("--no-store", action="store_true")

    normalize_run = subparsers.add_parser(
        "normalize-component-run",
        help="Normalize a component-identification run artifact",
    )
    normalize_run.add_argument("--run-dir", required=True, help="Directory containing component_identifications.jsonl")
    normalize_run.add_argument("--output-dir", required=True)
    normalize_run.add_argument("--name", default="component_normalization_run")
    normalize_run.add_argument("--top-k", type=int, default=3)
    normalize_run.add_argument("--min-confidence", type=float, default=0.0)
    normalize_run.add_argument(
        "--include-unknown",
        action="store_true",
        help="Emit unknown fallback rows for raw names with no alias candidate",
    )

    component_precision_filter = subparsers.add_parser(
        "component-precision-filter-run",
        help="Filter weak version evidence from a normalized component artifact before CVE mapping",
    )
    component_precision_filter.add_argument("--normalized-run-dir", required=True)
    component_precision_filter.add_argument("--component-run-dir", required=True)
    component_precision_filter.add_argument("--output-dir", required=True)
    component_precision_filter.add_argument("--name", default="component_precision_filtered_normalization")
    component_precision_filter.add_argument("--fanout-version-threshold", type=int, default=3)
    component_precision_filter.add_argument("--fanout-component", action="append", dest="fanout_components")
    component_precision_filter.add_argument("--keep-abi-tags", action="store_true")
    component_precision_filter.add_argument("--keep-reference-database-rows", action="store_true")
    component_precision_filter.add_argument("--keep-documentation-versions", action="store_true")

    normalized_list = subparsers.add_parser("normalized-component-list", help="List stored normalized components")
    normalized_list.add_argument("--limit", type=int, default=50)
    normalized_list.add_argument("--canonical-id")
    normalized_list.add_argument("--raw-name")
    normalized_list.add_argument("--min-confidence", type=float)

    normalization_eval = subparsers.add_parser("normalization-eval", help="Evaluate normalization precision and recall")
    normalization_eval.add_argument("--predictions", required=True, help="JSON, JSONL, or CSV prediction rows")
    normalization_eval.add_argument("--gold", required=True, help="JSON, JSONL, or CSV gold rows")
    normalization_eval.add_argument("--confidence-threshold", type=float, default=0.0)

    normalization_gold = subparsers.add_parser(
        "normalization-gold-sample",
        help="Generate a manual gold sample from a normalized component run",
    )
    normalization_gold.add_argument("--normalized-run-dir", required=True)
    normalization_gold.add_argument("--output-dir", required=True)
    normalization_gold.add_argument("--name", default="normalization_gold_sample")
    normalization_gold.add_argument("--sample-size", type=int, default=200)
    normalization_gold.add_argument("--per-vendor", type=int, default=10)
    normalization_gold.add_argument("--per-component", type=int, default=10)
    normalization_gold.add_argument("--seed", type=int, default=1337)

    normalization_llm = subparsers.add_parser(
        "normalization-llm-annotate",
        help="Annotate a normalization gold sample with an LLM-assisted reviewer",
    )
    normalization_llm.add_argument("--gold-sample-dir", required=True)
    normalization_llm.add_argument("--output-dir", required=True)
    normalization_llm.add_argument("--name", default="normalization_llm_annotation")
    normalization_llm.add_argument("--provider", choices=["dry-run", "fixture", "heuristic", "openai"], default="dry-run")
    normalization_llm.add_argument("--model")
    normalization_llm.add_argument("--api-key")
    normalization_llm.add_argument("--fixture-file")
    normalization_llm.add_argument("--sample-file")
    normalization_llm.add_argument("--max-samples", type=int)
    normalization_llm.add_argument("--sample-id", dest="sample_ids", action="append")
    normalization_llm.add_argument("--request-delay-seconds", type=float, default=0.0)
    normalization_llm.add_argument("--timeout", type=float, default=60.0)

    map_vulns = subparsers.add_parser("map-vulnerabilities", help="Map normalized components to vulnerabilities")
    map_vulns.add_argument("--component", help="Direct canonical component name")
    map_vulns.add_argument("--version", help="Direct component version")
    map_vulns.add_argument("--canonical-id")
    map_vulns.add_argument("--purl")
    map_vulns.add_argument("--cpe")
    map_vulns.add_argument("--component-confidence", type=float, default=1.0)
    map_vulns.add_argument("--limit", type=int, default=1000)
    map_vulns.add_argument("--min-component-confidence", type=float, default=0.0)
    map_vulns.add_argument("--no-store", action="store_true")
    _add_vulnerability_source_args(map_vulns)

    map_vuln_run = subparsers.add_parser(
        "map-vulnerability-run",
        help="Map a normalized component run artifact to vulnerabilities",
    )
    map_vuln_run.add_argument("--normalized-run-dir", required=True)
    map_vuln_run.add_argument("--output-dir", required=True)
    map_vuln_run.add_argument("--name", default="vulnerability_mapping_run")
    map_vuln_run.add_argument("--limit", type=int)
    map_vuln_run.add_argument("--max-unique-queries", type=int)
    map_vuln_run.add_argument("--min-component-confidence", type=float, default=0.0)
    map_vuln_run.add_argument("--query-delay-seconds", type=float, default=0.0)
    map_vuln_run.add_argument("--canonical-id", dest="canonical_ids", action="append")
    map_vuln_run.add_argument("--component", dest="components", action="append")
    map_vuln_run.add_argument("--vendor", dest="vendors", action="append")
    map_vuln_run.add_argument("--version", dest="versions", action="append")
    map_vuln_run.add_argument("--include-unknown-versions", action="store_true")
    _add_vulnerability_source_args(map_vuln_run)

    map_vuln_batches = subparsers.add_parser(
        "map-vulnerability-component-batches",
        help="Map a normalized component run through component/vendor vulnerability batches",
    )
    map_vuln_batches.add_argument("--normalized-run-dir", required=True)
    map_vuln_batches.add_argument("--output-root", required=True)
    map_vuln_batches.add_argument("--name", default="vulnerability_component_vendor_batches")
    map_vuln_batches.add_argument("--min-component-confidence", type=float, default=0.0)
    map_vuln_batches.add_argument("--query-delay-seconds", type=float, default=0.0)
    map_vuln_batches.add_argument("--component", dest="components", action="append")
    map_vuln_batches.add_argument("--exclude-component", dest="exclude_components", action="append")
    map_vuln_batches.add_argument("--vendor", dest="vendors", action="append")
    map_vuln_batches.add_argument("--include-unknown-versions", action="store_true")
    map_vuln_batches.add_argument("--no-resume", action="store_true")
    _add_vulnerability_source_args(map_vuln_batches)

    vuln_list = subparsers.add_parser("vulnerability-list", help="List stored vulnerability mappings")
    vuln_list.add_argument("--limit", type=int, default=50)
    vuln_list.add_argument("--mapping-status", choices=MAPPING_STATUS_CHOICES)
    vuln_list.add_argument("--vulnerability-id")
    vuln_list.add_argument("--canonical-id")
    vuln_list.add_argument("--min-confidence", type=float)

    vuln_eval = subparsers.add_parser("vulnerability-eval", help="Evaluate vulnerability mapping precision and recall")
    vuln_eval.add_argument("--predictions", required=True, help="JSON, JSONL, or CSV prediction rows")
    vuln_eval.add_argument("--gold", required=True, help="JSON, JSONL, or CSV gold rows")
    vuln_eval.add_argument("--confidence-threshold", type=float, default=0.0)

    vuln_gold = subparsers.add_parser(
        "vulnerability-gold-sample",
        help="Generate a manual gold sample from vulnerability mapping artifacts",
    )
    vuln_gold.add_argument("--mapping-run-dir", required=True)
    vuln_gold.add_argument("--output-dir", required=True)
    vuln_gold.add_argument("--name", default="vulnerability_gold_sample")
    vuln_gold.add_argument("--sample-size", type=int, default=200)
    vuln_gold.add_argument("--per-vendor", type=int, default=10)
    vuln_gold.add_argument("--per-component", type=int, default=10)
    vuln_gold.add_argument("--per-status", type=int, default=25)
    vuln_gold.add_argument("--seed", type=int, default=1337)
    vuln_gold.add_argument("--mappings-file")

    vuln_review = subparsers.add_parser(
        "vulnerability-review-pack",
        help="Generate a reviewer-friendly packet from a vulnerability gold sample",
    )
    vuln_review.add_argument("--gold-sample-dir", required=True)
    vuln_review.add_argument("--output-dir", required=True)
    vuln_review.add_argument("--name", default="vulnerability_review_packet")
    vuln_review.add_argument("--sample-file")

    vuln_llm = subparsers.add_parser(
        "vulnerability-llm-annotate",
        help="Annotate a vulnerability review packet with an LLM-assisted reviewer",
    )
    vuln_llm.add_argument("--review-packet-dir", required=True)
    vuln_llm.add_argument("--output-dir", required=True)
    vuln_llm.add_argument("--name", default="vulnerability_llm_annotation")
    vuln_llm.add_argument("--provider", choices=["dry-run", "fixture", "heuristic", "openai"], default="dry-run")
    vuln_llm.add_argument("--model")
    vuln_llm.add_argument("--api-key")
    vuln_llm.add_argument("--fixture-file")
    vuln_llm.add_argument("--sample-file")
    vuln_llm.add_argument("--max-samples", type=int)
    vuln_llm.add_argument("--sample-id", dest="sample_ids", action="append")
    vuln_llm.add_argument("--request-delay-seconds", type=float, default=0.0)
    vuln_llm.add_argument("--timeout", type=float, default=60.0)

    build_timeline = subparsers.add_parser("build-timeline", help="Build a firmware evolution timeline")
    build_timeline.add_argument("--vendor", required=True)
    build_timeline.add_argument("--product", required=True)
    build_timeline.add_argument("--model")
    build_timeline.add_argument("--min-confidence", type=float, default=0.0)
    build_timeline.add_argument("--no-store", action="store_true", help="Print without storing the timeline")

    timeline_artifacts = subparsers.add_parser(
        "timeline-artifact-run",
        help="Build full-run timeline and patch-delay artifacts from normalized/vulnerability run directories",
    )
    timeline_artifacts.add_argument("--normalized-run-dir", required=True)
    timeline_artifacts.add_argument("--output-dir", required=True)
    timeline_artifacts.add_argument("--name", default="firmware_timeline_artifact_run")
    timeline_artifacts.add_argument("--vulnerability-mapping-dir")
    timeline_artifacts.add_argument("--vulnerability-mappings-file")
    timeline_artifacts.add_argument("--metadata-records")
    timeline_artifacts.add_argument("--min-component-confidence", type=float, default=0.0)
    timeline_artifacts.add_argument("--min-mapping-confidence", type=float, default=0.0)
    timeline_artifacts.add_argument(
        "--mapping-status",
        action="append",
        dest="mapping_statuses",
        choices=MAPPING_STATUS_CHOICES,
        help="Mapping status to include; may be repeated, default: VERSION_RANGE_MATCH",
    )

    timeline_list = subparsers.add_parser("timeline-list", help="List stored firmware timelines")
    timeline_list.add_argument("--vendor")
    timeline_list.add_argument("--product")
    timeline_list.add_argument("--limit", type=int, default=50)

    timeline_show = subparsers.add_parser("timeline-show", help="Show a stored firmware timeline")
    timeline_show.add_argument("timeline_id")

    timeline_components = subparsers.add_parser("timeline-components", help="List component lifecycles for a timeline")
    timeline_components.add_argument("timeline_id")
    timeline_components.add_argument("--canonical-id")
    timeline_components.add_argument("--limit", type=int, default=100)

    timeline_events = subparsers.add_parser("timeline-events", help="List component lifecycle events for a timeline")
    timeline_events.add_argument("timeline_id")
    timeline_events.add_argument("--event-type", choices=["introduced", "updated", "removed"])
    timeline_events.add_argument("--limit", type=int, default=200)

    timeline_visualize = subparsers.add_parser("timeline-visualize", help="Export a timeline HTML/SVG visualization")
    timeline_visualize.add_argument("timeline_id")
    timeline_visualize.add_argument("--output", required=True)

    graph_stats = subparsers.add_parser("graph-stats", help="Build the propagation graph and print node/edge counts")
    _add_graph_filter_args(graph_stats)

    graph_vendors = subparsers.add_parser("graph-vendors-using-component", help="List vendors using a component")
    graph_vendors.add_argument("component")
    _add_graph_filter_args(graph_vendors)

    graph_firmware = subparsers.add_parser("graph-firmware-with-cve", help="List firmware affected by a CVE")
    graph_firmware.add_argument("vulnerability_id")
    _add_graph_filter_args(graph_firmware)

    graph_reuse = subparsers.add_parser("graph-reuse-count", help="Count vendors reusing a component")
    graph_reuse.add_argument("component")
    _add_graph_filter_args(graph_reuse)

    graph_reused_vulns = subparsers.add_parser(
        "graph-most-reused-vulnerable-components",
        help="Rank vulnerable components by cross-vendor reuse",
    )
    graph_reused_vulns.add_argument("--limit", type=int, default=10)
    _add_graph_filter_args(graph_reused_vulns)

    graph_neo4j = subparsers.add_parser("graph-export-neo4j", help="Export propagation graph CSV files for Neo4j")
    graph_neo4j.add_argument("--output-dir", required=True)
    _add_graph_filter_args(graph_neo4j)

    graph_artifact = subparsers.add_parser(
        "graph-artifact-run",
        help="Build a temporal propagation graph from timeline/vulnerability artifacts",
    )
    graph_artifact.add_argument("--timeline-run-dir", required=True)
    graph_artifact.add_argument("--vulnerability-mapping-dir", required=True)
    graph_artifact.add_argument("--output-dir", required=True)
    graph_artifact.add_argument("--name", default="propagation_graph_artifact_run")
    graph_artifact.add_argument("--normalized-run-dir")
    graph_artifact.add_argument("--vulnerability-mappings-file")
    graph_artifact.add_argument("--min-component-confidence", type=float, default=0.0)
    graph_artifact.add_argument("--min-mapping-confidence", type=float, default=0.0)
    graph_artifact.add_argument(
        "--mapping-status",
        action="append",
        dest="mapping_statuses",
        choices=MAPPING_STATUS_CHOICES,
        help="Mapping status to include; may be repeated, default: VERSION_RANGE_MATCH",
    )
    graph_artifact.add_argument("--top-n", type=int, default=50)

    measurements = subparsers.add_parser("measurements", help="Generate CSV, LaTeX, and SVG reports for RQ1-RQ5")
    measurements.add_argument("--output-dir", required=True)
    measurements.add_argument("--top-n", type=int, default=20)
    measurements.add_argument("--vendor")
    measurements.add_argument("--product")
    measurements.add_argument("--min-component-confidence", type=float, default=0.0)
    measurements.add_argument("--min-mapping-confidence", type=float, default=0.0)
    measurements.add_argument("--mapping-status", choices=MAPPING_STATUS_CHOICES, default="VERSION_RANGE_MATCH")

    measurements_artifact = subparsers.add_parser(
        "measurements-artifact-run",
        help="Generate RQ1-RQ5 reports from Phase 6 timeline and Phase 7 graph artifacts",
    )
    measurements_artifact.add_argument("--graph-run-dir", required=True)
    measurements_artifact.add_argument("--timeline-run-dir", required=True)
    measurements_artifact.add_argument("--output-dir", required=True)
    measurements_artifact.add_argument("--name", default="artifact_measurement_run")
    measurements_artifact.add_argument("--top-n", type=int, default=20)

    dataset_quality = subparsers.add_parser(
        "dataset-quality-artifact-run",
        help="Generate a vendor-level dataset quality table from frozen artifacts",
    )
    dataset_quality.add_argument("--timeline-releases", required=True)
    dataset_quality.add_argument("--patch-delays", required=True)
    dataset_quality.add_argument("--vendor-patch-delay-summary", required=True)
    dataset_quality.add_argument("--firmware-cve-index", required=True)
    dataset_quality.add_argument("--extraction-by-vendor", required=True)
    dataset_quality.add_argument("--component-coverage-by-vendor", required=True)
    dataset_quality.add_argument("--normalization-coverage-by-vendor", required=True)
    dataset_quality.add_argument("--normalized-top1-components", required=True)
    dataset_quality.add_argument("--component-quality-by-vendor")
    dataset_quality.add_argument("--output-dir", required=True)
    dataset_quality.add_argument("--name", default="dataset_quality")

    figures = subparsers.add_parser("publication-figures", help="Generate USENIX-style SVG/PDF/PNG figures")
    figures.add_argument("--output-dir", required=True)
    figures.add_argument("--top-n", type=int, default=15)
    figures.add_argument("--vendor")
    figures.add_argument("--product")
    figures.add_argument("--min-component-confidence", type=float, default=0.0)
    figures.add_argument("--min-mapping-confidence", type=float, default=0.0)
    figures.add_argument("--mapping-status", choices=MAPPING_STATUS_CHOICES, default="VERSION_RANGE_MATCH")

    figures_artifact = subparsers.add_parser(
        "publication-figures-artifact-run",
        help="Generate USENIX-style SVG/PDF/PNG figures from Phase 6/7/8 artifacts",
    )
    figures_artifact.add_argument("--measurement-run-dir", required=True)
    figures_artifact.add_argument("--graph-run-dir", required=True)
    figures_artifact.add_argument("--timeline-run-dir", required=True)
    figures_artifact.add_argument("--output-dir", required=True)
    figures_artifact.add_argument("--top-n", type=int, default=15)

    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "vendors":
        for name, collector_cls in sorted(available_collectors().items()):
            print(f"{name}\t{collector_cls.vendor}\t{collector_cls.homepage}")
        return 0

    if args.command == "schema-sql":
        print(schema_sql(make_engine(args.db)))
        return 0

    if args.command == "baseline-freeze":
        manifest = freeze_metadata_baseline(
            db_path=args.db,
            output_db=args.output_db,
            manifest_path=args.manifest,
            name=args.name,
            source_log=args.source_log,
            code_version=args.code_version,
            notes=args.notes,
        )
        print(json.dumps(manifest, sort_keys=True))
        return 0

    if args.command == "metadata-qa":
        report = generate_metadata_qa(
            db_path=args.db,
            output_dir=args.output_dir,
            run_log=args.run_log,
            name=args.name,
        )
        print(json.dumps(report["outputs"], sort_keys=True))
        return 0

    if args.command == "download-plan":
        manifest = generate_download_materialization_plan(
            db_path=args.db,
            output_dir=args.output_dir,
            blob_root=args.blob_root,
            name=args.name,
            batch_size=args.batch_size,
            vendor=args.vendor,
            max_records=args.max_records,
        )
        print(json.dumps(manifest["outputs"], sort_keys=True))
        return 0

    if args.command == "download-materialize":
        summary = materialize_download_plan(
            jobs_path=args.jobs,
            output_dir=args.output_dir,
            max_jobs=args.max_jobs,
            vendor=args.vendor,
            batch_id=args.batch_id,
            job_ids=args.job_ids,
            retry_limit=args.retry_limit,
            retry_backoff=_parse_retry_backoff(args.retry_backoff),
            timeout=args.timeout,
            chunk_size=args.chunk_size,
            overwrite=args.overwrite,
            dry_run=args.dry_run,
        )
        print(json.dumps(summary["outputs"], sort_keys=True))
        return 0

    if args.command == "download-select-jobs":
        summary = select_download_jobs(
            jobs_path=args.jobs,
            output_dir=args.output_dir,
            name=args.name,
            max_jobs=args.max_jobs,
            max_job_bytes=args.max_job_bytes,
            byte_budget=args.byte_budget,
            vendor=args.vendor,
            url_contains=args.url_contains,
            url_excludes=args.url_excludes,
            include_unknown_size=args.include_unknown_size,
        )
        print(json.dumps(summary["outputs"], sort_keys=True))
        return 0

    if args.command == "download-qa":
        report = generate_download_qa_report(
            jobs_path=args.jobs,
            run_dirs=args.run_dirs,
            output_dir=args.output_dir,
            name=args.name,
        )
        print(json.dumps(report["outputs"], sort_keys=True))
        return 0

    if args.command == "extraction-input-manifest":
        manifest = generate_extraction_input_manifest(
            plan_records_path=args.plan_records,
            run_dirs=args.run_dirs,
            output_dir=args.output_dir,
            name=args.name,
        )
        print(json.dumps(manifest["outputs"], sort_keys=True))
        return 0

    if args.command == "release-date-backfill":
        summary = backfill_release_dates(
            manifest=args.manifest,
            output_dir=args.output_dir,
            name=args.name,
            plan_records=args.plan_records,
            extracted_root=args.extracted_root,
            vendors=args.vendors,
            max_records=args.max_records,
            as_of_date=args.as_of_date,
            enable_http=args.enable_http,
            request_delay_seconds=args.request_delay_seconds,
            timeout=args.timeout,
            max_text_files_per_record=args.max_text_files_per_record,
            max_text_bytes=args.max_text_bytes,
            fixture_file=args.fixture_file,
            use_manifest_source_root=not args.disable_source_root,
        )
        print(json.dumps(summary["outputs"], sort_keys=True))
        return 0

    if args.command == "netgear-release-date-backfill":
        summary = backfill_netgear_release_dates(
            manifest=args.manifest,
            output_dir=args.output_dir,
            name=args.name,
            plan_records=args.plan_records,
            max_records=args.max_records,
            as_of_date=args.as_of_date,
            request_delay_seconds=args.request_delay_seconds,
            timeout=args.timeout,
            min_confidence=args.min_confidence,
            enable_api=not args.disable_api,
            enable_kb=not args.disable_kb,
            enable_zip=not args.disable_zip,
        )
        print(json.dumps(summary["outputs"], sort_keys=True))
        return 0

    if args.command == "netgear-zip-date-eval":
        summary = validate_netgear_zip_release_note_dates(
            manifest=args.manifest,
            output_dir=args.output_dir,
            name=args.name,
            as_of_date=args.as_of_date,
            max_records=args.max_records,
            include_self_evidence=args.include_self_evidence,
        )
        print(json.dumps(summary["outputs"], sort_keys=True))
        return 0

    if args.command == "netgear-missing-date-triage":
        summary = triage_netgear_missing_release_dates(
            backfill_rows=args.backfill_rows,
            output_dir=args.output_dir,
            name=args.name,
            manifest=args.manifest,
            plan_records=args.plan_records,
        )
        print(json.dumps(summary["outputs"], sort_keys=True))
        return 0

    if args.command == "patch-delay-sensitivity":
        summary = compare_patch_delay_sensitivity(
            variants=args.variant,
            output_dir=args.output_dir,
            name=args.name,
        )
        print(json.dumps(summary["outputs"], sort_keys=True))
        return 0

    if args.command == "vendor-sensitivity-artifact-run":
        summary = generate_vendor_sensitivity_artifacts(
            timeline_run_dir=args.timeline_run_dir,
            graph_run_dir=args.graph_run_dir,
            output_dir=args.output_dir,
            name=args.name,
            per_vendor_limit=args.per_vendor_limit,
            min_balanced_vendor_firmware=args.min_balanced_vendor_firmware,
            top_n=args.top_n,
        )
        print(json.dumps(summary["outputs"], sort_keys=True))
        return 0

    if args.command == "archive-sync":
        plan = archive_sync(
            run_dir=args.run_dir,
            destination=args.destination,
            output_dir=args.output_dir,
            name=args.name,
            include_firmware=args.include_firmware,
            firmware_root=args.firmware_root,
            include_extracted_policy=args.include_extracted_policy,
            extracted_root=args.extracted_root,
            sample_size=args.sample_size,
            checksum=args.checksum,
            rsync_delete=args.rsync_delete,
            extra_rsync_options=args.rsync_options,
            execute=args.execute,
            rsync_dry_run=args.rsync_dry_run,
        )
        print(json.dumps(plan["outputs"], sort_keys=True))
        return 0

    if args.command == "archive-reindex-plan":
        plan = plan_archive_reindex(
            run_dirs=args.run_dirs,
            archive_root=args.archive_root,
            output_dir=args.output_dir,
            name=args.name,
            legacy_roots=args.legacy_roots,
        )
        print(json.dumps(plan["outputs"], sort_keys=True))
        return 0

    if args.command == "extraction-batch-report":
        report = generate_extraction_batch_report(
            run_dirs=args.run_dirs,
            output_dir=args.output_dir,
            name=args.name,
            focus_vendor=args.focus_vendor,
        )
        print(json.dumps(report["outputs"], sort_keys=True))
        return 0

    if args.command == "component-input-manifest":
        manifest = generate_component_identification_manifest(
            run_dirs=args.run_dirs,
            archive_extracted_root=args.archive_extracted_root,
            output_dir=args.output_dir,
            name=args.name,
            include_statuses=args.include_statuses,
            full_per_vendor=args.full_per_vendor,
            partial_per_vendor=args.partial_per_vendor,
            extra_vendors=args.extra_vendors,
            extra_full_per_vendor=args.extra_full_per_vendor,
            extra_partial_per_vendor=args.extra_partial_per_vendor,
            max_records=args.max_records,
            require_source_exists=args.require_source_exists,
        )
        print(json.dumps(manifest["outputs"], sort_keys=True))
        return 0

    if args.command == "identify-components-manifest":
        report = run_component_identification_manifest(
            manifest_path=args.manifest,
            output_dir=args.output_dir,
            name=args.name,
            min_confidence=args.min_confidence,
            vendor=args.vendor,
            record_ids=args.record_ids,
            limit=args.limit,
            max_file_size=args.max_file_size,
            max_string_files=args.max_string_files,
            db_path=args.db,
            store=args.store,
        )
        print(json.dumps(report["outputs"], sort_keys=True))
        return 0

    if args.command == "component-run-audit":
        report = audit_component_run(
            run_dir=args.run_dir,
            output_dir=args.output_dir,
            name=args.name,
        )
        print(json.dumps(report["outputs"], sort_keys=True))
        return 0

    if args.command == "component-merge-runs":
        report = merge_component_identification_runs(
            run_dirs=args.run_dirs,
            output_dir=args.output_dir,
            name=args.name,
        )
        print(json.dumps(report["outputs"], sort_keys=True))
        return 0

    repository = FirmwareRepository(args.db)

    if args.command == "init-db":
        repository.init_schema()
        print(f"initialized {args.db}")
        return 0

    if args.command == "collect":
        repository.init_schema()
        client = HttpClient(timeout=args.timeout)
        names = collector_names() if args.vendor == "all" else [args.vendor]
        total = IngestStats()
        for name in names:
            collector = get_collector(name)
            run_id = repository.start_run(collector.name, collector.vendor)
            try:
                seed_urls = args.seed_url
                if args.discover_seeds:
                    seeds = collector.discover_seed_urls(
                        client,
                        discovery_urls=args.discovery_url,
                        query=args.discovery_query,
                        limit=args.seed_limit,
                    )
                    seed_urls = _merge_seed_urls(seed_urls, discovered_seed_urls(seeds))
                    print(f"{collector.name}: discovered_seed_urls={len(seed_urls or [])}", file=sys.stderr)
                batch = collector.collect(client, seed_urls=seed_urls, limit=args.limit)
                if args.hash_downloads:
                    batch = _with_download_hashes(batch, client)
                stats = repository.ingest_batch(run_id, batch)
                repository.finish_run(run_id, "success", stats)
                total = _combine_stats(total, stats)
                print(
                    f"{collector.name}: seen={stats.records_seen} "
                    f"inserted={stats.records_inserted} updated={stats.records_updated} "
                    f"duplicates={stats.duplicates_detected}"
                )
            except Exception as exc:
                repository.finish_run(run_id, "failed", IngestStats(), [str(exc)])
                raise
        print(json.dumps(total.__dict__, sort_keys=True))
        return 0

    if args.command == "discover-seeds":
        client = HttpClient(timeout=args.timeout)
        names = collector_names() if args.vendor == "all" else [args.vendor]
        all_seeds = []
        for name in names:
            collector = get_collector(name)
            all_seeds.extend(
                collector.discover_seed_urls(
                    client,
                    discovery_urls=args.discovery_url,
                    query=args.query,
                    limit=args.limit,
                )
            )
        if args.format == "json":
            print(json.dumps([seed.to_dict() for seed in all_seeds], sort_keys=True))
        else:
            print(seeds_to_json_lines(all_seeds))
        return 0

    if args.command == "import-json":
        repository.init_schema()
        records = list(_load_records(Path(args.path)))
        stats = repository.ingest_records(args.plugin_name, args.vendor, records)
        print(json.dumps(stats.__dict__, sort_keys=True))
        return 0

    if args.command == "list":
        print(records_to_json_lines(repository.list_records(limit=args.limit, vendor=args.vendor)))
        return 0

    if args.command == "stats":
        print(json.dumps(repository.stats(), sort_keys=True))
        return 0

    if args.command == "hash":
        client = HttpClient(timeout=args.timeout)
        result = hash_chunks(client.stream(args.url))
        print(json.dumps(result.__dict__, sort_keys=True))
        return 0

    if args.command == "extract":
        repository.init_schema()
        if args.record_id and len(args.firmware_paths) != 1:
            parser.error("--record-id can only be used with one firmware path")
        pipeline = FirmwareExtractionPipeline(
            output_root=Path(args.output_root),
            run_binwalk=not args.no_binwalk,
            max_depth=args.max_depth,
            binwalk_timeout=args.binwalk_timeout,
            qnap_pc1_path=args.qnap_pc1_path,
        )
        for firmware_path in args.firmware_paths:
            result = pipeline.extract(Path(firmware_path), record_id=args.record_id)
            extraction_id = repository.store_extraction(result)
            data = result.to_dict()
            data["extraction_id"] = extraction_id
            print(json.dumps(data, sort_keys=True))
        return 0

    if args.command == "extract-manifest":
        report = run_extraction_manifest(
            manifest_path=args.manifest,
            output_dir=args.output_dir,
            extraction_root=args.extraction_root,
            name=args.name,
            vendor=args.vendor,
            record_ids=args.record_ids,
            limit=args.limit,
            sample_strategy=args.sample_strategy,
            run_binwalk=not args.no_binwalk,
            max_depth=args.max_depth,
            binwalk_timeout=args.binwalk_timeout,
            qnap_pc1_path=args.qnap_pc1_path,
            db_path=args.db,
            store=args.store,
        )
        print(json.dumps(report["outputs"], sort_keys=True))
        return 0

    if args.command == "qnap-inner-extract-manifest":
        report = run_qnap_inner_manifest(
            manifest_path=args.manifest,
            output_dir=args.output_dir,
            extraction_root=args.extraction_root,
            name=args.name,
            vendor=args.vendor,
            record_ids=args.record_ids,
            limit=args.limit,
            sample_strategy=args.sample_strategy,
            pc1_path=args.pc1_path,
        )
        print(json.dumps(report["outputs"], sort_keys=True))
        return 0

    if args.command == "extract-scheduled":
        report = run_scheduled_extraction_manifest(
            manifest_path=args.manifest,
            output_dir=args.output_dir,
            extraction_root=args.extraction_root,
            name=args.name,
            vendor=args.vendor,
            record_ids=args.record_ids,
            limit=args.limit,
            sample_strategy=args.sample_strategy,
            escalation_vendors=args.escalation_vendors,
            escalation_limit=args.escalation_limit,
            escalation_sample_strategy=args.escalation_sample_strategy,
            max_depth=args.max_depth,
            cheap_timeout=args.cheap_timeout,
            binwalk_timeout=args.binwalk_timeout,
            db_path=args.db,
            store=args.store,
        )
        print(json.dumps(report["outputs"], sort_keys=True))
        return 0

    if args.command == "extraction-list":
        print(
            records_to_json_lines(
                repository.list_extractions(
                    limit=args.limit,
                    vendor=args.vendor,
                    filesystem_type=args.filesystem_type,
                )
            )
        )
        return 0

    if args.command == "extraction-stats":
        rows = repository.extraction_success_rates(args.group_by)
        if args.format == "json":
            print(json.dumps(rows, sort_keys=True))
        else:
            _print_csv(rows)
        return 0

    if args.command == "identify-components":
        repository.init_schema()
        if (args.record_id or args.extraction_id) and len(args.source_roots) != 1:
            parser.error("--record-id and --extraction-id can only be used with one source root")
        identifier = ComponentIdentifier()
        all_results = []
        for source_root in args.source_roots:
            results = identifier.identify(
                Path(source_root),
                record_id=args.record_id,
                extraction_id=args.extraction_id,
                min_confidence=args.min_confidence,
            )
            if not args.no_store:
                ids = repository.store_component_identifications(results)
            else:
                ids = [None] * len(results)
            for identification_id, result in zip(ids, results):
                data = result.to_dict()
                data["identification_id"] = identification_id
                all_results.append(data)
        print(records_to_json_lines(all_results))
        return 0

    if args.command == "component-list":
        print(
            records_to_json_lines(
                repository.list_component_identifications(
                    limit=args.limit,
                    component_name=args.component_name,
                    record_id=args.record_id,
                    min_confidence=args.min_confidence,
                )
            )
        )
        return 0

    if args.command == "normalize-component":
        normalizer = ComponentNormalizer()
        results = normalizer.normalize(
            raw_name=args.raw_name,
            raw_version=args.version,
            top_k=args.top_k,
            min_confidence=args.min_confidence,
        )
        print(records_to_json_lines([result.to_dict() for result in results]))
        return 0

    if args.command == "normalize-components":
        repository.init_schema()
        rows = repository.list_component_identifications(limit=args.limit)
        normalizer = ComponentNormalizer()
        results = normalizer.normalize_many(
            rows,
            top_k=args.top_k,
            min_confidence=args.min_confidence,
        )
        if not args.no_store:
            ids = repository.store_normalized_components(results)
        else:
            ids = [None] * len(results)
        output = []
        for normalized_id, result in zip(ids, results):
            data = result.to_dict()
            data["normalized_id"] = normalized_id
            output.append(data)
        print(records_to_json_lines(output))
        return 0

    if args.command == "normalize-component-run":
        summary = normalize_component_identification_run(
            run_dir=args.run_dir,
            output_dir=args.output_dir,
            name=args.name,
            top_k=args.top_k,
            min_confidence=args.min_confidence,
            include_unknown=args.include_unknown,
        )
        print(json.dumps(summary["outputs"], sort_keys=True))
        return 0

    if args.command == "component-precision-filter-run":
        summary = filter_component_normalization_run(
            normalized_run_dir=args.normalized_run_dir,
            component_run_dir=args.component_run_dir,
            output_dir=args.output_dir,
            name=args.name,
            fanout_version_threshold=args.fanout_version_threshold,
            fanout_components=args.fanout_components,
            demote_abi_tags=not args.keep_abi_tags,
            drop_reference_database_rows=not args.keep_reference_database_rows,
            demote_documentation_rows=not args.keep_documentation_versions,
        )
        print(json.dumps(summary["outputs"], sort_keys=True))
        return 0

    if args.command == "normalized-component-list":
        print(
            records_to_json_lines(
                repository.list_normalized_components(
                    limit=args.limit,
                    canonical_id=args.canonical_id,
                    raw_name=args.raw_name,
                    min_confidence=args.min_confidence,
                )
            )
        )
        return 0

    if args.command == "normalization-eval":
        predictions = _load_table_rows(Path(args.predictions))
        gold = _load_table_rows(Path(args.gold))
        metrics = evaluate_normalization(
            predictions,
            gold,
            confidence_threshold=args.confidence_threshold,
        )
        print(json.dumps(metrics.to_dict(), sort_keys=True))
        return 0

    if args.command == "normalization-gold-sample":
        summary = generate_normalization_gold_sample(
            normalized_run_dir=args.normalized_run_dir,
            output_dir=args.output_dir,
            name=args.name,
            sample_size=args.sample_size,
            per_vendor=args.per_vendor,
            per_component=args.per_component,
            seed=args.seed,
        )
        print(json.dumps(summary["outputs"], sort_keys=True))
        return 0

    if args.command == "normalization-llm-annotate":
        summary = run_normalization_llm_annotation(
            gold_sample_dir=args.gold_sample_dir,
            output_dir=args.output_dir,
            name=args.name,
            provider=args.provider,
            model=args.model,
            api_key=args.api_key,
            fixture_file=args.fixture_file,
            sample_file=args.sample_file,
            max_samples=args.max_samples,
            sample_ids=args.sample_ids,
            request_delay_seconds=args.request_delay_seconds,
            timeout=args.timeout,
        )
        print(json.dumps(summary["outputs"], sort_keys=True))
        return 0

    if args.command == "map-vulnerabilities":
        if not (args.no_store and args.component):
            repository.init_schema()
        mapper = VulnerabilityMapper(sources=_source_bundle_from_args(args))
        if args.component:
            components = [
                {
                    "canonical_component": args.component,
                    "canonical_id": args.canonical_id or args.component,
                    "raw_version": args.version,
                    "version": args.version,
                    "purl": args.purl,
                    "cpe": args.cpe,
                    "confidence": args.component_confidence,
                }
            ]
        else:
            components = repository.list_normalized_components(
                limit=args.limit,
                min_confidence=args.min_component_confidence,
            )
        mappings = mapper.map_components(components)
        if not args.no_store:
            ids = repository.store_vulnerability_mappings(mappings)
        else:
            ids = [None] * len(mappings)
        output = []
        for mapping_id, mapping in zip(ids, mappings):
            data = mapping.to_dict()
            data["mapping_id"] = mapping_id
            output.append(data)
        print(records_to_json_lines(output))
        return 0

    if args.command == "map-vulnerability-run":
        summary = map_vulnerability_run(
            normalized_run_dir=args.normalized_run_dir,
            output_dir=args.output_dir,
            name=args.name,
            sources=_source_bundle_from_args(args),
            limit=args.limit,
            max_unique_queries=args.max_unique_queries,
            min_component_confidence=args.min_component_confidence,
            query_delay_seconds=args.query_delay_seconds,
            canonical_ids=args.canonical_ids,
            components=args.components,
            vendors=args.vendors,
            versions=args.versions,
            include_unknown_versions=args.include_unknown_versions,
        )
        print(json.dumps(summary["outputs"], sort_keys=True))
        return 0

    if args.command == "map-vulnerability-component-batches":
        summary = map_vulnerability_component_vendor_batches(
            normalized_run_dir=args.normalized_run_dir,
            output_root=args.output_root,
            name=args.name,
            sources=_source_bundle_from_args(args),
            min_component_confidence=args.min_component_confidence,
            query_delay_seconds=args.query_delay_seconds,
            components=args.components,
            exclude_components=args.exclude_components,
            vendors=args.vendors,
            include_unknown_versions=args.include_unknown_versions,
            resume=not args.no_resume,
        )
        print(json.dumps(summary["outputs"], sort_keys=True))
        return 0

    if args.command == "vulnerability-list":
        print(
            records_to_json_lines(
                repository.list_vulnerability_mappings(
                    limit=args.limit,
                    mapping_status=args.mapping_status,
                    vulnerability_id=args.vulnerability_id,
                    canonical_id=args.canonical_id,
                    min_confidence=args.min_confidence,
                )
            )
        )
        return 0

    if args.command == "vulnerability-eval":
        predictions = _load_table_rows(Path(args.predictions))
        gold = _load_table_rows(Path(args.gold))
        metrics = evaluate_vulnerability_mappings(
            predictions,
            gold,
            confidence_threshold=args.confidence_threshold,
        )
        print(json.dumps(metrics.to_dict(), sort_keys=True))
        return 0

    if args.command == "vulnerability-gold-sample":
        summary = generate_vulnerability_gold_sample(
            mapping_run_dir=args.mapping_run_dir,
            output_dir=args.output_dir,
            name=args.name,
            sample_size=args.sample_size,
            per_vendor=args.per_vendor,
            per_component=args.per_component,
            per_status=args.per_status,
            seed=args.seed,
            mappings_file=args.mappings_file,
        )
        print(json.dumps(summary["outputs"], sort_keys=True))
        return 0

    if args.command == "vulnerability-review-pack":
        summary = generate_vulnerability_review_packet(
            gold_sample_dir=args.gold_sample_dir,
            output_dir=args.output_dir,
            name=args.name,
            sample_file=args.sample_file,
        )
        print(json.dumps(summary["outputs"], sort_keys=True))
        return 0

    if args.command == "vulnerability-llm-annotate":
        summary = run_vulnerability_llm_annotation(
            review_packet_dir=args.review_packet_dir,
            output_dir=args.output_dir,
            name=args.name,
            provider=args.provider,
            model=args.model,
            api_key=args.api_key,
            fixture_file=args.fixture_file,
            sample_file=args.sample_file,
            max_samples=args.max_samples,
            sample_ids=args.sample_ids,
            request_delay_seconds=args.request_delay_seconds,
            timeout=args.timeout,
        )
        print(json.dumps(summary["outputs"], sort_keys=True))
        return 0

    if args.command == "build-timeline":
        repository.init_schema()
        api = TimelineAPI(repository)
        timeline_id, timeline = api.build_product_timeline(
            vendor=args.vendor,
            product=args.product,
            model=args.model,
            min_confidence=args.min_confidence,
            store=not args.no_store,
        )
        data = timeline.to_dict()
        data["timeline_id"] = timeline_id
        print(json.dumps(data, sort_keys=True))
        return 0

    if args.command == "timeline-artifact-run":
        summary = build_timeline_artifacts(
            normalized_run_dir=args.normalized_run_dir,
            output_dir=args.output_dir,
            name=args.name,
            vulnerability_mapping_dir=args.vulnerability_mapping_dir,
            vulnerability_mappings_file=args.vulnerability_mappings_file,
            metadata_records=args.metadata_records,
            min_component_confidence=args.min_component_confidence,
            min_mapping_confidence=args.min_mapping_confidence,
            mapping_statuses=args.mapping_statuses,
        )
        print(json.dumps(summary["outputs"], sort_keys=True))
        return 0

    if args.command == "timeline-list":
        api = TimelineAPI(repository)
        print(
            records_to_json_lines(
                api.list_timelines(
                    vendor=args.vendor,
                    product=args.product,
                    limit=args.limit,
                )
            )
        )
        return 0

    if args.command == "timeline-show":
        api = TimelineAPI(repository)
        print(json.dumps(api.get_timeline(args.timeline_id), sort_keys=True))
        return 0

    if args.command == "timeline-components":
        print(
            records_to_json_lines(
                repository.list_component_lifecycles(
                    args.timeline_id,
                    limit=args.limit,
                    canonical_id=args.canonical_id,
                )
            )
        )
        return 0

    if args.command == "timeline-events":
        print(
            records_to_json_lines(
                repository.list_component_timeline_events(
                    args.timeline_id,
                    limit=args.limit,
                    event_type=args.event_type,
                )
            )
        )
        return 0

    if args.command == "timeline-visualize":
        api = TimelineAPI(repository)
        output = write_timeline_dict_html(api.get_timeline(args.timeline_id), Path(args.output))
        print(str(output))
        return 0

    if args.command == "graph-stats":
        api = PropagationGraphAPI(repository)
        print(json.dumps(api.build_graph(**_graph_filters_from_args(args)).stats(), sort_keys=True))
        return 0

    if args.command == "graph-vendors-using-component":
        api = PropagationGraphAPI(repository)
        print(records_to_json_lines(api.vendors_using_component(args.component, **_graph_filters_from_args(args))))
        return 0

    if args.command == "graph-firmware-with-cve":
        api = PropagationGraphAPI(repository)
        print(records_to_json_lines(api.firmware_with_cve(args.vulnerability_id, **_graph_filters_from_args(args))))
        return 0

    if args.command == "graph-reuse-count":
        api = PropagationGraphAPI(repository)
        print(
            json.dumps(
                {
                    "component": args.component,
                    "vendor_count": api.vendor_reuse_count(args.component, **_graph_filters_from_args(args)),
                },
                sort_keys=True,
            )
        )
        return 0

    if args.command == "graph-most-reused-vulnerable-components":
        api = PropagationGraphAPI(repository)
        print(
            records_to_json_lines(
                api.most_reused_vulnerable_components(
                    limit=args.limit,
                    **_graph_filters_from_args(args),
                )
            )
        )
        return 0

    if args.command == "graph-export-neo4j":
        api = PropagationGraphAPI(repository)
        paths = api.export_neo4j(Path(args.output_dir), **_graph_filters_from_args(args))
        print(json.dumps({key: str(value) for key, value in paths.items()}, sort_keys=True))
        return 0

    if args.command == "graph-artifact-run":
        summary = build_propagation_graph_artifacts(
            timeline_run_dir=args.timeline_run_dir,
            vulnerability_mapping_dir=args.vulnerability_mapping_dir,
            output_dir=args.output_dir,
            name=args.name,
            normalized_run_dir=args.normalized_run_dir,
            vulnerability_mappings_file=args.vulnerability_mappings_file,
            min_component_confidence=args.min_component_confidence,
            min_mapping_confidence=args.min_mapping_confidence,
            mapping_statuses=args.mapping_statuses,
            top_n=args.top_n,
        )
        print(json.dumps(summary["outputs"], sort_keys=True))
        return 0

    if args.command == "measurements":
        bundle = MeasurementRunner(repository).run(
            output_dir=Path(args.output_dir),
            top_n=args.top_n,
            vendor=args.vendor,
            product=args.product,
            min_component_confidence=args.min_component_confidence,
            min_mapping_confidence=args.min_mapping_confidence,
            mapping_status=None if args.mapping_status == "ALL" else args.mapping_status,
        )
        print(
            json.dumps(
                {
                    "output_dir": str(bundle.output_dir),
                    "summary": str(bundle.summary_path),
                    "csv": {key: str(value) for key, value in bundle.csv_paths.items()},
                    "latex": {key: str(value) for key, value in bundle.latex_paths.items()},
                    "figures": {key: str(value) for key, value in bundle.figure_paths.items()},
                },
                sort_keys=True,
            )
        )
        return 0

    if args.command == "measurements-artifact-run":
        bundle = run_artifact_measurements(
            graph_run_dir=args.graph_run_dir,
            timeline_run_dir=args.timeline_run_dir,
            output_dir=args.output_dir,
            top_n=args.top_n,
            name=args.name,
        )
        print(
            json.dumps(
                {
                    "output_dir": str(bundle.output_dir),
                    "summary": str(bundle.summary_path),
                    "csv": {key: str(value) for key, value in bundle.csv_paths.items()},
                    "latex": {key: str(value) for key, value in bundle.latex_paths.items()},
                    "figures": {key: str(value) for key, value in bundle.figure_paths.items()},
                },
                sort_keys=True,
            )
        )
        return 0

    if args.command == "dataset-quality-artifact-run":
        summary = generate_dataset_quality_artifacts(
            output_dir=args.output_dir,
            timeline_releases=args.timeline_releases,
            patch_delays=args.patch_delays,
            vendor_patch_delay_summary=args.vendor_patch_delay_summary,
            firmware_cve_index=args.firmware_cve_index,
            extraction_by_vendor=args.extraction_by_vendor,
            component_coverage_by_vendor=args.component_coverage_by_vendor,
            normalization_coverage_by_vendor=args.normalization_coverage_by_vendor,
            normalized_top1_components=args.normalized_top1_components,
            component_quality_by_vendor=args.component_quality_by_vendor,
            name=args.name,
        )
        print(json.dumps(summary["outputs"], sort_keys=True))
        return 0

    if args.command == "publication-figures":
        paths = PublicationFigureGenerator(repository).generate_all(
            output_dir=Path(args.output_dir),
            top_n=args.top_n,
            vendor=args.vendor,
            product=args.product,
            min_component_confidence=args.min_component_confidence,
            min_mapping_confidence=args.min_mapping_confidence,
            mapping_status=None if args.mapping_status == "ALL" else args.mapping_status,
        )
        print(
            json.dumps(
                {
                    figure: {extension: str(path) for extension, path in outputs.items()}
                    for figure, outputs in paths.items()
                },
                sort_keys=True,
            )
        )
        return 0

    if args.command == "publication-figures-artifact-run":
        paths = ArtifactPublicationFigureGenerator().generate_all(
            measurement_run_dir=args.measurement_run_dir,
            graph_run_dir=args.graph_run_dir,
            timeline_run_dir=args.timeline_run_dir,
            output_dir=Path(args.output_dir),
            top_n=args.top_n,
        )
        print(
            json.dumps(
                {
                    figure: {extension: str(path) for extension, path in outputs.items()}
                    for figure, outputs in paths.items()
                },
                sort_keys=True,
            )
        )
        return 0

    parser.error(f"unknown command: {args.command}")
    return 2


def _load_records(path: Path) -> Iterable[FirmwareRecord]:
    text = path.read_text(encoding="utf-8")
    stripped = text.strip()
    if not stripped:
        return []
    if stripped.startswith("["):
        items = json.loads(stripped)
    else:
        items = [json.loads(line) for line in stripped.splitlines() if line.strip()]
    return [FirmwareRecord.from_mapping(item) for item in items]


def _load_table_rows(path: Path) -> List[dict]:
    text = path.read_text(encoding="utf-8")
    stripped = text.strip()
    if not stripped:
        return []
    if path.suffix.casefold() == ".csv":
        return list(csv.DictReader(stripped.splitlines()))
    if stripped.startswith("["):
        return json.loads(stripped)
    return [json.loads(line) for line in stripped.splitlines() if line.strip()]


def _add_vulnerability_source_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--osv-fixture")
    parser.add_argument("--nvd-fixture")
    parser.add_argument("--epss-fixture")
    parser.add_argument("--kev-fixture")
    parser.add_argument("--nvd-api-key")
    parser.add_argument("--nvd-retry-limit", type=int, default=3)
    parser.add_argument("--nvd-retry-backoff-seconds", type=float, default=60.0)


MAPPING_STATUS_CHOICES = [
    "SKIPPED",
    "AMBIGUOUS_IDENTITY",
    "VERSION_RANGE_MATCH",
    "CONTEXT_UNKNOWN",
    "CONTEXT_INCOMPATIBLE",
    "CONTEXT_COMPATIBLE",
    "VALIDATED_EXPOSURE",
    "VALIDATED_NOT_AFFECTED",
    "AMBIGUOUS",
    "CONFIGURATION_RELATED",
    "CONFIRMED",
    "POTENTIAL",
    "ALL",
]


def _add_graph_filter_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--vendor")
    parser.add_argument("--product")
    parser.add_argument("--min-component-confidence", type=float, default=0.0)
    parser.add_argument("--min-mapping-confidence", type=float, default=0.0)
    parser.add_argument("--mapping-status", choices=MAPPING_STATUS_CHOICES)


def _graph_filters_from_args(args: argparse.Namespace) -> dict:
    return {
        "vendor": args.vendor,
        "product": args.product,
        "min_component_confidence": args.min_component_confidence,
        "min_mapping_confidence": args.min_mapping_confidence,
        "mapping_status": None if args.mapping_status == "ALL" else args.mapping_status,
    }


def _source_bundle_from_args(args: argparse.Namespace) -> VulnerabilitySourceBundle:
    fixture_paths = [args.osv_fixture, args.nvd_fixture, args.epss_fixture, args.kev_fixture]
    if any(fixture_paths):
        return VulnerabilitySourceBundle.fixtures(
            osv_path=Path(args.osv_fixture) if args.osv_fixture else None,
            nvd_path=Path(args.nvd_fixture) if args.nvd_fixture else None,
            epss_path=Path(args.epss_fixture) if args.epss_fixture else None,
            kev_path=Path(args.kev_fixture) if args.kev_fixture else None,
        )
    return VulnerabilitySourceBundle.live(
        nvd_api_key=args.nvd_api_key,
        nvd_retry_limit=args.nvd_retry_limit,
        nvd_retry_backoff_seconds=args.nvd_retry_backoff_seconds,
    )


def _with_download_hashes(batch: CollectionBatch, client: HttpClient) -> CollectionBatch:
    records = []
    for record in batch.records:
        if record.sha256 and record.file_size is not None:
            records.append(record)
            continue
        result = hash_chunks(client.stream(record.download_url))
        records.append(
            FirmwareRecord(
                vendor=record.vendor,
                product=record.product,
                model=record.model,
                firmware_version=record.firmware_version,
                release_date=record.release_date,
                download_url=record.download_url,
                sha256=record.sha256 or result.sha256,
                file_size=record.file_size if record.file_size is not None else result.file_size,
                collected_at=record.collected_at,
                source_url=record.source_url,
                source_type=record.source_type,
                plugin_name=record.plugin_name,
                provenance={**record.provenance, "hashing": "download_stream"},
                raw_metadata=record.raw_metadata,
            )
        )
    return CollectionBatch(records=records, sources=batch.sources)


def _combine_stats(left: IngestStats, right: IngestStats) -> IngestStats:
    return IngestStats(
        records_seen=left.records_seen + right.records_seen,
        records_inserted=left.records_inserted + right.records_inserted,
        records_updated=left.records_updated + right.records_updated,
        duplicates_detected=left.duplicates_detected + right.duplicates_detected,
    )


def _parse_retry_backoff(value: str) -> List[float]:
    if not value:
        return []
    return [float(part.strip()) for part in value.split(",") if part.strip()]


def _merge_seed_urls(explicit: Optional[List[str]], discovered: List[str]) -> Optional[List[str]]:
    values = list(explicit or []) + list(discovered)
    if not values:
        return explicit
    seen = set()
    merged = []
    for value in values:
        if value in seen:
            continue
        seen.add(value)
        merged.append(value)
    return merged


def _print_csv(rows: List[dict]) -> None:
    if not rows:
        return
    import csv

    writer = csv.DictWriter(sys.stdout, fieldnames=list(rows[0]))
    writer.writeheader()
    writer.writerows(rows)


if __name__ == "__main__":
    sys.exit(main())
