import csv
import importlib.util
import json
from pathlib import Path
import sys


def _load_module():
    script = Path(__file__).resolve().parents[1] / "scripts" / "generate_date_quality_sensitivity.py"
    spec = importlib.util.spec_from_file_location("generate_date_quality_sensitivity", script)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def test_date_quality_sensitivity_profiles_filter_low_confidence_dates(tmp_path):
    module = _load_module()
    timeline_dir = tmp_path / "timeline"
    timeline_dir.mkdir()
    manifest = tmp_path / "manifest.jsonl"
    out = tmp_path / "out"

    _write_jsonl(
        manifest,
        [
            _meta("fw_bad_first", "2000-01-01", 0.55, "extracted_text_date"),
            _meta("fw_good_first", "2020-01-01", 0.9, "existing_metadata"),
            _meta("fw_good_last", "2021-01-01", 0.9, "existing_metadata"),
            _meta("fw_clean", "2020-03-01", 0.9, "existing_metadata"),
        ],
    )
    _write_csv(
        timeline_dir / "vulnerability_survival.csv",
        [
            _survival("CVE-BAD", "fw_bad_first", "fw_good_last", 7670),
            _survival("CVE-GOOD", "fw_good_first", "fw_good_last", 366),
        ],
    )
    _write_csv(
        timeline_dir / "patch_delays.csv",
        [
            _patch("CVE-BAD", "fw_bad_first", "fw_clean", 100, 90),
            _patch("CVE-GOOD", "fw_good_first", "fw_clean", 60, 50),
        ],
    )

    summary = module.generate_date_quality_sensitivity(
        timeline_dir=timeline_dir,
        metadata_records=manifest,
        output_dir=out,
        top_n=10,
    )

    by_profile = {row["profile"]: row for row in summary["summary_rows"]}
    assert by_profile["all_dates"]["survival_max_days"] == 7670.0
    assert by_profile["confidence_ge_0_7"]["survival_max_days"] == 366.0
    assert by_profile["conservative_no_embedded_pre2010"]["survival_max_days"] == 366.0
    assert by_profile["all_dates"]["patch_delay_observation_count"] == 2
    assert by_profile["confidence_ge_0_7"]["patch_delay_observation_count"] == 1

    delta = _read_csv(out / "date_quality_rq4_delta.csv")
    high_conf = next(row for row in delta if row["profile"] == "confidence_ge_0_7")
    assert high_conf["vendor"] == "ACME"
    assert high_conf["delta_median_patch_delay_days"] == "-20.0"


def test_date_quality_sensitivity_prefers_timeline_date_provenance(tmp_path):
    module = _load_module()
    timeline_dir = tmp_path / "timeline"
    timeline_dir.mkdir()
    manifest = tmp_path / "manifest.jsonl"
    out = tmp_path / "out"

    _write_jsonl(
        manifest,
        [
            _meta("fw_first", "2020-01-01", 0.2, "download_url_date"),
            _meta("fw_last", "2021-01-01", 0.2, "download_url_date"),
            _meta("fw_clean", "2020-03-01", 0.2, "download_url_date"),
        ],
    )
    _write_csv(
        timeline_dir / "timeline_releases.csv",
        [
            _release("fw_first", "2020-01-01", 0.95, "existing_metadata"),
            _release("fw_last", "2021-01-01", 0.95, "existing_metadata"),
            _release("fw_clean", "2020-03-01", 0.95, "existing_metadata"),
        ],
    )
    _write_csv(timeline_dir / "vulnerability_survival.csv", [_survival("CVE-GOOD", "fw_first", "fw_last", 366)])
    _write_csv(timeline_dir / "patch_delays.csv", [_patch("CVE-GOOD", "fw_first", "fw_clean", 60, 50)])

    summary = module.generate_date_quality_sensitivity(
        timeline_dir=timeline_dir,
        metadata_records=manifest,
        output_dir=out,
        top_n=10,
    )

    by_profile = {row["profile"]: row for row in summary["summary_rows"]}
    assert by_profile["confidence_ge_0_7"]["survival_observation_count"] == 1
    assert by_profile["confidence_ge_0_7"]["patch_delay_observation_count"] == 1
    assert summary["input_counts"]["timeline_release_rows_with_date_confidence"] == 3


def _meta(record_id, release_date, confidence, source):
    return {
        "record_id": record_id,
        "release_date": release_date,
        "date_confidence": confidence,
        "date_source": source,
        "date_evidence": 'LAST-UPDATED "0001010000Z"' if source == "extracted_text_date" else "",
    }


def _release(record_id, release_date, confidence, source):
    return {
        "record_id": record_id,
        "release_date": release_date,
        "date_confidence": confidence,
        "date_source": source,
        "date_evidence": "timeline propagated provenance",
    }


def _survival(cve, first_record, last_record, days):
    return {
        "vendor": "ACME",
        "product": "Router",
        "model": "R1",
        "canonical_component": "OpenSSL",
        "canonical_id": "component:openssl",
        "vulnerability_id": cve,
        "first_affected_record_id": first_record,
        "last_affected_record_id": last_record,
        "first_seen": "2020-01-01",
        "last_seen": "2021-01-01",
        "survival_days": days,
        "affected_firmware_count": 2,
        "still_present_latest": True,
    }


def _patch(cve, first_record, clean_record, delay, published_delay):
    return {
        "vendor": "ACME",
        "product": "Router",
        "model": "R1",
        "canonical_component": "OpenSSL",
        "canonical_id": "component:openssl",
        "vulnerability_id": cve,
        "patch_status": "PATCHED_CLEAN_VERSION",
        "first_affected_record_id": first_record,
        "last_affected_record_id": first_record,
        "first_clean_record_id": clean_record,
        "patch_delay_days": delay,
        "published_patch_delay_days": published_delay,
    }


def _write_jsonl(path, rows):
    path.write_text("\n".join(json.dumps(row, sort_keys=True) for row in rows) + "\n", encoding="utf-8")


def _write_csv(path, rows):
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


def _read_csv(path):
    with path.open(newline="", encoding="utf-8") as handle:
        return list(csv.DictReader(handle))
