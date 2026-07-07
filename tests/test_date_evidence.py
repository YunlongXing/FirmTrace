import csv
import json
import zipfile

from firmtrace.cli import main
from firmtrace.evaluation.date_evidence import (
    compare_patch_delay_sensitivity,
    triage_netgear_missing_release_dates,
    validate_netgear_zip_release_note_dates,
)


def test_netgear_zip_date_validation_compares_against_independent_dates(tmp_path):
    zip_path = tmp_path / "r7000.zip"
    with zipfile.ZipFile(zip_path, "w") as archive:
        info = zipfile.ZipInfo("R7000_Release_Notes.html")
        info.date_time = (2024, 4, 13, 8, 0, 0)
        archive.writestr(info, "<html>Release notes</html>")

    self_zip_path = tmp_path / "self.zip"
    with zipfile.ZipFile(self_zip_path, "w") as archive:
        info = zipfile.ZipInfo("WAX_Release_Notes.txt")
        info.date_time = (2023, 1, 1, 8, 0, 0)
        archive.writestr(info, "Release notes")

    manifest = tmp_path / "manifest.jsonl"
    _write_jsonl(
        manifest,
        [
            {
                "record_id": "known",
                "vendor": "NETGEAR",
                "model": "R7000",
                "firmware_version": "1.0.11.100",
                "release_date": "2024-04-12",
                "date_source": "netgear_product_detail_api_release_date",
                "firmware_path": str(zip_path),
            },
            {
                "record_id": "self",
                "vendor": "NETGEAR",
                "model": "WAX",
                "release_date": "2023-01-01",
                "date_source": "netgear_zip_release_note_mtime",
                "firmware_path": str(self_zip_path),
            },
        ],
    )

    summary = validate_netgear_zip_release_note_dates(
        manifest=str(manifest),
        output_dir=str(tmp_path / "out"),
        as_of_date="2026-06-10",
    )

    assert summary["netgear_known_date_rows"] == 2
    assert summary["skipped_self_evidence_rows"] == 1
    assert summary["evaluated_rows"] == 1
    assert summary["bucket_counts"] == {"within_1_day": 1}
    rows = _read_csv(tmp_path / "out" / "netgear_zip_date_validation.csv")
    assert rows[0]["record_id"] == "known"
    assert rows[0]["zip_release_date"] == "2024-04-13"
    assert rows[0]["abs_delta_days"] == "1"
    by_source = _read_csv(tmp_path / "out" / "netgear_zip_date_validation_by_source.csv")
    assert by_source[0]["date_source"] == "netgear_product_detail_api_release_date"
    assert by_source[0]["within_1_day"] == "1"


def test_netgear_missing_date_triage_classifies_remaining_rows(tmp_path):
    backfill = tmp_path / "backfill.jsonl"
    _write_jsonl(
        backfill,
        [
            {
                "record_id": "mibs",
                "vendor": "NETGEAR",
                "model": "XS728T",
                "download_url": "https://downloads.netgear.com/XS728T-MIB-V6.5.0.25.zip",
                "backfilled_release_date": "",
                "candidate_count": 0,
                "candidates_json": "[]",
            },
            {
                "record_id": "last-updated",
                "vendor": "NETGEAR",
                "model": "RAX",
                "download_url": "https://downloads.netgear.com/RAX.zip",
                "backfilled_release_date": "",
                "candidate_count": 1,
                "candidates_json": json.dumps(
                    [
                        {
                            "release_date": "2025-07-07",
                            "source": "netgear_kb_last_updated",
                            "confidence": 0.45,
                        }
                    ]
                ),
            },
        ],
    )

    summary = triage_netgear_missing_release_dates(
        backfill_rows=str(backfill),
        output_dir=str(tmp_path / "out"),
    )

    assert summary["selected_missing_rows"] == 2
    assert summary["category_counts"]["non_firmware_auxiliary_package"] == 1
    assert summary["category_counts"]["low_confidence_only"] == 1
    by_id = {row["record_id"]: row for row in _read_csv(tmp_path / "out" / "netgear_missing_date_triage.csv")}
    assert by_id["mibs"]["triage_category"] == "non_firmware_auxiliary_package"
    assert by_id["last-updated"]["best_candidate_source"] == "netgear_kb_last_updated"


def test_patch_delay_sensitivity_compares_rq4_variants(tmp_path):
    base = tmp_path / "base.csv"
    variant = tmp_path / "variant.csv"
    _write_csv(
        base,
        [
            {
                "vendor": "NETGEAR",
                "patched_vulnerability_count": 10,
                "unknown_vulnerability_count": 2,
                "unpatched_vulnerability_count": 4,
                "median_patch_delay_days": 5,
                "mean_patch_delay_days": 7,
                "max_patch_delay_days": 30,
                "published_delay_observation_count": 10,
                "median_published_patch_delay_days": 12,
                "mean_published_patch_delay_days": 13,
                "max_published_patch_delay_days": 100,
                "product_count": 3,
                "vulnerability_count": 20,
            }
        ],
    )
    _write_csv(
        variant,
        [
            {
                "vendor": "NETGEAR",
                "patched_vulnerability_count": 12,
                "unknown_vulnerability_count": 0,
                "unpatched_vulnerability_count": 4,
                "median_patch_delay_days": 6,
                "mean_patch_delay_days": 8,
                "max_patch_delay_days": 30,
                "published_delay_observation_count": 12,
                "median_published_patch_delay_days": 15,
                "mean_published_patch_delay_days": 14,
                "max_published_patch_delay_days": 100,
                "product_count": 3,
                "vulnerability_count": 20,
            }
        ],
    )

    summary = compare_patch_delay_sensitivity(
        variants=[("conservative", str(base)), ("netgear_zip", str(variant))],
        output_dir=str(tmp_path / "out"),
    )

    assert summary["changed_vendor_counts"] == {"netgear_zip": 1}
    rows = _read_csv(tmp_path / "out" / "patch_delay_sensitivity.csv")
    assert rows[0]["vendor"] == "NETGEAR"
    assert rows[0]["delta_patched_vulnerability_count"] == "2"
    assert rows[0]["delta_median_published_patch_delay_days"] == "3"


def test_date_evidence_cli(tmp_path, capsys):
    base = tmp_path / "base.csv"
    variant = tmp_path / "variant.csv"
    rows = [
        {
            "vendor": "ACME",
            "patched_vulnerability_count": 1,
            "unknown_vulnerability_count": 0,
            "unpatched_vulnerability_count": 0,
            "median_patch_delay_days": 1,
            "mean_patch_delay_days": 1,
            "max_patch_delay_days": 1,
            "published_delay_observation_count": 1,
            "median_published_patch_delay_days": 1,
            "mean_published_patch_delay_days": 1,
            "max_published_patch_delay_days": 1,
            "product_count": 1,
            "vulnerability_count": 1,
        }
    ]
    _write_csv(base, rows)
    _write_csv(variant, rows)

    assert (
        main(
            [
                "patch-delay-sensitivity",
                "--variant",
                "base",
                str(base),
                "--variant",
                "same",
                str(variant),
                "--output-dir",
                str(tmp_path / "out"),
            ]
        )
        == 0
    )
    outputs = json.loads(capsys.readouterr().out)
    assert outputs["summary_json"].endswith("patch_delay_sensitivity_summary.json")


def _write_jsonl(path, rows):
    path.write_text("\n".join(json.dumps(row, sort_keys=True) for row in rows) + "\n", encoding="utf-8")


def _write_csv(path, rows):
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


def _read_csv(path):
    with path.open("r", newline="", encoding="utf-8") as handle:
        return list(csv.DictReader(handle))
