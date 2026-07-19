import json

from firmtrace.cli import main
from firmtrace.components.manifest import generate_component_identification_manifest
from firmtrace.components.manifest_runner import run_component_identification_manifest


def test_component_manifest_infers_archive_prefix_and_samples_by_vendor(tmp_path):
    archive_root = tmp_path / "archive" / "metadata_baseline_v2_20260602" / "extracted"
    asus_run = tmp_path / "reports" / "extraction_runs" / "asus_200"
    tplink_run = tmp_path / "reports" / "extraction_runs" / "tp_link_500"
    asus_extraction_root = (
        "/home/dragon/firmtrace_experiments/extracted/"
        "metadata_baseline_v2_20260602/vendor_batches_20260603/asus_200"
    )
    tplink_extraction_root = (
        "/home/dragon/firmtrace_experiments/extracted/"
        "metadata_baseline_v2_20260602/vendor_batches_20260603/tp_link_500"
    )
    _write_run(
        asus_run,
        asus_extraction_root,
        [
            _result_row("asus_1", "ASUS", asus_extraction_root, "FULL"),
            _result_row("asus_2", "ASUS", asus_extraction_root, "FULL"),
            _result_row("asus_3", "ASUS", asus_extraction_root, "PARTIAL"),
        ],
    )
    _write_run(
        tplink_run,
        tplink_extraction_root,
        [
            _result_row("tp_1", "TP-Link", tplink_extraction_root, "FULL"),
            _result_row("tp_2", "TP-Link", tplink_extraction_root, "PARTIAL"),
        ],
    )
    for record_id in ("asus_1", "asus_2", "asus_3"):
        _build_openssl_tree(archive_root / "vendor_batches_20260603" / "asus_200" / record_id)
    for record_id in ("tp_1", "tp_2"):
        _build_busybox_tree(archive_root / "vendor_batches_20260603" / "tp_link_500" / record_id)

    summary = generate_component_identification_manifest(
        run_dirs=[str(asus_run), str(tplink_run)],
        archive_extracted_root=str(archive_root),
        output_dir=str(tmp_path / "component_manifest"),
        full_per_vendor=1,
        partial_per_vendor=1,
        extra_vendors=["ASUS"],
        extra_full_per_vendor=1,
        require_source_exists=True,
    )

    assert summary["selected_rows"] == 5
    assert summary["vendor_counts"] == {"ASUS": 3, "TP-Link": 2}
    rows = _read_jsonl(tmp_path / "component_manifest" / "component_manifest.jsonl")
    assert rows[0]["archive_prefix"] == "vendor_batches_20260603/asus_200"
    assert rows[0]["source_root"].endswith("vendor_batches_20260603/asus_200/asus_1")
    assert all(row["source_exists_at_manifest_time"] for row in rows)


def test_component_manifest_supports_firmtrace_extracted_archive_root(tmp_path):
    archive_root = tmp_path / "archive" / "firmtrace_extracted"
    run_dir = tmp_path / "reports" / "extraction_runs" / "selected_9k" / "asus_0001"
    extraction_root = (
        "/workspace/dragon/firmtrace_extracted/"
        "metadata_20plus_vendor_dated_selected_9k_20260701/cheap_shards/asus_0001"
    )
    _write_run(run_dir, extraction_root, [_result_row("asus_1", "ASUS", extraction_root, "FULL")])
    source_root = (
        archive_root
        / "metadata_20plus_vendor_dated_selected_9k_20260701"
        / "cheap_shards"
        / "asus_0001"
        / "asus_1"
    )
    _build_openssl_tree(source_root)

    summary = generate_component_identification_manifest(
        run_dirs=[str(run_dir)],
        archive_extracted_root=str(archive_root),
        output_dir=str(tmp_path / "component_manifest"),
        require_source_exists=True,
    )

    rows = _read_jsonl(tmp_path / "component_manifest" / "component_manifest.jsonl")
    assert summary["selected_rows"] == 1
    assert summary["selected_with_existing_source"] == 1
    assert rows[0]["archive_prefix"] == "metadata_20plus_vendor_dated_selected_9k_20260701/cheap_shards/asus_0001"
    assert rows[0]["source_root"] == str(source_root)


def test_run_component_identification_manifest_outputs_coverage(tmp_path):
    archive_root = tmp_path / "archive" / "metadata_baseline_v2_20260602" / "extracted"
    run_dir = tmp_path / "reports" / "extraction_runs" / "pilot"
    extraction_root = (
        "/home/dragon/firmtrace_experiments/extracted/"
        "metadata_baseline_v2_20260602/vendor_batches_20260603/pilot"
    )
    _write_run(
        run_dir,
        extraction_root,
        [
            _result_row("asus_1", "ASUS", extraction_root, "FULL"),
            _result_row("tp_1", "TP-Link", extraction_root, "PARTIAL"),
        ],
    )
    _build_openssl_tree(archive_root / "vendor_batches_20260603" / "pilot" / "asus_1")
    _build_busybox_tree(archive_root / "vendor_batches_20260603" / "pilot" / "tp_1")
    manifest_summary = generate_component_identification_manifest(
        run_dirs=[str(run_dir)],
        archive_extracted_root=str(archive_root),
        output_dir=str(tmp_path / "component_manifest"),
        require_source_exists=True,
    )

    summary = run_component_identification_manifest(
        manifest_path=manifest_summary["outputs"]["manifest_jsonl"],
        output_dir=str(tmp_path / "component_run"),
        min_confidence=0.3,
    )

    assert summary["selected_manifest_rows"] == 2
    assert summary["firmware_with_components"] == 2
    assert summary["missing_source"] == 0
    assert summary["total_identifications"] >= 2
    top_components = (tmp_path / "component_run" / "component_top_components.csv").read_text(encoding="utf-8")
    assert "OpenSSL" in top_components
    assert "BusyBox" in top_components


def test_cli_component_manifest_and_runner(tmp_path, capsys):
    archive_root = tmp_path / "archive" / "metadata_baseline_v2_20260602" / "extracted"
    run_dir = tmp_path / "reports" / "extraction_runs" / "pilot"
    extraction_root = (
        "/home/dragon/firmtrace_experiments/extracted/"
        "metadata_baseline_v2_20260602/vendor_batches_20260603/pilot"
    )
    _write_run(run_dir, extraction_root, [_result_row("asus_1", "ASUS", extraction_root, "FULL")])
    _build_openssl_tree(archive_root / "vendor_batches_20260603" / "pilot" / "asus_1")

    assert (
        main(
            [
                "component-input-manifest",
                "--run-dir",
                str(run_dir),
                "--archive-extracted-root",
                str(archive_root),
                "--output-dir",
                str(tmp_path / "manifest"),
                "--full-per-vendor",
                "1",
                "--require-source-exists",
            ]
        )
        == 0
    )
    manifest_outputs = json.loads(capsys.readouterr().out)
    assert manifest_outputs["manifest_jsonl"].endswith("component_manifest.jsonl")

    assert (
        main(
            [
                "identify-components-manifest",
                "--manifest",
                manifest_outputs["manifest_jsonl"],
                "--output-dir",
                str(tmp_path / "run"),
                "--min-confidence",
                "0.3",
            ]
        )
        == 0
    )
    run_outputs = json.loads(capsys.readouterr().out)
    identifications = (tmp_path / "run" / "component_identifications.jsonl").read_text(encoding="utf-8")
    assert run_outputs["summary_json"].endswith("component_run_summary.json")
    assert "OpenSSL" in identifications


def _write_run(run_dir, extraction_root, rows):
    run_dir.mkdir(parents=True)
    (run_dir / "scheduled_extraction_summary.json").write_text(
        json.dumps({"extraction_root": extraction_root}, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    (run_dir / "scheduled_best_results.jsonl").write_text(
        "\n".join(json.dumps(row, sort_keys=True) for row in rows) + "\n",
        encoding="utf-8",
    )


def _result_row(record_id, vendor, extraction_root, status):
    return {
        "record_id": record_id,
        "extraction_id": f"ex_{record_id}",
        "job_id": f"job_{record_id}",
        "vendor": vendor,
        "product": "Router",
        "model": record_id,
        "firmware_version": "1.0.0",
        "release_date": "2024-01-01",
        "download_url": f"https://downloads.example.test/{record_id}.bin",
        "firmware_path": f"/firmware/{record_id}.bin",
        "firmware_sha256": "",
        "output_dir": f"{extraction_root}/{record_id}",
        "extraction_status": status,
        "failure_reason": "" if status != "FAILED" else "fixture",
        "filesystem_type": "SquashFS",
        "number_of_files": 3,
        "extracted_size": 1024,
    }


def _build_openssl_tree(root):
    status = root / "usr/lib/opkg/status"
    status.parent.mkdir(parents=True)
    status.write_text("Package: openssl\nVersion: 1.0.1u-r0\n", encoding="utf-8")
    libssl = root / "usr/lib/libssl.so"
    libssl.write_bytes(b"\x00OpenSSL 1.0.1u\x00SSL_library_init\x00")


def _build_busybox_tree(root):
    status = root / "usr/lib/opkg/status"
    status.parent.mkdir(parents=True)
    status.write_text("Package: busybox\nVersion: 1.36.1\n", encoding="utf-8")
    busybox = root / "bin/busybox"
    busybox.parent.mkdir(parents=True)
    busybox.write_bytes(b"\x00BusyBox v1.36.1\x00")


def _read_jsonl(path):
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
