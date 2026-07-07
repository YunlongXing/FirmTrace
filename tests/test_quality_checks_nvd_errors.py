import csv
import importlib.util
from pathlib import Path
import sys


def _load_quality_module():
    script = Path(__file__).resolve().parents[1] / "scripts" / "generate_quality_checks.py"
    spec = importlib.util.spec_from_file_location("generate_quality_checks", script)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def test_nvd_error_tables_read_combined_delta_flat_file_and_emit_retry_table(tmp_path):
    module = _load_quality_module()
    mapping_dir = tmp_path / "mapping"
    output_dir = tmp_path / "quality"
    mapping_dir.mkdir()
    _write_csv(
        mapping_dir / "vulnerability_query_errors.csv",
        [
            {
                "source_run": "baseline",
                "batch_component": "openssl",
                "batch_vendor": "linksys",
                "canonical_component": "OpenSSL",
                "canonical_id": "component:openssl",
                "version": "1.0.1u",
                "purl": "pkg:generic/openssl@1.0.1u",
                "cpe": "cpe:2.3:a:openssl:openssl:1.0.1u:*:*:*:*:*:*:*",
                "row_count": "7",
                "error": "HTTPError:503 Server Error: Service Unavailable",
            },
            {
                "source_run": "synology",
                "batch_component": "curl",
                "batch_vendor": "synology",
                "canonical_component": "curl",
                "canonical_id": "component:curl",
                "version": "7.88.1",
                "purl": "pkg:generic/curl@7.88.1",
                "cpe": "cpe:2.3:a:haxx:curl:7.88.1:*:*:*:*:*:*:*",
                "row_count": "2",
                "error": "ReadTimeout: HTTPSConnectionPool(host='services.nvd.nist.gov')",
            },
        ],
    )

    summary = module.build_nvd_error_tables(mapping_dir, output_dir)

    assert summary["failed_unique_query_rows"] == 2
    assert summary["affected_normalized_component_rows_sum"] == 9
    assert summary["error_class_counts"] == {"NVD_HTTP_503": 1, "NVD_READ_TIMEOUT": 1}
    assert summary["retry_priority_counts"] == {"P1": 2}

    retry_rows = _read_csv(output_dir / "nvd_query_error_retry_table.csv")
    assert [row["recommended_action"] for row in retry_rows] == [
        "retry_nvd_cpe_query_with_longer_delay",
        "retry_nvd_cpe_query_with_longer_delay",
    ]
    by_vendor = _read_csv(output_dir / "nvd_query_errors_by_vendor.csv")
    assert {row["vendor"] for row in by_vendor} == {"LINKSYS", "SYNOLOGY"}
    assert (output_dir / "nvd_query_error_retry_table.tex").exists()


def _write_csv(path, rows):
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


def _read_csv(path):
    with path.open(newline="", encoding="utf-8") as handle:
        return list(csv.DictReader(handle))
