import csv
import importlib.util
import json
from pathlib import Path
import sys


def _load_rq5_module():
    script = Path(__file__).resolve().parents[1] / "scripts" / "generate_userspace_rq5.py"
    spec = importlib.util.spec_from_file_location("generate_userspace_rq5", script)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def test_generate_userspace_rq5_excludes_linux_kernel_and_reranks(tmp_path):
    module = _load_rq5_module()
    component_reuse = tmp_path / "component_reuse_summary.csv"
    _write_csv(
        component_reuse,
        [
            _row("Linux kernel", "component:linux_kernel", 9, 100, 0, ["6.1"]),
            _row("OpenSSL", "component:openssl", 10, 90, 238, ["1.0.1u", "3.0.14"]),
            _row("zlib", "component:zlib", 10, 50, 11, ["1.2.11"]),
        ],
    )

    summary = module.generate_userspace_rq5(
        component_reuse_csv=component_reuse,
        output_dir=tmp_path / "rq5",
        top_n=2,
    )

    assert summary["input_rows"] == 3
    assert summary["excluded_rows"] == 1
    rows = _read_csv(tmp_path / "rq5" / "csv" / "rq5_dominant_components_userspace.csv")
    assert [row["canonical_component"] for row in rows] == ["OpenSSL", "zlib"]
    assert rows[0]["dominance_rank"] == "1"
    assert rows[0]["versions"] == "1.0.1u; 3.0.14"
    assert (tmp_path / "rq5" / "latex" / "rq5_dominant_components_userspace.tex").exists()
    assert "<svg" in (tmp_path / "rq5" / "figures" / "rq5_dominant_components_userspace.svg").read_text(encoding="utf-8")


def _row(component, canonical_id, vendors, firmware, cves, versions):
    return {
        "canonical_component": component,
        "canonical_id": canonical_id,
        "vendor_count": vendors,
        "product_count": firmware // 2,
        "firmware_count": firmware,
        "version_count": len(versions),
        "vulnerability_count": cves,
        "versions": json.dumps(versions),
        "vulnerabilities": "[]",
    }


def _write_csv(path, rows):
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


def _read_csv(path):
    with path.open(newline="", encoding="utf-8") as handle:
        return list(csv.DictReader(handle))
