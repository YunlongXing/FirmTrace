import importlib.util
from pathlib import Path


def _load_module():
    script = Path(__file__).resolve().parents[1] / "scripts" / "generate_quality_checks.py"
    spec = importlib.util.spec_from_file_location("generate_quality_checks", script)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


def test_survival_outlier_diagnosis_uses_current_maximum_without_legacy_case():
    module = _load_module()

    diagnosis = module.survival_outlier_diagnosis(
        outliers=[
            {
                "vendor": "ASUS",
                "model": "dsl-ac68u",
                "canonical_component": "Linux kernel",
                "vulnerability_id": "CVE-1999-0656",
            }
        ],
        audit_rows=[],
        flagged_count=0,
        max_before=4926,
        max_after=4926,
        threshold_days=3650,
    )

    assert "4926 days" in diagnosis
    assert "no threshold outliers were flagged" in diagnosis
    assert "9309" not in diagnosis
    assert "GS724TPP" not in diagnosis


def test_survival_outlier_diagnosis_reports_filtered_maximum():
    module = _load_module()

    diagnosis = module.survival_outlier_diagnosis(
        outliers=[{"vendor": "NETGEAR"}],
        audit_rows=[{"recommendation": "exclude_or_recompute_without_first_date"}],
        flagged_count=1,
        max_before=9309,
        max_after=4926,
        threshold_days=3650,
    )

    assert "maximum survival before audit is 9309 days" in diagnosis
    assert "1 threshold outlier rows" in diagnosis
    assert "maximum survival is 4926 days" in diagnosis
