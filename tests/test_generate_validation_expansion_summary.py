import csv
import importlib.util
import json
from pathlib import Path
import sys


def _load_module():
    script = Path(__file__).resolve().parents[1] / "scripts" / "generate_validation_expansion_summary.py"
    spec = importlib.util.spec_from_file_location("generate_validation_expansion_summary", script)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def test_validation_expansion_summary_computes_pair_metrics(tmp_path):
    module = _load_module()
    component_metrics = _json(
        tmp_path / "component.json",
        {
            "evaluated_samples": 4,
            "accepted_samples": 3,
            "rejected_samples": 1,
            "uncertain_samples": 0,
            "component_identification_precision": 0.75,
        },
    )
    norm_summary = _json(
        tmp_path / "norm_summary.json",
        {"annotation_rows": 2, "accepted_rows": 2, "decision_counts": {"accept_normalization": 2}},
    )
    vuln_summary = _json(
        tmp_path / "vuln_summary.json",
        {"annotation_rows": 2, "decision_counts": {"accept_mapping": 1, "reject_mapping": 1, "uncertain": 0}},
    )
    norm_gold = _csv(tmp_path / "norm_gold.csv", [{"sample_id": "a", "canonical_id": "x"}, {"sample_id": "b", "canonical_id": "y"}])
    norm_pred = _csv(tmp_path / "norm_pred.csv", [{"sample_id": "a", "canonical_id": "x"}, {"sample_id": "b", "canonical_id": "z"}])
    vuln_gold = _csv(tmp_path / "vuln_gold.csv", [{"sample_id": "a", "vulnerability_id": "CVE-1"}])
    vuln_pred = _csv(tmp_path / "vuln_pred.csv", [{"sample_id": "a", "vulnerability_id": "CVE-1"}])
    reasons = _csv(tmp_path / "reasons.csv", [{"stage": "phase5", "error_category": "range", "rows": "1"}])

    summary = module.generate_validation_expansion_summary(
        output_dir=tmp_path / "out",
        name="test_validation",
        component_metrics=component_metrics,
        normalization_summary=norm_summary,
        normalization_gold=norm_gold,
        normalization_predictions=norm_pred,
        vulnerability_summary=vuln_summary,
        vulnerability_gold=vuln_gold,
        vulnerability_predictions=vuln_pred,
        error_reason_counts=reasons,
    )

    assert summary["metrics"]["component_identification_precision"] == 0.75
    assert summary["metrics"]["normalization_precision"] == 0.5
    assert summary["metrics"]["vulnerability_mapping_precision"] == 1.0
    rows = _read_csv(tmp_path / "out" / "validation_expansion_summary.csv")
    assert rows[0]["stage"] == "Phase 3 component identification"


def test_validation_expansion_summary_reads_batch_vulnerability_metrics(tmp_path):
    module = _load_module()
    component_metrics = _json(
        tmp_path / "component.json",
        {
            "evaluated_samples": 1,
            "accepted_samples": 1,
            "rejected_samples": 0,
            "uncertain_samples": 0,
            "component_identification_precision": 1.0,
        },
    )
    norm_summary = _json(
        tmp_path / "norm_summary.json",
        {"annotation_rows": 1, "accepted_rows": 1, "decision_counts": {"accept_normalization": 1}},
    )
    vuln_summary = _json(
        tmp_path / "vuln_summary.json",
        {
            "annotation_rows": 300,
            "metrics": {
                "accepted_samples": 244,
                "rejected_samples": 3,
                "uncertain_samples": 53,
            },
        },
    )
    norm_gold = _csv(tmp_path / "norm_gold.csv", [{"sample_id": "a", "canonical_id": "x"}])
    norm_pred = _csv(tmp_path / "norm_pred.csv", [{"sample_id": "a", "canonical_id": "x"}])
    vuln_gold = _csv(tmp_path / "vuln_gold.csv", [{"sample_id": "a", "vulnerability_id": "CVE-1"}])
    vuln_pred = _csv(tmp_path / "vuln_pred.csv", [{"sample_id": "a", "vulnerability_id": "CVE-1"}])
    reasons = _csv(tmp_path / "reasons.csv", [{"stage": "phase5", "error_category": "range", "rows": "1"}])

    summary = module.generate_validation_expansion_summary(
        output_dir=tmp_path / "out",
        name="test_validation",
        component_metrics=component_metrics,
        normalization_summary=norm_summary,
        normalization_gold=norm_gold,
        normalization_predictions=norm_pred,
        vulnerability_summary=vuln_summary,
        vulnerability_gold=vuln_gold,
        vulnerability_predictions=vuln_pred,
        error_reason_counts=reasons,
    )

    rows = _read_csv(tmp_path / "out" / "validation_expansion_summary.csv")
    assert rows[2]["accepted"] == "244"
    assert rows[2]["rejected"] == "3"
    assert rows[2]["uncertain"] == "53"
    assert summary["metrics"]["vulnerability_uncertain_rows"] == 53


def _json(path, payload):
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


def _csv(path, rows):
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
    return path


def _read_csv(path):
    with path.open(newline="", encoding="utf-8") as handle:
        return list(csv.DictReader(handle))
