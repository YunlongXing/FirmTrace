"""Audit AVM product families and longitudinal release diversity."""

from __future__ import annotations

import argparse
from collections import Counter, defaultdict
import csv
import json
from pathlib import Path
from urllib.parse import urlsplit


PATH_FAMILIES = {
    "fritzbox": "FRITZ!Box",
    "fritzwlan": "FRITZ!Repeater",
    "fritzpowerline": "FRITZ!Powerline",
}


def expected_family(url: str) -> str | None:
    parts = [part for part in urlsplit(url).path.split("/") if part]
    return PATH_FAMILIES.get(parts[0]) if parts else None


def audit(manifest: Path, output_dir: Path) -> dict:
    rows = [json.loads(line) for line in manifest.read_text(encoding="utf-8").splitlines()]
    avm = [row for row in rows if row.get("vendor") == "AVM"]
    results = []
    for row in avm:
        expected = expected_family(str(row.get("download_url") or ""))
        product = str(row.get("product") or "")
        model = str(row.get("model") or "")
        results.append({
            "record_id": row.get("record_id") or "",
            "download_url": row.get("download_url") or "",
            "product": product, "model": model,
            "firmware_version": row.get("firmware_version") or "",
            "actual_sha256": row.get("actual_sha256") or "",
            "release_date": row.get("release_date") or "",
            "date_source": row.get("date_source") or "",
            "expected_family_from_path": expected or "",
            "product_family_mismatch": bool(expected and expected != product),
            "model_family_mismatch": bool(expected and not model.startswith(expected)),
        })
    dated = [row for row in results if row["date_source"] == "avm_official_release_note"]
    model_versions: dict[str, set[str]] = defaultdict(set)
    for row in dated:
        model_versions[row["model"]].add(row["firmware_version"])
    unique_binaries = {row["actual_sha256"] for row in dated if row["actual_sha256"]}
    summary = {
        "all_avm_records": len(avm),
        "all_family_mismatch": sum(row["product_family_mismatch"] for row in results),
        "all_model_family_mismatch": sum(row["model_family_mismatch"] for row in results),
        "dated_records": len(dated),
        "dated_unique_model_versions": len({(row["model"], row["firmware_version"]) for row in dated}),
        "dated_unique_binaries": len(unique_binaries),
        "dated_models": len(model_versions),
        "dated_models_with_multiple_versions": sum(len(versions) > 1 for versions in model_versions.values()),
        "dated_family_mismatch": sum(row["product_family_mismatch"] for row in dated),
        "dated_model_family_mismatch": sum(row["model_family_mismatch"] for row in dated),
        "path_family_counts": dict(Counter(row["expected_family_from_path"] or "UNKNOWN" for row in results)),
    }
    output_dir.mkdir(parents=True, exist_ok=True)
    with (output_dir / "avm_product_key_audit.csv").open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(results[0]) if results else ["record_id"])
        writer.writeheader()
        writer.writerows(results)
    (output_dir / "summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    return summary


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(audit(args.manifest, args.output_dir), indent=2))


if __name__ == "__main__":
    main()
