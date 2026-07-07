import json

from scripts.select_dated_metadata_baseline import select_dated_metadata_baseline


def test_select_dated_metadata_baseline_caps_large_vendors_and_preserves_small_vendors(tmp_path):
    manifest = tmp_path / "records.jsonl"
    rows = []
    for index in range(8):
        rows.append(_row("NETGEAR", index))
    for index in range(8):
        rows.append(_row("QNAP", index))
    for index in range(2):
        rows.append(_row("Cudy", index))
    rows.append(_row("PLANET", 0))
    rows.append({**_row("NoDate", 0), "release_date": ""})
    manifest.write_text("\n".join(json.dumps(row) for row in rows) + "\n", encoding="utf-8")

    summary = select_dated_metadata_baseline(
        input_manifest=manifest,
        output_dir=tmp_path / "selected",
        target_dated_count=12,
        min_dated_count=10,
        max_dated_count=12,
        max_per_vendor=5,
    )

    assert summary["input_dated_rows"] == 19
    assert summary["selected_dated_rows"] == 12
    assert summary["selected_vendors"] == 4
    selected = [
        json.loads(line)
        for line in (tmp_path / "selected" / "metadata_records.dated_selected.jsonl").read_text(encoding="utf-8").splitlines()
    ]
    assert {row["vendor"] for row in selected} == {"NETGEAR", "QNAP", "Cudy", "PLANET"}
    assert sum(1 for row in selected if row["vendor"] == "NETGEAR") <= 5
    assert sum(1 for row in selected if row["vendor"] == "QNAP") <= 5


def _row(vendor, index):
    return {
        "record_id": f"{vendor}-{index}",
        "vendor": vendor,
        "product": f"{vendor} Product",
        "model": f"M{index}",
        "firmware_version": f"1.0.{index}",
        "release_date": f"2020-01-{(index % 28) + 1:02d}",
        "download_url": f"https://example.test/{vendor}/{index}.bin",
    }
