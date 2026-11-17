import json

from scripts.audit_avm_product_keys import audit, expected_family


def test_expected_family_uses_download_path():
    assert expected_family("https://download.avm.de/fritzwlan/a/image") == "FRITZ!Repeater"
    assert expected_family("https://download.avm.de/archive/a/image") is None


def test_audit_counts_distinct_versions_not_regional_mirrors(tmp_path):
    manifest = tmp_path / "manifest.jsonl"
    rows = [
        {"vendor": "AVM", "record_id": "a", "product": "FRITZ!Box",
         "model": "FRITZ!Box 1750E", "firmware_version": "07.32",
         "download_url": "https://download.avm.de/fritzwlan/a/one.image",
         "date_source": "avm_official_release_note", "release_date": "2024-03-19",
         "actual_sha256": "abc"},
        {"vendor": "AVM", "record_id": "b", "product": "FRITZ!Box",
         "model": "FRITZ!Box 1750E", "firmware_version": "07.32",
         "download_url": "https://download.avm.de/fritzwlan/b/one.image",
         "date_source": "avm_official_release_note", "release_date": "2024-03-19",
         "actual_sha256": "abc"},
    ]
    manifest.write_text("".join(json.dumps(row) + "\n" for row in rows))
    summary = audit(manifest, tmp_path / "out")
    assert summary["dated_records"] == 2
    assert summary["dated_unique_model_versions"] == 1
    assert summary["dated_unique_binaries"] == 1
    assert summary["dated_models_with_multiple_versions"] == 0
    assert summary["dated_family_mismatch"] == 2
