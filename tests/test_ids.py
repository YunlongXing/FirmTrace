import pytest

from firmtrace.ids import make_vendor_id, stable_id


def test_stable_ids_normalize_case_and_whitespace():
    assert make_vendor_id("Example  Networks") == make_vendor_id(" example networks ")


def test_stable_id_rejects_empty_parts():
    with pytest.raises(ValueError):
        stable_id("ven", [""])


def test_stable_id_rejects_unknown_prefix():
    with pytest.raises(ValueError):
        stable_id("unknown", ["Example"])
