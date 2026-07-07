from firmtrace.timelines.builder import FirmwareTimelineBuilder


def test_builder_tracks_component_lifecycle_events():
    releases = [
        _release("fw_2", "1.1.0", "2020-06-01"),
        _release("fw_1", "1.0.0", "2020-01-01"),
        _release("fw_3", "2.0.0", "2021-01-01"),
    ]
    components = [
        _component("fw_1", "OpenSSL", "component:openssl", "1.0.1u", 0.97),
        _component("fw_1", "Dropbear", "component:dropbear", "2020.80", 0.88),
        _component("fw_2", "OpenSSL", "component:openssl", "1.0.2", 0.98),
        _component("fw_2", "zlib", "component:zlib", "1.2.11", 0.91),
        _component("fw_3", "Dropbear", "component:dropbear", "2020.80", 0.89),
        _component("fw_3", "zlib", "component:zlib", "1.2.11", 0.92),
        _component("fw_3", "BusyBox", "component:busybox", "1.30.0", 0.2),
    ]

    timeline = FirmwareTimelineBuilder().build(
        vendor="ACME",
        product="RouterX",
        model="RX-1",
        release_rows=releases,
        component_rows=components,
        min_confidence=0.5,
    )

    assert [release.record_id for release in timeline.releases] == ["fw_1", "fw_2", "fw_3"]
    assert [release.component_count for release in timeline.releases] == [2, 2, 2]

    lifecycles = {item.canonical_id: item for item in timeline.component_lifecycles}
    openssl = lifecycles["component:openssl"]
    assert openssl.first_seen == "2020-01-01"
    assert openssl.last_seen == "2020-06-01"
    assert openssl.removed_record_id == "fw_3"
    assert openssl.removed_at == "2021-01-01"
    assert openssl.lifetime_days == 152
    assert openssl.versions == ["1.0.1u", "1.0.2"]
    assert [event.event_type for event in openssl.events] == ["introduced", "updated", "removed"]
    assert openssl.events[1].from_version == "1.0.1u"
    assert openssl.events[1].to_version == "1.0.2"

    zlib = lifecycles["component:zlib"]
    assert zlib.first_seen == "2020-06-01"
    assert zlib.last_seen == "2021-01-01"
    assert zlib.removed_record_id is None
    assert [event.event_type for event in zlib.events] == ["introduced"]

    dropbear = lifecycles["component:dropbear"]
    assert dropbear.first_seen == "2020-01-01"
    assert dropbear.last_seen == "2021-01-01"
    assert dropbear.removed_record_id is None
    assert [event.event_type for event in dropbear.events] == ["introduced", "removed", "introduced"]
    assert dropbear.events[1].record_id == "fw_2"
    assert "component:busybox" not in lifecycles


def _release(record_id, firmware_version, release_date):
    return {
        "record_id": record_id,
        "vendor": "ACME",
        "product": "RouterX",
        "model": "RX-1",
        "firmware_version": firmware_version,
        "release_date": release_date,
        "collected_at": "2026-06-01T12:00:00+00:00",
        "download_url": f"https://downloads.example.test/{record_id}.bin",
        "sha256": "a" * 64,
    }


def _component(record_id, name, canonical_id, version, confidence):
    return {
        "normalized_id": f"norm_{record_id}_{canonical_id}",
        "record_id": record_id,
        "raw_name": name,
        "raw_version": version,
        "canonical_component": name,
        "canonical_id": canonical_id,
        "confidence": confidence,
        "rank": 1,
        "firmware_version": "",
        "release_date": None,
    }
