import json

from firmtrace.cli import main
from firmtrace.collection.records import FirmwareRecord
from firmtrace.normalization.records import NormalizedComponent
from firmtrace.storage import FirmwareRepository
from firmtrace.timelines.api import TimelineAPI


def test_repository_builds_and_stores_firmware_timelines(tmp_path):
    db = tmp_path / "firmtrace.sqlite"
    repository = FirmwareRepository(str(db))
    repository.init_schema()
    records = _seed_product(repository)

    timeline_id, timeline = TimelineAPI(repository).build_product_timeline(
        vendor="ACME",
        product="RouterX",
        model="RX-1",
        min_confidence=0.5,
    )

    assert timeline_id
    assert timeline.release_count == 3
    assert repository.stats()["firmware_timelines"] == 1

    stored = repository.get_firmware_timeline(timeline_id)
    assert stored["release_count"] == 3
    assert stored["component_count"] == 2
    assert [release["record_id"] for release in stored["releases"]] == [record.record_id for record in records]

    lifecycles = repository.list_component_lifecycles(timeline_id, canonical_id="component:openssl")
    assert len(lifecycles) == 1
    assert lifecycles[0]["versions"] == ["1.0.1u", "1.0.2"]
    assert lifecycles[0]["removed_record_id"] == records[2].record_id

    events = repository.list_component_timeline_events(timeline_id, event_type="updated")
    assert len(events) == 1
    assert events[0]["canonical_id"] == "component:openssl"
    assert events[0]["from_version"] == "1.0.1u"
    assert events[0]["to_version"] == "1.0.2"


def test_cli_builds_lists_shows_and_visualizes_timelines(tmp_path, capsys):
    db = tmp_path / "firmtrace.sqlite"
    repository = FirmwareRepository(str(db))
    repository.init_schema()
    _seed_product(repository)

    assert (
        main(
            [
                "--db",
                str(db),
                "build-timeline",
                "--vendor",
                "ACME",
                "--product",
                "RouterX",
                "--model",
                "RX-1",
                "--min-confidence",
                "0.5",
            ]
        )
        == 0
    )
    built = json.loads(capsys.readouterr().out)
    timeline_id = built["timeline_id"]
    assert built["release_count"] == 3
    assert built["component_count"] == 2

    assert main(["--db", str(db), "timeline-list", "--vendor", "ACME"]) == 0
    listed = json.loads(capsys.readouterr().out)
    assert listed["timeline_id"] == timeline_id

    assert main(["--db", str(db), "timeline-show", timeline_id]) == 0
    shown = json.loads(capsys.readouterr().out)
    assert shown["releases"][0]["firmware_version"] == "1.0.0"

    assert main(["--db", str(db), "timeline-components", timeline_id, "--canonical-id", "component:zlib"]) == 0
    component = json.loads(capsys.readouterr().out)
    assert component["canonical_component"] == "zlib"

    assert main(["--db", str(db), "timeline-events", timeline_id, "--event-type", "removed"]) == 0
    removed = json.loads(capsys.readouterr().out)
    assert removed["event_type"] == "removed"

    output = tmp_path / "timeline.html"
    assert main(["--db", str(db), "timeline-visualize", timeline_id, "--output", str(output)]) == 0
    assert str(output) in capsys.readouterr().out
    html = output.read_text(encoding="utf-8")
    assert "<svg" in html
    assert "OpenSSL" in html
    assert "RouterX" in html


def _seed_product(repository):
    records = [
        _firmware("1.0.0", "2020-01-01", "a"),
        _firmware("1.1.0", "2020-06-01", "b"),
        _firmware("2.0.0", "2021-01-01", "c"),
    ]
    repository.ingest_records("fixture", "ACME", records)
    repository.store_normalized_components(
        [
            _normalized(records[0].record_id, "OpenSSL", "component:openssl", "1.0.1u", 0.97),
            _normalized(records[1].record_id, "OpenSSL", "component:openssl", "1.0.2", 0.98),
            _normalized(records[1].record_id, "zlib", "component:zlib", "1.2.11", 0.91),
            _normalized(records[2].record_id, "zlib", "component:zlib", "1.2.11", 0.92),
            _normalized(records[2].record_id, "BusyBox", "component:busybox", "1.30.0", 0.2),
        ]
    )
    return records


def _firmware(version, release_date, digest_prefix):
    return FirmwareRecord(
        vendor="ACME",
        product="RouterX",
        model="RX-1",
        firmware_version=version,
        release_date=release_date,
        download_url=f"https://downloads.example.test/routerx-{version}.bin",
        sha256=digest_prefix * 64,
        file_size=1024,
        collected_at="2026-06-01T12:00:00+00:00",
        source_url="https://downloads.example.test/routerx/",
        plugin_name="fixture",
    )


def _normalized(record_id, name, canonical_id, version, confidence):
    return NormalizedComponent(
        raw_name=name,
        raw_version=version,
        canonical_component=name,
        canonical_id=canonical_id,
        purl=f"pkg:generic/{name.casefold()}@{version}",
        cpe=None,
        aliases=[name],
        confidence=confidence,
        rank=1,
        match_type="exact_alias",
        match_score=1.0,
        record_id=record_id,
        normalized_at="2026-06-01T12:00:00+00:00",
    )
