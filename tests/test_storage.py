from firmtrace.collection.records import CollectionBatch, CollectionSource, FirmwareRecord
from firmtrace.storage import FirmwareRepository


def make_record(url, sha256="a" * 64, version="1.0.0"):
    return FirmwareRecord(
        vendor="NETGEAR",
        product="Nighthawk R7000",
        model="R7000",
        firmware_version=version,
        release_date="2024-01-01",
        download_url=url,
        sha256=sha256,
        file_size=1024,
        collected_at="2026-06-01T12:00:00+00:00",
        source_url="https://www.netgear.com/support/download/",
        plugin_name="netgear",
    )


def make_source():
    return CollectionSource(
        plugin_name="netgear",
        vendor="NETGEAR",
        source_url="https://www.netgear.com/support/download/",
        retrieved_at="2026-06-01T12:00:00+00:00",
        http_status=200,
        content_type="text/html",
        content_sha256="b" * 64,
        raw_excerpt="<html></html>",
    )


def test_repository_inserts_records_and_detects_hash_duplicates(tmp_path):
    repository = FirmwareRepository(str(tmp_path / "firmtrace.sqlite"))
    repository.init_schema()
    run_id = repository.start_run("netgear", "NETGEAR")
    batch = CollectionBatch(
        records=[
            make_record("https://downloads.example.test/r7000-1.zip"),
            make_record("https://mirror.example.test/r7000-1.zip"),
        ],
        sources=[make_source()],
    )

    stats = repository.ingest_batch(run_id, batch)
    repository.finish_run(run_id, "success", stats)

    assert stats.records_seen == 2
    assert stats.records_inserted == 2
    assert stats.duplicates_detected == 1

    rows = repository.list_records(limit=10)
    assert len(rows) == 2
    duplicate_rows = [row for row in rows if row["duplicate_of_record_id"]]
    assert len(duplicate_rows) == 1
    assert repository.stats()["duplicates"] == 1


def test_repository_deduplicates_sources_within_one_run(tmp_path):
    repository = FirmwareRepository(str(tmp_path / "firmtrace.sqlite"))
    repository.init_schema()
    run_id = repository.start_run("netgear", "NETGEAR")
    source = make_source()
    batch = CollectionBatch(
        records=[make_record("https://downloads.example.test/r7000-1.zip")],
        sources=[source, source],
    )

    stats = repository.ingest_batch(run_id, batch)
    repository.finish_run(run_id, "success", stats)

    assert stats.records_seen == 1
    assert stats.records_inserted == 1
    assert repository.stats()["sources"] == 1


def test_repository_updates_existing_download_url(tmp_path):
    repository = FirmwareRepository(str(tmp_path / "firmtrace.sqlite"))
    repository.init_schema()

    first = make_record("https://downloads.example.test/r7000-1.zip", file_sha := "a" * 64)
    second = FirmwareRecord(
        vendor=first.vendor,
        product=first.product,
        model=first.model,
        firmware_version="1.0.1",
        download_url=first.download_url,
        sha256=file_sha,
        file_size=2048,
        collected_at="2026-06-01T13:00:00+00:00",
        source_url=first.source_url,
        plugin_name=first.plugin_name,
    )

    stats = repository.ingest_records("netgear", "NETGEAR", [first])
    assert stats.records_inserted == 1
    stats = repository.ingest_records("netgear", "NETGEAR", [second])
    assert stats.records_updated == 1

    rows = repository.list_records(limit=10)
    assert len(rows) == 1
    assert rows[0]["firmware_version"] == "1.0.1"
    assert rows[0]["file_size"] == 2048
