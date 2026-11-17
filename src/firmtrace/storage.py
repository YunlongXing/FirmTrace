"""SQLite storage and repository logic for firmware collection metadata."""

from __future__ import annotations

from dataclasses import dataclass
import json
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional
from uuid import uuid4

from sqlalchemy import (
    JSON,
    Column,
    distinct,
    Float,
    ForeignKey,
    func,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
    create_engine,
    select,
)
from sqlalchemy.engine import Engine
from sqlalchemy.orm import declarative_base, relationship, sessionmaker

from firmtrace.collection.records import CollectionBatch, CollectionSource, FirmwareRecord, utc_now_iso
from firmtrace.components.records import ComponentIdentification
from firmtrace.extraction.records import ExtractionResult
from firmtrace.extraction.stats import success_rate
from firmtrace.normalization.records import NormalizedComponent
from firmtrace.timelines.records import FirmwareTimeline
from firmtrace.vulnerabilities.records import VulnerabilityMapping, normalize_mapping_status

Base = declarative_base()


class CollectionRunORM(Base):
    __tablename__ = "collection_runs"

    run_id = Column(String, primary_key=True)
    plugin_name = Column(String, nullable=False, index=True)
    vendor = Column(String, nullable=False, index=True)
    started_at = Column(String, nullable=False)
    finished_at = Column(String)
    status = Column(String, nullable=False, default="running")
    records_seen = Column(Integer, nullable=False, default=0)
    records_inserted = Column(Integer, nullable=False, default=0)
    records_updated = Column(Integer, nullable=False, default=0)
    duplicates_detected = Column(Integer, nullable=False, default=0)
    errors = Column(JSON, nullable=False, default=list)

    sources = relationship("CollectionSourceORM", back_populates="run")


class CollectionSourceORM(Base):
    __tablename__ = "collection_sources"

    source_id = Column(String, primary_key=True)
    run_id = Column(String, ForeignKey("collection_runs.run_id"), nullable=False, index=True)
    plugin_name = Column(String, nullable=False, index=True)
    vendor = Column(String, nullable=False, index=True)
    source_url = Column(Text, nullable=False)
    retrieved_at = Column(String, nullable=False)
    http_status = Column(Integer)
    content_type = Column(String)
    content_sha256 = Column(String(64), index=True)
    raw_excerpt = Column(Text)
    metadata_json = Column("metadata", JSON, nullable=False, default=dict)

    run = relationship("CollectionRunORM", back_populates="sources")

    __table_args__ = (
        UniqueConstraint("run_id", "source_url", name="uq_collection_sources_run_url"),
    )


class FirmwareRecordORM(Base):
    __tablename__ = "firmware_records"

    record_id = Column(String, primary_key=True)
    vendor = Column(String, nullable=False, index=True)
    product = Column(String, nullable=False, index=True)
    model = Column(String, nullable=False, index=True)
    firmware_version = Column(String, nullable=False, index=True)
    release_date = Column(String, index=True)
    download_url = Column(Text, nullable=False, unique=True)
    sha256 = Column(String(64), index=True)
    file_size = Column(Integer)
    collected_at = Column(String, nullable=False, index=True)
    source_type = Column(String, nullable=False, default="vendor_page")
    source_url = Column(Text)
    source_id = Column(String, ForeignKey("collection_sources.source_id"), index=True)
    plugin_name = Column(String, index=True)
    duplicate_of_record_id = Column(String, ForeignKey("firmware_records.record_id"), index=True)
    provenance = Column(JSON, nullable=False, default=dict)
    raw_metadata = Column(JSON, nullable=False, default=dict)

    source = relationship("CollectionSourceORM")

    __table_args__ = (
        Index("ix_firmware_vendor_product_model", "vendor", "product", "model"),
        Index("ix_firmware_vendor_release_date", "vendor", "release_date"),
    )


class FirmwareDuplicateORM(Base):
    __tablename__ = "firmware_duplicates"

    duplicate_id = Column(String, primary_key=True)
    canonical_record_id = Column(
        String,
        ForeignKey("firmware_records.record_id"),
        nullable=False,
        index=True,
    )
    duplicate_record_id = Column(
        String,
        ForeignKey("firmware_records.record_id"),
        nullable=False,
        unique=True,
        index=True,
    )
    reason = Column(String, nullable=False)
    detected_at = Column(String, nullable=False)
    evidence = Column(JSON, nullable=False, default=dict)


class FirmwareExtractionORM(Base):
    __tablename__ = "firmware_extractions"

    extraction_id = Column(String, primary_key=True)
    record_id = Column(String, ForeignKey("firmware_records.record_id"), index=True)
    firmware_path = Column(Text, nullable=False)
    firmware_sha256 = Column(String(64), index=True)
    output_dir = Column(Text)
    extraction_status = Column(String, nullable=False, index=True)
    failure_reason = Column(Text)
    filesystem_type = Column(String, nullable=False, index=True)
    number_of_files = Column(Integer, nullable=False, default=0)
    extracted_size = Column(Integer, nullable=False, default=0)
    started_at = Column(String, nullable=False, index=True)
    finished_at = Column(String, nullable=False, index=True)
    binwalk_used = Column(Integer, nullable=False, default=0)
    recursive_depth = Column(Integer, nullable=False, default=0)
    tool_versions = Column(JSON, nullable=False, default=dict)
    extracted_files_sample = Column(JSON, nullable=False, default=list)
    metadata_json = Column("metadata", JSON, nullable=False, default=dict)

    firmware_record = relationship("FirmwareRecordORM")

    __table_args__ = (
        Index("ix_extractions_record_started", "record_id", "started_at"),
        Index("ix_extractions_status_filesystem", "extraction_status", "filesystem_type"),
    )


class ComponentIdentificationORM(Base):
    __tablename__ = "component_identifications"

    identification_id = Column(String, primary_key=True)
    record_id = Column(String, ForeignKey("firmware_records.record_id"), index=True)
    extraction_id = Column(String, ForeignKey("firmware_extractions.extraction_id"), index=True)
    source_root = Column(Text)
    component_name = Column(String, nullable=False, index=True)
    version = Column(String, nullable=False, index=True)
    confidence = Column(Float, nullable=False, index=True)
    detected_at = Column(String, nullable=False, index=True)
    evidence = Column(JSON, nullable=False, default=list)
    metadata_json = Column("metadata", JSON, nullable=False, default=dict)

    firmware_record = relationship("FirmwareRecordORM")
    extraction = relationship("FirmwareExtractionORM")

    __table_args__ = (
        Index("ix_component_record_name_version", "record_id", "component_name", "version"),
        Index("ix_component_extraction_confidence", "extraction_id", "confidence"),
    )


class NormalizedComponentORM(Base):
    __tablename__ = "normalized_components"

    normalized_id = Column(String, primary_key=True)
    identification_id = Column(String, ForeignKey("component_identifications.identification_id"), index=True)
    record_id = Column(String, ForeignKey("firmware_records.record_id"), index=True)
    extraction_id = Column(String, ForeignKey("firmware_extractions.extraction_id"), index=True)
    raw_name = Column(String, nullable=False, index=True)
    raw_version = Column(String, index=True)
    canonical_component = Column(String, nullable=False, index=True)
    canonical_id = Column(String, nullable=False, index=True)
    purl = Column(Text)
    cpe = Column(Text)
    aliases = Column(JSON, nullable=False, default=list)
    confidence = Column(Float, nullable=False, index=True)
    rank = Column(Integer, nullable=False, index=True)
    match_type = Column(String, nullable=False, index=True)
    match_score = Column(Float, nullable=False)
    normalized_at = Column(String, nullable=False, index=True)
    metadata_json = Column("metadata", JSON, nullable=False, default=dict)

    identification = relationship("ComponentIdentificationORM")
    firmware_record = relationship("FirmwareRecordORM")
    extraction = relationship("FirmwareExtractionORM")

    __table_args__ = (
        Index("ix_normalized_raw_canonical", "raw_name", "canonical_id"),
        Index("ix_normalized_record_canonical", "record_id", "canonical_id"),
        Index("ix_normalized_identification_rank", "identification_id", "rank"),
    )


class VulnerabilityMappingORM(Base):
    __tablename__ = "vulnerability_mappings"

    mapping_id = Column(String, primary_key=True)
    normalized_id = Column(String, ForeignKey("normalized_components.normalized_id"), index=True)
    identification_id = Column(String, ForeignKey("component_identifications.identification_id"), index=True)
    record_id = Column(String, ForeignKey("firmware_records.record_id"), index=True)
    extraction_id = Column(String, ForeignKey("firmware_extractions.extraction_id"), index=True)
    canonical_component = Column(String, nullable=False, index=True)
    canonical_id = Column(String, nullable=False, index=True)
    version = Column(String, nullable=False, index=True)
    purl = Column(Text)
    cpe = Column(Text)
    component_confidence = Column(Float, nullable=False)
    vulnerability_id = Column(String, nullable=False, index=True)
    mapping_status = Column(String, nullable=False, index=True)
    match_method = Column(String, nullable=False, index=True)
    confidence = Column(Float, nullable=False, index=True)
    evidence = Column(JSON, nullable=False, default=list)
    epss_score = Column(Float)
    epss_percentile = Column(Float)
    kev = Column(Integer, nullable=False, default=0, index=True)
    severity = Column(String, index=True)
    published_at = Column(String, index=True)
    mapped_at = Column(String, nullable=False, index=True)
    version_match = Column(Integer)
    dependency_conditions = Column(JSON, nullable=False, default=dict)
    build_conditions = Column(JSON, nullable=False, default=dict)
    runtime_conditions = Column(JSON, nullable=False, default=dict)
    platform_conditions = Column(JSON, nullable=False, default=dict)
    backport_status = Column(String, nullable=False, default="unknown", index=True)
    mapping_source = Column(String, index=True)
    mapping_source_snapshot = Column(String)
    mapping_source_last_modified = Column(String)
    mapping_reason = Column(Text)
    unresolved_conditions = Column(JSON, nullable=False, default=list)
    metadata_json = Column("metadata", JSON, nullable=False, default=dict)

    normalized_component = relationship("NormalizedComponentORM")
    identification = relationship("ComponentIdentificationORM")
    firmware_record = relationship("FirmwareRecordORM")
    extraction = relationship("FirmwareExtractionORM")

    __table_args__ = (
        Index("ix_vuln_normalized_cve", "normalized_id", "vulnerability_id"),
        Index("ix_vuln_component_version", "canonical_id", "version"),
        Index("ix_vuln_status_confidence", "mapping_status", "confidence"),
    )


class FirmwareTimelineORM(Base):
    __tablename__ = "firmware_timelines"

    timeline_id = Column(String, primary_key=True)
    vendor = Column(String, nullable=False, index=True)
    product = Column(String, nullable=False, index=True)
    model = Column(String, index=True)
    release_count = Column(Integer, nullable=False)
    component_count = Column(Integer, nullable=False)
    first_release_date = Column(String, index=True)
    last_release_date = Column(String, index=True)
    built_at = Column(String, nullable=False, index=True)
    metadata_json = Column("metadata", JSON, nullable=False, default=dict)

    __table_args__ = (
        Index("ix_timeline_product", "vendor", "product", "model"),
    )


class FirmwareTimelineReleaseORM(Base):
    __tablename__ = "firmware_timeline_releases"

    timeline_release_id = Column(String, primary_key=True)
    timeline_id = Column(String, ForeignKey("firmware_timelines.timeline_id"), nullable=False, index=True)
    record_id = Column(String, ForeignKey("firmware_records.record_id"), nullable=False, index=True)
    sort_index = Column(Integer, nullable=False, index=True)
    vendor = Column(String, nullable=False)
    product = Column(String, nullable=False)
    model = Column(String, nullable=False)
    firmware_version = Column(String, nullable=False)
    release_date = Column(String, index=True)
    collected_at = Column(String)
    component_count = Column(Integer, nullable=False)
    metadata_json = Column("metadata", JSON, nullable=False, default=dict)

    timeline = relationship("FirmwareTimelineORM")
    firmware_record = relationship("FirmwareRecordORM")


class ComponentLifecycleORM(Base):
    __tablename__ = "component_lifecycles"

    lifecycle_id = Column(String, primary_key=True)
    timeline_id = Column(String, ForeignKey("firmware_timelines.timeline_id"), nullable=False, index=True)
    canonical_id = Column(String, nullable=False, index=True)
    canonical_component = Column(String, nullable=False, index=True)
    first_seen = Column(String, index=True)
    last_seen = Column(String, index=True)
    introduced_record_id = Column(String, ForeignKey("firmware_records.record_id"), nullable=False, index=True)
    removed_record_id = Column(String, ForeignKey("firmware_records.record_id"), index=True)
    removed_at = Column(String, index=True)
    lifetime_days = Column(Integer, index=True)
    versions = Column(JSON, nullable=False, default=list)
    version_evolution = Column(JSON, nullable=False, default=list)
    events = Column(JSON, nullable=False, default=list)
    metadata_json = Column("metadata", JSON, nullable=False, default=dict)

    timeline = relationship("FirmwareTimelineORM")

    __table_args__ = (
        Index("ix_lifecycle_timeline_component", "timeline_id", "canonical_id"),
    )


class ComponentTimelineEventORM(Base):
    __tablename__ = "component_timeline_events"

    event_id = Column(String, primary_key=True)
    timeline_id = Column(String, ForeignKey("firmware_timelines.timeline_id"), nullable=False, index=True)
    lifecycle_id = Column(String, ForeignKey("component_lifecycles.lifecycle_id"), nullable=False, index=True)
    canonical_id = Column(String, nullable=False, index=True)
    canonical_component = Column(String, nullable=False, index=True)
    event_type = Column(String, nullable=False, index=True)
    record_id = Column(String, ForeignKey("firmware_records.record_id"), nullable=False, index=True)
    firmware_version = Column(String, nullable=False)
    release_date = Column(String, index=True)
    from_version = Column(String)
    to_version = Column(String)
    metadata_json = Column("metadata", JSON, nullable=False, default=dict)

    timeline = relationship("FirmwareTimelineORM")
    lifecycle = relationship("ComponentLifecycleORM")

    __table_args__ = (
        Index("ix_timeline_event_component_type", "timeline_id", "canonical_id", "event_type"),
    )


@dataclass(frozen=True)
class IngestStats:
    records_seen: int = 0
    records_inserted: int = 0
    records_updated: int = 0
    duplicates_detected: int = 0


def make_engine(database: str, echo: bool = False) -> Engine:
    if "://" in database:
        url = database
    else:
        path = Path(database).expanduser()
        if path.parent:
            path.parent.mkdir(parents=True, exist_ok=True)
        url = f"sqlite:///{path}"
    return create_engine(url, echo=echo, future=True)


def init_db(engine: Engine) -> None:
    Base.metadata.create_all(engine)


def schema_sql(engine: Engine) -> str:
    from sqlalchemy.schema import CreateIndex, CreateTable

    statements = []
    for table in Base.metadata.sorted_tables:
        statements.append(str(CreateTable(table).compile(engine)).strip() + ";")
        for index in sorted(table.indexes, key=lambda item: item.name or ""):
            statements.append(str(CreateIndex(index).compile(engine)).strip() + ";")
    return "\n\n".join(statements)


class FirmwareRepository:
    """Repository wrapper for collection runs and firmware records."""

    def __init__(self, database: str = "firmtrace.sqlite", echo: bool = False) -> None:
        self.engine = make_engine(database, echo=echo)
        self.Session = sessionmaker(bind=self.engine, future=True)

    def init_schema(self) -> None:
        init_db(self.engine)

    def start_run(self, plugin_name: str, vendor: str) -> str:
        run_id = str(uuid4())
        with self.Session.begin() as session:
            session.add(
                CollectionRunORM(
                    run_id=run_id,
                    plugin_name=plugin_name,
                    vendor=vendor,
                    started_at=utc_now_iso(),
                    status="running",
                    errors=[],
                )
            )
        return run_id

    def finish_run(self, run_id: str, status: str, stats: IngestStats, errors: Optional[List[str]] = None) -> None:
        with self.Session.begin() as session:
            run = session.get(CollectionRunORM, run_id)
            if run is None:
                raise KeyError(f"unknown collection run: {run_id}")
            run.finished_at = utc_now_iso()
            run.status = status
            run.records_seen = stats.records_seen
            run.records_inserted = stats.records_inserted
            run.records_updated = stats.records_updated
            run.duplicates_detected = stats.duplicates_detected
            run.errors = errors or []

    def ingest_batch(self, run_id: str, batch: CollectionBatch) -> IngestStats:
        with self.Session.begin() as session:
            source_by_url = {}
            for source in batch.sources:
                if source.source_url in source_by_url:
                    continue
                source_id = str(uuid4())
                row = CollectionSourceORM(
                    source_id=source_id,
                    run_id=run_id,
                    plugin_name=source.plugin_name,
                    vendor=source.vendor,
                    source_url=source.source_url,
                    retrieved_at=source.retrieved_at,
                    http_status=source.http_status,
                    content_type=source.content_type,
                    content_sha256=source.content_sha256,
                    raw_excerpt=source.raw_excerpt,
                    metadata_json=source.metadata,
                )
                session.add(row)
                source_by_url[source.source_url] = source_id

            inserted = 0
            updated = 0
            duplicates = 0
            for record in batch.records:
                record.validate()
                existing = session.execute(
                    select(FirmwareRecordORM).where(
                        FirmwareRecordORM.download_url == record.download_url
                    )
                ).scalar_one_or_none()
                if existing:
                    _update_firmware_row(existing, record, source_by_url.get(record.source_url or ""))
                    updated += 1
                    continue

                duplicate_of = self._canonical_duplicate_id(session, record)
                row = _new_firmware_row(record, source_by_url.get(record.source_url or ""), duplicate_of)
                session.add(row)
                inserted += 1
                if duplicate_of:
                    duplicates += 1
                    session.add(
                        FirmwareDuplicateORM(
                            duplicate_id=str(uuid4()),
                            canonical_record_id=duplicate_of,
                            duplicate_record_id=row.record_id,
                            reason="same_sha256",
                            detected_at=utc_now_iso(),
                            evidence={"sha256": record.normalized_sha256},
                        )
                    )

        return IngestStats(
            records_seen=len(batch.records),
            records_inserted=inserted,
            records_updated=updated,
            duplicates_detected=duplicates,
        )

    def ingest_records(
        self,
        plugin_name: str,
        vendor: str,
        records: Iterable[FirmwareRecord],
        sources: Optional[List[CollectionSource]] = None,
    ) -> IngestStats:
        run_id = self.start_run(plugin_name, vendor)
        batch = CollectionBatch(records=list(records), sources=sources or [])
        try:
            stats = self.ingest_batch(run_id, batch)
            self.finish_run(run_id, "success", stats)
            return stats
        except Exception as exc:
            self.finish_run(run_id, "failed", IngestStats(records_seen=len(batch.records)), [str(exc)])
            raise

    def list_records(self, limit: int = 50, vendor: Optional[str] = None) -> List[Dict[str, Any]]:
        with self.Session() as session:
            query = select(FirmwareRecordORM).order_by(FirmwareRecordORM.vendor, FirmwareRecordORM.product)
            if vendor:
                query = query.where(FirmwareRecordORM.vendor == vendor)
            rows = session.execute(query.limit(limit)).scalars().all()
            return [_row_to_dict(row) for row in rows]

    def stats(self) -> Dict[str, Any]:
        with self.Session() as session:
            records = session.query(FirmwareRecordORM).count()
            sources = session.query(CollectionSourceORM).count()
            runs = session.query(CollectionRunORM).count()
            duplicates = session.query(FirmwareDuplicateORM).count()
            extractions = session.query(FirmwareExtractionORM).count()
            component_identifications = session.query(ComponentIdentificationORM).count()
            normalized_components = session.query(NormalizedComponentORM).count()
            vulnerability_mappings = session.query(VulnerabilityMappingORM).count()
            firmware_timelines = session.query(FirmwareTimelineORM).count()
            vendors = session.scalar(select(func.count(distinct(FirmwareRecordORM.vendor))))
            return {
                "records": records,
                "sources": sources,
                "runs": runs,
                "duplicates": duplicates,
                "extractions": extractions,
                "component_identifications": component_identifications,
                "normalized_components": normalized_components,
                "vulnerability_mappings": vulnerability_mappings,
                "firmware_timelines": firmware_timelines,
                "vendors_observed": vendors,
            }

    def store_extraction(self, result: ExtractionResult) -> str:
        extraction_id = str(uuid4())
        with self.Session.begin() as session:
            session.add(_new_extraction_row(extraction_id, result))
        return extraction_id

    def list_extractions(
        self,
        limit: int = 50,
        vendor: Optional[str] = None,
        filesystem_type: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        with self.Session() as session:
            query = select(FirmwareExtractionORM).order_by(FirmwareExtractionORM.started_at.desc())
            if vendor:
                query = query.join(FirmwareRecordORM, isouter=True).where(FirmwareRecordORM.vendor == vendor)
            if filesystem_type:
                query = query.where(FirmwareExtractionORM.filesystem_type == filesystem_type)
            rows = session.execute(query.limit(limit)).scalars().all()
            return [_extraction_row_to_dict(row) for row in rows]

    def extraction_rows(self) -> List[Dict[str, Any]]:
        with self.Session() as session:
            rows = session.execute(
                select(FirmwareExtractionORM, FirmwareRecordORM.vendor)
                .join(FirmwareRecordORM, FirmwareExtractionORM.record_id == FirmwareRecordORM.record_id, isouter=True)
                .order_by(FirmwareExtractionORM.started_at)
            ).all()
            result = []
            for extraction, vendor in rows:
                data = _extraction_row_to_dict(extraction)
                data["vendor"] = vendor or "UNKNOWN"
                result.append(data)
            return result

    def extraction_success_rates(self, group_by: str) -> List[Dict[str, Any]]:
        if group_by not in {"vendor", "filesystem_type"}:
            raise ValueError("group_by must be vendor or filesystem_type")
        return success_rate(self.extraction_rows(), group_by)

    def store_component_identifications(
        self,
        identifications: Iterable[ComponentIdentification],
    ) -> List[str]:
        ids: List[str] = []
        with self.Session.begin() as session:
            for identification in identifications:
                identification_id = str(uuid4())
                session.add(_new_component_identification_row(identification_id, identification))
                ids.append(identification_id)
        return ids

    def list_component_identifications(
        self,
        limit: int = 50,
        component_name: Optional[str] = None,
        record_id: Optional[str] = None,
        min_confidence: Optional[float] = None,
    ) -> List[Dict[str, Any]]:
        with self.Session() as session:
            query = select(ComponentIdentificationORM).order_by(
                ComponentIdentificationORM.confidence.desc(),
                ComponentIdentificationORM.component_name,
            )
            if component_name:
                query = query.where(ComponentIdentificationORM.component_name == component_name)
            if record_id:
                query = query.where(ComponentIdentificationORM.record_id == record_id)
            if min_confidence is not None:
                query = query.where(ComponentIdentificationORM.confidence >= min_confidence)
            rows = session.execute(query.limit(limit)).scalars().all()
            return [_component_identification_row_to_dict(row) for row in rows]

    def store_normalized_components(
        self,
        normalized_components: Iterable[NormalizedComponent],
    ) -> List[str]:
        ids: List[str] = []
        with self.Session.begin() as session:
            for normalized_component in normalized_components:
                normalized_id = str(uuid4())
                session.add(_new_normalized_component_row(normalized_id, normalized_component))
                ids.append(normalized_id)
        return ids

    def list_normalized_components(
        self,
        limit: int = 50,
        canonical_id: Optional[str] = None,
        raw_name: Optional[str] = None,
        min_confidence: Optional[float] = None,
    ) -> List[Dict[str, Any]]:
        with self.Session() as session:
            query = select(NormalizedComponentORM).order_by(
                NormalizedComponentORM.confidence.desc(),
                NormalizedComponentORM.rank,
                NormalizedComponentORM.canonical_component,
            )
            if canonical_id:
                query = query.where(NormalizedComponentORM.canonical_id == canonical_id)
            if raw_name:
                query = query.where(NormalizedComponentORM.raw_name == raw_name)
            if min_confidence is not None:
                query = query.where(NormalizedComponentORM.confidence >= min_confidence)
            rows = session.execute(query.limit(limit)).scalars().all()
            return [_normalized_component_row_to_dict(row) for row in rows]

    def store_vulnerability_mappings(
        self,
        mappings: Iterable[VulnerabilityMapping],
    ) -> List[str]:
        ids: List[str] = []
        with self.Session.begin() as session:
            for mapping in mappings:
                mapping_id = str(uuid4())
                session.add(_new_vulnerability_mapping_row(mapping_id, mapping))
                ids.append(mapping_id)
        return ids

    def list_vulnerability_mappings(
        self,
        limit: int = 50,
        mapping_status: Optional[str] = None,
        vulnerability_id: Optional[str] = None,
        canonical_id: Optional[str] = None,
        min_confidence: Optional[float] = None,
    ) -> List[Dict[str, Any]]:
        with self.Session() as session:
            query = select(VulnerabilityMappingORM).order_by(
                VulnerabilityMappingORM.confidence.desc(),
                VulnerabilityMappingORM.vulnerability_id,
            )
            if mapping_status:
                query = query.where(VulnerabilityMappingORM.mapping_status.in_(_status_query_values(mapping_status)))
            if vulnerability_id:
                query = query.where(VulnerabilityMappingORM.vulnerability_id == vulnerability_id)
            if canonical_id:
                query = query.where(VulnerabilityMappingORM.canonical_id == canonical_id)
            if min_confidence is not None:
                query = query.where(VulnerabilityMappingORM.confidence >= min_confidence)
            rows = session.execute(query.limit(limit)).scalars().all()
            return [_vulnerability_mapping_row_to_dict(row) for row in rows]

    def graph_firmware_rows(
        self,
        vendor: Optional[str] = None,
        product: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        with self.Session() as session:
            query = select(FirmwareRecordORM).order_by(
                FirmwareRecordORM.vendor,
                FirmwareRecordORM.product,
                FirmwareRecordORM.model,
                FirmwareRecordORM.release_date,
                FirmwareRecordORM.firmware_version,
            )
            if vendor:
                query = query.where(FirmwareRecordORM.vendor == vendor)
            if product:
                query = query.where(FirmwareRecordORM.product == product)
            rows = session.execute(query).scalars().all()
            return [_row_to_dict(row) for row in rows]

    def graph_component_rows(
        self,
        vendor: Optional[str] = None,
        product: Optional[str] = None,
        min_confidence: float = 0.0,
    ) -> List[Dict[str, Any]]:
        with self.Session() as session:
            query = (
                select(NormalizedComponentORM, FirmwareRecordORM)
                .join(FirmwareRecordORM, NormalizedComponentORM.record_id == FirmwareRecordORM.record_id)
                .where(NormalizedComponentORM.confidence >= min_confidence)
                .order_by(
                    FirmwareRecordORM.vendor,
                    FirmwareRecordORM.product,
                    FirmwareRecordORM.model,
                    FirmwareRecordORM.release_date,
                    NormalizedComponentORM.canonical_component,
                )
            )
            if vendor:
                query = query.where(FirmwareRecordORM.vendor == vendor)
            if product:
                query = query.where(FirmwareRecordORM.product == product)
            rows = session.execute(query).all()
            result = []
            for normalized, firmware in rows:
                data = _normalized_component_row_to_dict(normalized)
                data.update(
                    {
                        "vendor": firmware.vendor,
                        "product": firmware.product,
                        "model": firmware.model,
                        "firmware_version": firmware.firmware_version,
                        "release_date": firmware.release_date,
                        "collected_at": firmware.collected_at,
                    }
                )
                result.append(data)
            return result

    def graph_vulnerability_rows(
        self,
        vendor: Optional[str] = None,
        product: Optional[str] = None,
        min_confidence: float = 0.0,
        mapping_status: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        with self.Session() as session:
            query = (
                select(VulnerabilityMappingORM, FirmwareRecordORM)
                .join(FirmwareRecordORM, VulnerabilityMappingORM.record_id == FirmwareRecordORM.record_id, isouter=True)
                .where(VulnerabilityMappingORM.confidence >= min_confidence)
                .order_by(
                    VulnerabilityMappingORM.canonical_component,
                    VulnerabilityMappingORM.version,
                    VulnerabilityMappingORM.vulnerability_id,
                )
            )
            if mapping_status:
                query = query.where(VulnerabilityMappingORM.mapping_status.in_(_status_query_values(mapping_status)))
            if vendor:
                query = query.where(FirmwareRecordORM.vendor == vendor)
            if product:
                query = query.where(FirmwareRecordORM.product == product)
            rows = session.execute(query).all()
            result = []
            for mapping, firmware in rows:
                data = _vulnerability_mapping_row_to_dict(mapping)
                if firmware is not None:
                    data.update(
                        {
                            "vendor": firmware.vendor,
                            "product": firmware.product,
                            "model": firmware.model,
                            "firmware_version": firmware.firmware_version,
                            "release_date": firmware.release_date,
                            "collected_at": firmware.collected_at,
                        }
                    )
                result.append(data)
            return result

    def timeline_release_rows(
        self,
        vendor: str,
        product: str,
        model: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        with self.Session() as session:
            query = select(FirmwareRecordORM).where(
                FirmwareRecordORM.vendor == vendor,
                FirmwareRecordORM.product == product,
            )
            if model:
                query = query.where(FirmwareRecordORM.model == model)
            rows = session.execute(query).scalars().all()
            return [_row_to_dict(row) for row in rows]

    def timeline_component_rows(
        self,
        vendor: str,
        product: str,
        model: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        with self.Session() as session:
            query = (
                select(NormalizedComponentORM, FirmwareRecordORM)
                .join(FirmwareRecordORM, NormalizedComponentORM.record_id == FirmwareRecordORM.record_id)
                .where(
                    FirmwareRecordORM.vendor == vendor,
                    FirmwareRecordORM.product == product,
                )
            )
            if model:
                query = query.where(FirmwareRecordORM.model == model)
            rows = session.execute(query).all()
            result = []
            for normalized, firmware in rows:
                data = _normalized_component_row_to_dict(normalized)
                data.update(
                    {
                        "firmware_version": firmware.firmware_version,
                        "release_date": firmware.release_date,
                        "collected_at": firmware.collected_at,
                    }
                )
                result.append(data)
            return result

    def store_firmware_timeline(self, timeline: FirmwareTimeline) -> str:
        timeline_id = str(uuid4())
        with self.Session.begin() as session:
            session.add(_new_firmware_timeline_row(timeline_id, timeline))
            for release in timeline.releases:
                session.add(_new_timeline_release_row(str(uuid4()), timeline_id, release))
            for lifecycle in timeline.component_lifecycles:
                lifecycle_id = str(uuid4())
                session.add(_new_component_lifecycle_row(lifecycle_id, timeline_id, lifecycle))
                for event in lifecycle.events:
                    session.add(_new_component_timeline_event_row(str(uuid4()), timeline_id, lifecycle_id, event))
        return timeline_id

    def list_firmware_timelines(
        self,
        vendor: Optional[str] = None,
        product: Optional[str] = None,
        limit: int = 50,
    ) -> List[Dict[str, Any]]:
        with self.Session() as session:
            query = select(FirmwareTimelineORM).order_by(FirmwareTimelineORM.built_at.desc())
            if vendor:
                query = query.where(FirmwareTimelineORM.vendor == vendor)
            if product:
                query = query.where(FirmwareTimelineORM.product == product)
            rows = session.execute(query.limit(limit)).scalars().all()
            return [_firmware_timeline_row_to_dict(row) for row in rows]

    def get_firmware_timeline(self, timeline_id: str) -> Dict[str, Any]:
        with self.Session() as session:
            timeline = session.get(FirmwareTimelineORM, timeline_id)
            if timeline is None:
                raise KeyError(f"unknown firmware timeline: {timeline_id}")
            releases = session.execute(
                select(FirmwareTimelineReleaseORM)
                .where(FirmwareTimelineReleaseORM.timeline_id == timeline_id)
                .order_by(FirmwareTimelineReleaseORM.sort_index)
            ).scalars().all()
            lifecycles = session.execute(
                select(ComponentLifecycleORM)
                .where(ComponentLifecycleORM.timeline_id == timeline_id)
                .order_by(ComponentLifecycleORM.canonical_component)
            ).scalars().all()
            data = _firmware_timeline_row_to_dict(timeline)
            data["releases"] = [_timeline_release_row_to_dict(row) for row in releases]
            data["component_lifecycles"] = [_component_lifecycle_row_to_dict(row) for row in lifecycles]
            return data

    def list_component_lifecycles(
        self,
        timeline_id: str,
        limit: int = 100,
        canonical_id: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        with self.Session() as session:
            query = (
                select(ComponentLifecycleORM)
                .where(ComponentLifecycleORM.timeline_id == timeline_id)
                .order_by(ComponentLifecycleORM.canonical_component)
            )
            if canonical_id:
                query = query.where(ComponentLifecycleORM.canonical_id == canonical_id)
            rows = session.execute(query.limit(limit)).scalars().all()
            return [_component_lifecycle_row_to_dict(row) for row in rows]

    def list_component_timeline_events(
        self,
        timeline_id: str,
        limit: int = 200,
        event_type: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        with self.Session() as session:
            query = (
                select(ComponentTimelineEventORM)
                .where(ComponentTimelineEventORM.timeline_id == timeline_id)
                .order_by(ComponentTimelineEventORM.release_date, ComponentTimelineEventORM.canonical_component)
            )
            if event_type:
                query = query.where(ComponentTimelineEventORM.event_type == event_type)
            rows = session.execute(query.limit(limit)).scalars().all()
            return [_component_timeline_event_row_to_dict(row) for row in rows]

    def _canonical_duplicate_id(self, session: Any, record: FirmwareRecord) -> Optional[str]:
        if not record.normalized_sha256:
            return None
        existing = session.execute(
            select(FirmwareRecordORM)
            .where(FirmwareRecordORM.sha256 == record.normalized_sha256)
            .order_by(FirmwareRecordORM.collected_at)
        ).scalars().first()
        if existing is None:
            return None
        return existing.duplicate_of_record_id or existing.record_id


def _new_firmware_row(
    record: FirmwareRecord,
    source_id: Optional[str],
    duplicate_of_record_id: Optional[str],
) -> FirmwareRecordORM:
    return FirmwareRecordORM(
        record_id=record.record_id,
        vendor=record.vendor,
        product=record.product,
        model=record.model,
        firmware_version=record.firmware_version,
        release_date=record.release_date,
        download_url=record.download_url,
        sha256=record.normalized_sha256,
        file_size=record.file_size,
        collected_at=record.collected_at,
        source_type=record.source_type,
        source_url=record.source_url,
        source_id=source_id,
        plugin_name=record.plugin_name,
        duplicate_of_record_id=duplicate_of_record_id,
        provenance=record.provenance,
        raw_metadata=record.raw_metadata,
    )


def _update_firmware_row(row: FirmwareRecordORM, record: FirmwareRecord, source_id: Optional[str]) -> None:
    row.product = record.product
    row.model = record.model
    row.firmware_version = record.firmware_version
    row.release_date = record.release_date or row.release_date
    row.sha256 = record.normalized_sha256 or row.sha256
    row.file_size = record.file_size if record.file_size is not None else row.file_size
    row.collected_at = record.collected_at
    row.source_type = record.source_type
    row.source_url = record.source_url or row.source_url
    row.source_id = source_id or row.source_id
    row.plugin_name = record.plugin_name or row.plugin_name
    row.provenance = _merge_json(row.provenance, record.provenance)
    row.raw_metadata = _merge_json(row.raw_metadata, record.raw_metadata)


def _merge_json(existing: Optional[Dict[str, Any]], incoming: Dict[str, Any]) -> Dict[str, Any]:
    merged = dict(existing or {})
    merged.update(incoming or {})
    return merged


def _new_extraction_row(extraction_id: str, result: ExtractionResult) -> FirmwareExtractionORM:
    return FirmwareExtractionORM(
        extraction_id=extraction_id,
        record_id=result.record_id,
        firmware_path=result.firmware_path,
        firmware_sha256=result.firmware_sha256,
        output_dir=result.output_dir,
        extraction_status=result.extraction_status,
        failure_reason=result.failure_reason,
        filesystem_type=result.filesystem_type,
        number_of_files=result.number_of_files,
        extracted_size=result.extracted_size,
        started_at=result.started_at,
        finished_at=result.finished_at,
        binwalk_used=1 if result.binwalk_used else 0,
        recursive_depth=result.recursive_depth,
        tool_versions=result.tool_versions,
        extracted_files_sample=result.extracted_files_sample,
        metadata_json=result.metadata,
    )


def _new_component_identification_row(
    identification_id: str,
    result: ComponentIdentification,
) -> ComponentIdentificationORM:
    return ComponentIdentificationORM(
        identification_id=identification_id,
        record_id=result.record_id,
        extraction_id=result.extraction_id,
        source_root=result.source_root,
        component_name=result.component_name,
        version=result.version,
        confidence=result.confidence,
        detected_at=result.detected_at,
        evidence=[item.to_dict() for item in result.evidence],
        metadata_json=result.metadata,
    )


def _new_normalized_component_row(
    normalized_id: str,
    result: NormalizedComponent,
) -> NormalizedComponentORM:
    return NormalizedComponentORM(
        normalized_id=normalized_id,
        identification_id=result.identification_id,
        record_id=result.record_id,
        extraction_id=result.extraction_id,
        raw_name=result.raw_name,
        raw_version=result.raw_version,
        canonical_component=result.canonical_component,
        canonical_id=result.canonical_id,
        purl=result.purl,
        cpe=result.cpe,
        aliases=result.aliases,
        confidence=result.confidence,
        rank=result.rank,
        match_type=result.match_type,
        match_score=result.match_score,
        normalized_at=result.normalized_at,
        metadata_json=result.metadata,
    )


def _new_vulnerability_mapping_row(
    mapping_id: str,
    result: VulnerabilityMapping,
) -> VulnerabilityMappingORM:
    return VulnerabilityMappingORM(
        mapping_id=mapping_id,
        normalized_id=result.normalized_id,
        identification_id=result.identification_id,
        record_id=result.record_id,
        extraction_id=result.extraction_id,
        canonical_component=result.canonical_component,
        canonical_id=result.canonical_id,
        version=result.version,
        purl=result.purl,
        cpe=result.cpe,
        component_confidence=result.component_confidence,
        vulnerability_id=result.vulnerability_id,
        mapping_status=normalize_mapping_status(result.mapping_status),
        match_method=result.match_method,
        confidence=result.confidence,
        evidence=[item.to_dict() for item in result.evidence],
        epss_score=result.epss_score,
        epss_percentile=result.epss_percentile,
        kev=1 if result.kev else 0,
        severity=result.severity,
        published_at=result.published_at,
        mapped_at=result.mapped_at,
        version_match=None if result.version_match is None else 1 if result.version_match else 0,
        dependency_conditions=result.dependency_conditions,
        build_conditions=result.build_conditions,
        runtime_conditions=result.runtime_conditions,
        platform_conditions=result.platform_conditions,
        backport_status=result.backport_status,
        mapping_source=result.mapping_source,
        mapping_source_snapshot=result.mapping_source_snapshot,
        mapping_source_last_modified=result.mapping_source_last_modified,
        mapping_reason=result.mapping_reason,
        unresolved_conditions=result.unresolved_conditions,
        metadata_json=result.metadata,
    )


def _status_query_values(mapping_status: str) -> List[str]:
    normalized = normalize_mapping_status(mapping_status)
    values = {normalized, mapping_status}
    if normalized == "VERSION_RANGE_MATCH":
        values.add("CONFIRMED")
    if normalized == "AMBIGUOUS":
        values.add("POTENTIAL")
    return sorted(values)


def _new_firmware_timeline_row(timeline_id: str, timeline: FirmwareTimeline) -> FirmwareTimelineORM:
    return FirmwareTimelineORM(
        timeline_id=timeline_id,
        vendor=timeline.vendor,
        product=timeline.product,
        model=timeline.model,
        release_count=len(timeline.releases),
        component_count=len(timeline.component_lifecycles),
        first_release_date=timeline.first_release_date,
        last_release_date=timeline.last_release_date,
        built_at=timeline.built_at,
        metadata_json=timeline.metadata,
    )


def _new_timeline_release_row(timeline_release_id: str, timeline_id: str, release: Any) -> FirmwareTimelineReleaseORM:
    return FirmwareTimelineReleaseORM(
        timeline_release_id=timeline_release_id,
        timeline_id=timeline_id,
        record_id=release.record_id,
        sort_index=release.sort_index,
        vendor=release.vendor,
        product=release.product,
        model=release.model,
        firmware_version=release.firmware_version,
        release_date=release.release_date,
        collected_at=release.collected_at,
        component_count=release.component_count,
        metadata_json=release.metadata,
    )


def _new_component_lifecycle_row(lifecycle_id: str, timeline_id: str, lifecycle: Any) -> ComponentLifecycleORM:
    return ComponentLifecycleORM(
        lifecycle_id=lifecycle_id,
        timeline_id=timeline_id,
        canonical_id=lifecycle.canonical_id,
        canonical_component=lifecycle.canonical_component,
        first_seen=lifecycle.first_seen,
        last_seen=lifecycle.last_seen,
        introduced_record_id=lifecycle.introduced_record_id,
        removed_record_id=lifecycle.removed_record_id,
        removed_at=lifecycle.removed_at,
        lifetime_days=lifecycle.lifetime_days,
        versions=lifecycle.versions,
        version_evolution=lifecycle.version_evolution,
        events=[event.to_dict() for event in lifecycle.events],
        metadata_json=lifecycle.metadata,
    )


def _new_component_timeline_event_row(
    event_id: str,
    timeline_id: str,
    lifecycle_id: str,
    event: Any,
) -> ComponentTimelineEventORM:
    return ComponentTimelineEventORM(
        event_id=event_id,
        timeline_id=timeline_id,
        lifecycle_id=lifecycle_id,
        canonical_id=event.canonical_id,
        canonical_component=event.canonical_component,
        event_type=event.event_type,
        record_id=event.record_id,
        firmware_version=event.firmware_version,
        release_date=event.release_date,
        from_version=event.from_version,
        to_version=event.to_version,
        metadata_json=event.metadata,
    )


def _row_to_dict(row: FirmwareRecordORM) -> Dict[str, Any]:
    return {
        "record_id": row.record_id,
        "vendor": row.vendor,
        "product": row.product,
        "model": row.model,
        "firmware_version": row.firmware_version,
        "release_date": row.release_date,
        "download_url": row.download_url,
        "sha256": row.sha256,
        "file_size": row.file_size,
        "collected_at": row.collected_at,
        "source_url": row.source_url,
        "plugin_name": row.plugin_name,
        "duplicate_of_record_id": row.duplicate_of_record_id,
    }


def _component_identification_row_to_dict(row: ComponentIdentificationORM) -> Dict[str, Any]:
    return {
        "identification_id": row.identification_id,
        "record_id": row.record_id,
        "extraction_id": row.extraction_id,
        "source_root": row.source_root,
        "component_name": row.component_name,
        "version": row.version,
        "confidence": float(row.confidence),
        "detected_at": row.detected_at,
        "evidence": row.evidence,
        "metadata": row.metadata_json,
    }


def _normalized_component_row_to_dict(row: NormalizedComponentORM) -> Dict[str, Any]:
    return {
        "normalized_id": row.normalized_id,
        "identification_id": row.identification_id,
        "record_id": row.record_id,
        "extraction_id": row.extraction_id,
        "raw_name": row.raw_name,
        "raw_version": row.raw_version,
        "canonical_component": row.canonical_component,
        "canonical_id": row.canonical_id,
        "purl": row.purl,
        "cpe": row.cpe,
        "aliases": row.aliases,
        "confidence": row.confidence,
        "rank": row.rank,
        "match_type": row.match_type,
        "match_score": row.match_score,
        "normalized_at": row.normalized_at,
        "metadata": row.metadata_json,
    }


def _vulnerability_mapping_row_to_dict(row: VulnerabilityMappingORM) -> Dict[str, Any]:
    return {
        "mapping_id": row.mapping_id,
        "normalized_id": row.normalized_id,
        "identification_id": row.identification_id,
        "record_id": row.record_id,
        "extraction_id": row.extraction_id,
        "canonical_component": row.canonical_component,
        "canonical_id": row.canonical_id,
        "version": row.version,
        "purl": row.purl,
        "cpe": row.cpe,
        "component_confidence": row.component_confidence,
        "vulnerability_id": row.vulnerability_id,
        "mapping_status": row.mapping_status,
        "match_method": row.match_method,
        "confidence": row.confidence,
        "evidence": row.evidence,
        "epss_score": row.epss_score,
        "epss_percentile": row.epss_percentile,
        "kev": bool(row.kev),
        "severity": row.severity,
        "published_at": row.published_at,
        "mapped_at": row.mapped_at,
        "version_match": None if row.version_match is None else bool(row.version_match),
        "dependency_conditions": row.dependency_conditions,
        "build_conditions": row.build_conditions,
        "runtime_conditions": row.runtime_conditions,
        "platform_conditions": row.platform_conditions,
        "backport_status": row.backport_status,
        "mapping_source": row.mapping_source,
        "mapping_source_snapshot": row.mapping_source_snapshot,
        "mapping_source_last_modified": row.mapping_source_last_modified,
        "mapping_reason": row.mapping_reason,
        "unresolved_conditions": row.unresolved_conditions,
        "metadata": row.metadata_json,
    }


def _firmware_timeline_row_to_dict(row: FirmwareTimelineORM) -> Dict[str, Any]:
    return {
        "timeline_id": row.timeline_id,
        "vendor": row.vendor,
        "product": row.product,
        "model": row.model,
        "release_count": row.release_count,
        "component_count": row.component_count,
        "first_release_date": row.first_release_date,
        "last_release_date": row.last_release_date,
        "built_at": row.built_at,
        "metadata": row.metadata_json,
    }


def _timeline_release_row_to_dict(row: FirmwareTimelineReleaseORM) -> Dict[str, Any]:
    return {
        "timeline_release_id": row.timeline_release_id,
        "timeline_id": row.timeline_id,
        "record_id": row.record_id,
        "sort_index": row.sort_index,
        "vendor": row.vendor,
        "product": row.product,
        "model": row.model,
        "firmware_version": row.firmware_version,
        "release_date": row.release_date,
        "collected_at": row.collected_at,
        "component_count": row.component_count,
        "metadata": row.metadata_json,
    }


def _component_lifecycle_row_to_dict(row: ComponentLifecycleORM) -> Dict[str, Any]:
    return {
        "lifecycle_id": row.lifecycle_id,
        "timeline_id": row.timeline_id,
        "canonical_id": row.canonical_id,
        "canonical_component": row.canonical_component,
        "first_seen": row.first_seen,
        "last_seen": row.last_seen,
        "introduced_record_id": row.introduced_record_id,
        "removed_record_id": row.removed_record_id,
        "removed_at": row.removed_at,
        "lifetime_days": row.lifetime_days,
        "versions": row.versions,
        "version_evolution": row.version_evolution,
        "events": row.events,
        "metadata": row.metadata_json,
    }


def _component_timeline_event_row_to_dict(row: ComponentTimelineEventORM) -> Dict[str, Any]:
    return {
        "event_id": row.event_id,
        "timeline_id": row.timeline_id,
        "lifecycle_id": row.lifecycle_id,
        "canonical_id": row.canonical_id,
        "canonical_component": row.canonical_component,
        "event_type": row.event_type,
        "record_id": row.record_id,
        "firmware_version": row.firmware_version,
        "release_date": row.release_date,
        "from_version": row.from_version,
        "to_version": row.to_version,
        "metadata": row.metadata_json,
    }


def _extraction_row_to_dict(row: FirmwareExtractionORM) -> Dict[str, Any]:
    return {
        "extraction_id": row.extraction_id,
        "record_id": row.record_id,
        "firmware_path": row.firmware_path,
        "firmware_sha256": row.firmware_sha256,
        "output_dir": row.output_dir,
        "extraction_status": row.extraction_status,
        "failure_reason": row.failure_reason,
        "filesystem_type": row.filesystem_type,
        "number_of_files": row.number_of_files,
        "extracted_size": row.extracted_size,
        "started_at": row.started_at,
        "finished_at": row.finished_at,
        "binwalk_used": bool(row.binwalk_used),
        "recursive_depth": row.recursive_depth,
        "tool_versions": row.tool_versions,
        "extracted_files_sample": row.extracted_files_sample,
        "metadata": row.metadata_json,
    }


def records_to_json_lines(records: Iterable[Dict[str, Any]]) -> str:
    return "\n".join(json.dumps(record, sort_keys=True) for record in records)
