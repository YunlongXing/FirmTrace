CREATE TABLE collection_runs (
	run_id VARCHAR NOT NULL,
	plugin_name VARCHAR NOT NULL,
	vendor VARCHAR NOT NULL,
	started_at VARCHAR NOT NULL,
	finished_at VARCHAR,
	status VARCHAR NOT NULL,
	records_seen INTEGER NOT NULL,
	records_inserted INTEGER NOT NULL,
	records_updated INTEGER NOT NULL,
	duplicates_detected INTEGER NOT NULL,
	errors JSON NOT NULL,
	PRIMARY KEY (run_id)
);

CREATE INDEX ix_collection_runs_plugin_name ON collection_runs (plugin_name);
CREATE INDEX ix_collection_runs_vendor ON collection_runs (vendor);

CREATE TABLE collection_sources (
	source_id VARCHAR NOT NULL,
	run_id VARCHAR NOT NULL,
	plugin_name VARCHAR NOT NULL,
	vendor VARCHAR NOT NULL,
	source_url TEXT NOT NULL,
	retrieved_at VARCHAR NOT NULL,
	http_status INTEGER,
	content_type VARCHAR,
	content_sha256 VARCHAR(64),
	raw_excerpt TEXT,
	metadata JSON NOT NULL,
	PRIMARY KEY (source_id),
	CONSTRAINT uq_collection_sources_run_url UNIQUE (run_id, source_url),
	FOREIGN KEY(run_id) REFERENCES collection_runs (run_id)
);

CREATE INDEX ix_collection_sources_content_sha256 ON collection_sources (content_sha256);
CREATE INDEX ix_collection_sources_plugin_name ON collection_sources (plugin_name);
CREATE INDEX ix_collection_sources_run_id ON collection_sources (run_id);
CREATE INDEX ix_collection_sources_vendor ON collection_sources (vendor);

CREATE TABLE firmware_records (
	record_id VARCHAR NOT NULL,
	vendor VARCHAR NOT NULL,
	product VARCHAR NOT NULL,
	model VARCHAR NOT NULL,
	firmware_version VARCHAR NOT NULL,
	release_date VARCHAR,
	download_url TEXT NOT NULL,
	sha256 VARCHAR(64),
	file_size INTEGER,
	collected_at VARCHAR NOT NULL,
	source_type VARCHAR NOT NULL,
	source_url TEXT,
	source_id VARCHAR,
	plugin_name VARCHAR,
	duplicate_of_record_id VARCHAR,
	provenance JSON NOT NULL,
	raw_metadata JSON NOT NULL,
	PRIMARY KEY (record_id),
	UNIQUE (download_url),
	FOREIGN KEY(source_id) REFERENCES collection_sources (source_id),
	FOREIGN KEY(duplicate_of_record_id) REFERENCES firmware_records (record_id)
);

CREATE INDEX ix_firmware_records_collected_at ON firmware_records (collected_at);
CREATE INDEX ix_firmware_records_duplicate_of_record_id ON firmware_records (duplicate_of_record_id);
CREATE INDEX ix_firmware_records_firmware_version ON firmware_records (firmware_version);
CREATE INDEX ix_firmware_records_model ON firmware_records (model);
CREATE INDEX ix_firmware_records_plugin_name ON firmware_records (plugin_name);
CREATE INDEX ix_firmware_records_product ON firmware_records (product);
CREATE INDEX ix_firmware_records_release_date ON firmware_records (release_date);
CREATE INDEX ix_firmware_records_sha256 ON firmware_records (sha256);
CREATE INDEX ix_firmware_records_source_id ON firmware_records (source_id);
CREATE INDEX ix_firmware_records_vendor ON firmware_records (vendor);
CREATE INDEX ix_firmware_vendor_product_model ON firmware_records (vendor, product, model);
CREATE INDEX ix_firmware_vendor_release_date ON firmware_records (vendor, release_date);

CREATE TABLE firmware_duplicates (
	duplicate_id VARCHAR NOT NULL,
	canonical_record_id VARCHAR NOT NULL,
	duplicate_record_id VARCHAR NOT NULL,
	reason VARCHAR NOT NULL,
	detected_at VARCHAR NOT NULL,
	evidence JSON NOT NULL,
	PRIMARY KEY (duplicate_id),
	FOREIGN KEY(canonical_record_id) REFERENCES firmware_records (record_id),
	FOREIGN KEY(duplicate_record_id) REFERENCES firmware_records (record_id)
);

CREATE INDEX ix_firmware_duplicates_canonical_record_id ON firmware_duplicates (canonical_record_id);
CREATE UNIQUE INDEX ix_firmware_duplicates_duplicate_record_id ON firmware_duplicates (duplicate_record_id);

CREATE TABLE firmware_extractions (
	extraction_id VARCHAR NOT NULL,
	record_id VARCHAR,
	firmware_path TEXT NOT NULL,
	firmware_sha256 VARCHAR(64),
	output_dir TEXT,
	extraction_status VARCHAR NOT NULL,
	failure_reason TEXT,
	filesystem_type VARCHAR NOT NULL,
	number_of_files INTEGER NOT NULL,
	extracted_size INTEGER NOT NULL,
	started_at VARCHAR NOT NULL,
	finished_at VARCHAR NOT NULL,
	binwalk_used INTEGER NOT NULL,
	recursive_depth INTEGER NOT NULL,
	tool_versions JSON NOT NULL,
	extracted_files_sample JSON NOT NULL,
	metadata JSON NOT NULL,
	PRIMARY KEY (extraction_id),
	FOREIGN KEY(record_id) REFERENCES firmware_records (record_id)
);

CREATE INDEX ix_extractions_record_started ON firmware_extractions (record_id, started_at);
CREATE INDEX ix_extractions_status_filesystem ON firmware_extractions (extraction_status, filesystem_type);
CREATE INDEX ix_firmware_extractions_extraction_status ON firmware_extractions (extraction_status);
CREATE INDEX ix_firmware_extractions_filesystem_type ON firmware_extractions (filesystem_type);
CREATE INDEX ix_firmware_extractions_finished_at ON firmware_extractions (finished_at);
CREATE INDEX ix_firmware_extractions_firmware_sha256 ON firmware_extractions (firmware_sha256);
CREATE INDEX ix_firmware_extractions_record_id ON firmware_extractions (record_id);
CREATE INDEX ix_firmware_extractions_started_at ON firmware_extractions (started_at);

CREATE TABLE component_identifications (
	identification_id VARCHAR NOT NULL,
	record_id VARCHAR,
	extraction_id VARCHAR,
	source_root TEXT,
	component_name VARCHAR NOT NULL,
	version VARCHAR NOT NULL,
	confidence FLOAT NOT NULL,
	detected_at VARCHAR NOT NULL,
	evidence JSON NOT NULL,
	metadata JSON NOT NULL,
	PRIMARY KEY (identification_id),
	FOREIGN KEY(record_id) REFERENCES firmware_records (record_id),
	FOREIGN KEY(extraction_id) REFERENCES firmware_extractions (extraction_id)
);

CREATE INDEX ix_component_extraction_confidence ON component_identifications (extraction_id, confidence);
CREATE INDEX ix_component_identifications_component_name ON component_identifications (component_name);
CREATE INDEX ix_component_identifications_confidence ON component_identifications (confidence);
CREATE INDEX ix_component_identifications_detected_at ON component_identifications (detected_at);
CREATE INDEX ix_component_identifications_extraction_id ON component_identifications (extraction_id);
CREATE INDEX ix_component_identifications_record_id ON component_identifications (record_id);
CREATE INDEX ix_component_identifications_version ON component_identifications (version);
CREATE INDEX ix_component_record_name_version ON component_identifications (record_id, component_name, version);

CREATE TABLE normalized_components (
	normalized_id VARCHAR NOT NULL,
	identification_id VARCHAR,
	record_id VARCHAR,
	extraction_id VARCHAR,
	raw_name VARCHAR NOT NULL,
	raw_version VARCHAR,
	canonical_component VARCHAR NOT NULL,
	canonical_id VARCHAR NOT NULL,
	purl TEXT,
	cpe TEXT,
	aliases JSON NOT NULL,
	confidence FLOAT NOT NULL,
	rank INTEGER NOT NULL,
	match_type VARCHAR NOT NULL,
	match_score FLOAT NOT NULL,
	normalized_at VARCHAR NOT NULL,
	metadata JSON NOT NULL,
	PRIMARY KEY (normalized_id),
	FOREIGN KEY(identification_id) REFERENCES component_identifications (identification_id),
	FOREIGN KEY(record_id) REFERENCES firmware_records (record_id),
	FOREIGN KEY(extraction_id) REFERENCES firmware_extractions (extraction_id)
);

CREATE INDEX ix_normalized_components_canonical_component ON normalized_components (canonical_component);
CREATE INDEX ix_normalized_components_canonical_id ON normalized_components (canonical_id);
CREATE INDEX ix_normalized_components_confidence ON normalized_components (confidence);
CREATE INDEX ix_normalized_components_extraction_id ON normalized_components (extraction_id);
CREATE INDEX ix_normalized_components_identification_id ON normalized_components (identification_id);
CREATE INDEX ix_normalized_components_match_type ON normalized_components (match_type);
CREATE INDEX ix_normalized_components_normalized_at ON normalized_components (normalized_at);
CREATE INDEX ix_normalized_components_rank ON normalized_components (rank);
CREATE INDEX ix_normalized_components_raw_name ON normalized_components (raw_name);
CREATE INDEX ix_normalized_components_raw_version ON normalized_components (raw_version);
CREATE INDEX ix_normalized_components_record_id ON normalized_components (record_id);
CREATE INDEX ix_normalized_identification_rank ON normalized_components (identification_id, rank);
CREATE INDEX ix_normalized_raw_canonical ON normalized_components (raw_name, canonical_id);
CREATE INDEX ix_normalized_record_canonical ON normalized_components (record_id, canonical_id);

CREATE TABLE vulnerability_mappings (
	mapping_id VARCHAR NOT NULL,
	normalized_id VARCHAR,
	identification_id VARCHAR,
	record_id VARCHAR,
	extraction_id VARCHAR,
	canonical_component VARCHAR NOT NULL,
	canonical_id VARCHAR NOT NULL,
	version VARCHAR NOT NULL,
	purl TEXT,
	cpe TEXT,
	component_confidence FLOAT NOT NULL,
	vulnerability_id VARCHAR NOT NULL,
	mapping_status VARCHAR NOT NULL,
	match_method VARCHAR NOT NULL,
	confidence FLOAT NOT NULL,
	evidence JSON NOT NULL,
	epss_score FLOAT,
	epss_percentile FLOAT,
	kev INTEGER NOT NULL,
	severity VARCHAR,
	published_at VARCHAR,
	mapped_at VARCHAR NOT NULL,
	metadata JSON NOT NULL,
	PRIMARY KEY (mapping_id),
	FOREIGN KEY(normalized_id) REFERENCES normalized_components (normalized_id),
	FOREIGN KEY(identification_id) REFERENCES component_identifications (identification_id),
	FOREIGN KEY(record_id) REFERENCES firmware_records (record_id),
	FOREIGN KEY(extraction_id) REFERENCES firmware_extractions (extraction_id)
);

CREATE INDEX ix_vuln_component_version ON vulnerability_mappings (canonical_id, version);
CREATE INDEX ix_vuln_normalized_cve ON vulnerability_mappings (normalized_id, vulnerability_id);
CREATE INDEX ix_vuln_status_confidence ON vulnerability_mappings (mapping_status, confidence);
CREATE INDEX ix_vulnerability_mappings_canonical_component ON vulnerability_mappings (canonical_component);
CREATE INDEX ix_vulnerability_mappings_canonical_id ON vulnerability_mappings (canonical_id);
CREATE INDEX ix_vulnerability_mappings_confidence ON vulnerability_mappings (confidence);
CREATE INDEX ix_vulnerability_mappings_extraction_id ON vulnerability_mappings (extraction_id);
CREATE INDEX ix_vulnerability_mappings_identification_id ON vulnerability_mappings (identification_id);
CREATE INDEX ix_vulnerability_mappings_kev ON vulnerability_mappings (kev);
CREATE INDEX ix_vulnerability_mappings_mapped_at ON vulnerability_mappings (mapped_at);
CREATE INDEX ix_vulnerability_mappings_mapping_status ON vulnerability_mappings (mapping_status);
CREATE INDEX ix_vulnerability_mappings_match_method ON vulnerability_mappings (match_method);
CREATE INDEX ix_vulnerability_mappings_normalized_id ON vulnerability_mappings (normalized_id);
CREATE INDEX ix_vulnerability_mappings_published_at ON vulnerability_mappings (published_at);
CREATE INDEX ix_vulnerability_mappings_record_id ON vulnerability_mappings (record_id);
CREATE INDEX ix_vulnerability_mappings_severity ON vulnerability_mappings (severity);
CREATE INDEX ix_vulnerability_mappings_version ON vulnerability_mappings (version);
CREATE INDEX ix_vulnerability_mappings_vulnerability_id ON vulnerability_mappings (vulnerability_id);

CREATE TABLE firmware_timelines (
	timeline_id VARCHAR NOT NULL,
	vendor VARCHAR NOT NULL,
	product VARCHAR NOT NULL,
	model VARCHAR,
	release_count INTEGER NOT NULL,
	component_count INTEGER NOT NULL,
	first_release_date VARCHAR,
	last_release_date VARCHAR,
	built_at VARCHAR NOT NULL,
	metadata JSON NOT NULL,
	PRIMARY KEY (timeline_id)
);

CREATE INDEX ix_firmware_timelines_built_at ON firmware_timelines (built_at);
CREATE INDEX ix_firmware_timelines_first_release_date ON firmware_timelines (first_release_date);
CREATE INDEX ix_firmware_timelines_last_release_date ON firmware_timelines (last_release_date);
CREATE INDEX ix_firmware_timelines_model ON firmware_timelines (model);
CREATE INDEX ix_firmware_timelines_product ON firmware_timelines (product);
CREATE INDEX ix_firmware_timelines_vendor ON firmware_timelines (vendor);
CREATE INDEX ix_timeline_product ON firmware_timelines (vendor, product, model);

CREATE TABLE firmware_timeline_releases (
	timeline_release_id VARCHAR NOT NULL,
	timeline_id VARCHAR NOT NULL,
	record_id VARCHAR NOT NULL,
	sort_index INTEGER NOT NULL,
	vendor VARCHAR NOT NULL,
	product VARCHAR NOT NULL,
	model VARCHAR NOT NULL,
	firmware_version VARCHAR NOT NULL,
	release_date VARCHAR,
	collected_at VARCHAR,
	component_count INTEGER NOT NULL,
	metadata JSON NOT NULL,
	PRIMARY KEY (timeline_release_id),
	FOREIGN KEY(timeline_id) REFERENCES firmware_timelines (timeline_id),
	FOREIGN KEY(record_id) REFERENCES firmware_records (record_id)
);

CREATE INDEX ix_firmware_timeline_releases_record_id ON firmware_timeline_releases (record_id);
CREATE INDEX ix_firmware_timeline_releases_release_date ON firmware_timeline_releases (release_date);
CREATE INDEX ix_firmware_timeline_releases_sort_index ON firmware_timeline_releases (sort_index);
CREATE INDEX ix_firmware_timeline_releases_timeline_id ON firmware_timeline_releases (timeline_id);

CREATE TABLE component_lifecycles (
	lifecycle_id VARCHAR NOT NULL,
	timeline_id VARCHAR NOT NULL,
	canonical_id VARCHAR NOT NULL,
	canonical_component VARCHAR NOT NULL,
	first_seen VARCHAR,
	last_seen VARCHAR,
	introduced_record_id VARCHAR NOT NULL,
	removed_record_id VARCHAR,
	removed_at VARCHAR,
	lifetime_days INTEGER,
	versions JSON NOT NULL,
	version_evolution JSON NOT NULL,
	events JSON NOT NULL,
	metadata JSON NOT NULL,
	PRIMARY KEY (lifecycle_id),
	FOREIGN KEY(timeline_id) REFERENCES firmware_timelines (timeline_id),
	FOREIGN KEY(introduced_record_id) REFERENCES firmware_records (record_id),
	FOREIGN KEY(removed_record_id) REFERENCES firmware_records (record_id)
);

CREATE INDEX ix_component_lifecycles_canonical_component ON component_lifecycles (canonical_component);
CREATE INDEX ix_component_lifecycles_canonical_id ON component_lifecycles (canonical_id);
CREATE INDEX ix_component_lifecycles_first_seen ON component_lifecycles (first_seen);
CREATE INDEX ix_component_lifecycles_introduced_record_id ON component_lifecycles (introduced_record_id);
CREATE INDEX ix_component_lifecycles_last_seen ON component_lifecycles (last_seen);
CREATE INDEX ix_component_lifecycles_lifetime_days ON component_lifecycles (lifetime_days);
CREATE INDEX ix_component_lifecycles_removed_at ON component_lifecycles (removed_at);
CREATE INDEX ix_component_lifecycles_removed_record_id ON component_lifecycles (removed_record_id);
CREATE INDEX ix_component_lifecycles_timeline_id ON component_lifecycles (timeline_id);
CREATE INDEX ix_lifecycle_timeline_component ON component_lifecycles (timeline_id, canonical_id);

CREATE TABLE component_timeline_events (
	event_id VARCHAR NOT NULL,
	timeline_id VARCHAR NOT NULL,
	lifecycle_id VARCHAR NOT NULL,
	canonical_id VARCHAR NOT NULL,
	canonical_component VARCHAR NOT NULL,
	event_type VARCHAR NOT NULL,
	record_id VARCHAR NOT NULL,
	firmware_version VARCHAR NOT NULL,
	release_date VARCHAR,
	from_version VARCHAR,
	to_version VARCHAR,
	metadata JSON NOT NULL,
	PRIMARY KEY (event_id),
	FOREIGN KEY(timeline_id) REFERENCES firmware_timelines (timeline_id),
	FOREIGN KEY(lifecycle_id) REFERENCES component_lifecycles (lifecycle_id),
	FOREIGN KEY(record_id) REFERENCES firmware_records (record_id)
);

CREATE INDEX ix_component_timeline_events_canonical_component ON component_timeline_events (canonical_component);
CREATE INDEX ix_component_timeline_events_canonical_id ON component_timeline_events (canonical_id);
CREATE INDEX ix_component_timeline_events_event_type ON component_timeline_events (event_type);
CREATE INDEX ix_component_timeline_events_lifecycle_id ON component_timeline_events (lifecycle_id);
CREATE INDEX ix_component_timeline_events_record_id ON component_timeline_events (record_id);
CREATE INDEX ix_component_timeline_events_release_date ON component_timeline_events (release_date);
CREATE INDEX ix_component_timeline_events_timeline_id ON component_timeline_events (timeline_id);
CREATE INDEX ix_timeline_event_component_type ON component_timeline_events (timeline_id, canonical_id, event_type);
