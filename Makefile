PYTHON ?= python3
PYTEST ?= $(PYTHON) -m pytest

.PHONY: test test-core lint-results smoke

test:
	$(PYTEST)

test-core:
	$(PYTEST) \
		tests/test_schema.py \
		tests/test_ids.py \
		tests/test_collection_records.py \
		tests/test_collectors.py \
		tests/test_extraction_detection.py \
		tests/test_components_extractors.py \
		tests/test_normalization.py \
		tests/test_vulnerabilities_mapper.py \
		tests/test_timelines_builder.py \
		tests/test_propagation_graph.py

lint-results:
	$(PYTHON) -m json.tool results/snapshot_manifest.json >/dev/null
	$(PYTHON) -m json.tool results/artifact_manifest.json >/dev/null

smoke: test-core lint-results
