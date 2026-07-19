# Semantic Graph and Provenance Support

The analysis separates the semantic graph used for measurement from provenance support rows.
The semantic graph contains explicit ComponentObservation nodes and one INSTANCE_OF edge per ComponentVersion identity.
The legacy multigraph path counts are retained as provenance support, not as unique scientific associations.

- RQ1 denominator: 57,370 firmware-component observation rows.
- RQ2 denominator: 4,333,084 deduplicated firmware-advisory pairs.
- Provenance support: 5,886,480 legacy MATCHES_ADVISORY paths.
