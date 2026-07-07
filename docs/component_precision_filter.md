# Component Precision Filter

Phase 3 component identification is recall-oriented: it uses package metadata,
ELF metadata, binary strings, symbol signatures, and file paths.  Before Phase 5
vulnerability mapping, FIRMTRACE applies a precision-oriented filter to avoid
turning weak version evidence into large false-positive CVE expansions.

The filter reads:

- `component_identifications.jsonl` from a Phase 3 run.
- `normalized_components.jsonl` and `normalized_top1_components.jsonl` from a
  Phase 4 normalization run.

It writes a drop-in replacement normalization artifact directory.  Downstream
Phase 5 commands can use that directory exactly like a normal
`normalize-component-run` output.

## Rules

The filter has two actions:

- `drop`: remove the normalized row because the component mention is likely from
  a reference database rather than installed firmware content.
- `demote_version`: keep the component row for reuse analysis, but replace the
  version with `unknown` so Phase 5 skips version-specific CVE queries.

Default rules:

- Drop versioned rows whose version evidence comes only from known reference
  databases such as `nmap-os-db` or `nmap-service-probes`.
- Demote ABI/symbol-version tags, including `LIBXML2_2.x`, `OpenSSH_3.x`, and
  `expat_2.x`.
- Demote hostname/domain-like version-string noise such as
  `1.mcs.anl.gov` and dotted constants such as `1.default.constants`.
- Demote documentation-only version evidence from changelogs, README files,
  release notes, and documentation trees.
- Demote version strings that contain security-advisory tokens such as
  `CVE-2022`, `security`, or `advisory`; these are usually text spans from
  vulnerability notices rather than package versions.
- Demote high-impact library rows when the claimed version conflicts with
  SONAME evidence from the same firmware, for example OpenSSL evidence claiming
  `1.0.1f` while file paths show `libssl.so.1.1` or `libcrypto.so.1.1`.
- Demote weak multi-version fanout for high-risk components
  (`libxml2`, `OpenVPN`, `OpenSSH` by default) when one firmware/component has
  more than three distinct version claims and no package metadata or versioned
  file-path evidence.

Package metadata and versioned file-path evidence remain strong evidence and are
not demoted by the fanout rule.

## CLI

```bash
firmtrace component-precision-filter-run \
  --normalized-run-dir reports/component_normalization/run \
  --component-run-dir reports/component_identification/run \
  --output-dir reports/component_normalization/run_precision_filtered \
  --name run_precision_filtered
```

Useful sensitivity flags:

```bash
firmtrace component-precision-filter-run \
  --normalized-run-dir reports/component_normalization/run \
  --component-run-dir reports/component_identification/run \
  --output-dir reports/component_normalization/run_keep_abi_tags \
  --keep-abi-tags
```

The fanout component set can be overridden:

```bash
firmtrace component-precision-filter-run \
  --normalized-run-dir reports/component_normalization/run \
  --component-run-dir reports/component_identification/run \
  --output-dir reports/component_normalization/run_custom_fanout \
  --fanout-component libxml2 \
  --fanout-component OpenVPN
```

## Outputs

- `normalized_components.jsonl` / `.csv`: filtered normalized candidates.
- `normalized_top1_components.jsonl` / `.csv`: filtered top-1 rows for Phase 5.
- `component_precision_filter_audit.csv`: every dropped or demoted top-1 row.
- `normalization_coverage_by_vendor.csv`: vendor coverage after filtering.
- `normalization_coverage_by_component.csv`: component coverage after filtering.
- `normalized_top_components.csv`: component/version reuse after filtering.
- `component_precision_filter_summary.json` / `.md`: run metadata and counts.

## Interpretation

This filter is intentionally precision-oriented.  It may under-count some
component versions, but it reduces false CVE propagation caused by ABI tags,
compatibility strings, and reference databases embedded in firmware images.  The
audit file supports reviewer inspection and ablation studies.

## Validation Error Taxonomy

The Phase 3 validation audit groups rejected component identifications into
actionable classes:

- `soname_version_conflict`: binary/library names indicate a different ABI or
  major version than the extracted string.
- `version_string_noise`: the extracted token is not a software version, such
  as a domain name, constant name, or unrelated dotted identifier.
- `abi_tag`: the token is a symbol-version namespace rather than the component
  package version.
- `path_heuristic_misattribution`: a path mention names a component but does
  not prove that the component is installed.
- `firmware_version_leakage`: the firmware release version was accidentally
  used as the component version.

Use `scripts/audit_validation_errors.py` on LLM or manual validation outputs to
produce appendix-ready reason tables:

```bash
PYTHONPATH=src python3 scripts/audit_validation_errors.py \
  --component-validation-dir reports/evaluation/llm_validation/<component-run> \
  --vulnerability-validation-dir reports/evaluation/llm_validation/<vulnerability-run> \
  --output-dir reports/validation/<run>_validation_error_audit
```
