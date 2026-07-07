# Component Normalization

## Goal

Phase 4 maps raw component names from confidence-aware identification into
canonical component identities:

```text
raw name -> canonical component -> PURL -> CPE
```

The normalizer never discards aliases. Every output candidate includes the
observed raw name, all known aliases for the canonical component, confidence,
rank, and match rationale.

## Output

`NormalizedComponent` contains:

- `raw_name`
- `raw_version`
- `canonical_component`
- `canonical_id`
- `purl`
- `cpe`
- `aliases`
- `confidence`
- `rank`
- `match_type`
- `match_score`
- `identification_id`
- `record_id`
- `extraction_id`
- `metadata`

Example:

```json
{
  "raw_name": "libssl.so",
  "raw_version": "1.0.1u",
  "canonical_component": "OpenSSL",
  "canonical_id": "component:openssl",
  "purl": "pkg:generic/openssl@1.0.1u",
  "cpe": "cpe:2.3:a:openssl:openssl:1.0.1u:*:*:*:*:*:*:*",
  "aliases": ["OpenSSL", "openssl", "libssl", "libssl.so", "libcrypto"],
  "confidence": 0.995,
  "rank": 1,
  "match_type": "exact_alias"
}
```

## Alias Database

The built-in alias database covers common IoT firmware components, including:

- OpenSSL
- BusyBox
- zlib
- Dropbear SSH
- curl
- OpenSSH
- nginx
- lighttpd
- mbedTLS
- SQLite
- uClibc
- dnsmasq
- hostapd
- wpa_supplicant
- iptables
- PPP/pppd
- miniupnpd
- libxml2
- Expat
- Linux kernel
- libpcap
- wolfSSL/CyaSSL
- Samba
- Avahi
- NTP
- OpenVPN

Each alias entry stores:

- canonical component name
- canonical component ID
- alias list
- PURL type and name
- CPE vendor and product
- CPE part (`a` by default; `o` for Linux kernel)
- ecosystem metadata

The database supports exact alias lookup and can be extended from JSON with the
same fields.

## Fuzzy Matching

When exact alias lookup fails, the normalizer uses string similarity over all
known aliases and returns multiple ranked candidates. This is important for IoT
firmware because path-derived or string-derived names are often truncated,
misspelled, or vendor-modified.

Match types:

- `exact_alias`: exact normalized alias match
- `fuzzy_alias`: fuzzy alias candidate
- `unknown`: no candidate above threshold

## CLI

Normalize one raw component:

```bash
firmtrace normalize-component libssl.so --version 1.0.1u
```

Normalize stored component identifications:

```bash
firmtrace --db data/firmtrace.sqlite normalize-components \
  --top-k 3 \
  --min-confidence 0.7
```

Normalize a Phase 3 component-identification run artifact:

```bash
firmtrace normalize-component-run \
  --run-dir reports/component_identification/full_run_precision8_sharded_merged_20260604 \
  --output-dir reports/component_normalization/full_run_precision8_normalized_20260605 \
  --name full_run_precision8_normalized_20260605 \
  --top-k 3
```

This artifact-level command is the preferred path for large experiments because
the Phase 3 full baseline is already stored as JSONL/CSV run outputs. It writes:

- `normalized_components.jsonl` / `.csv`: all ranked normalization candidates
- `normalized_top1_components.jsonl` / `.csv`: best candidate per component
  identification row, suitable for Phase 5 CVE mapping
- `normalization_unmatched.csv`: component names with no alias or fuzzy
  candidate
- `normalization_coverage_by_vendor.csv`
- `normalization_coverage_by_component.csv`
- `normalized_top_components.csv`
- `normalization_alias_database.json`: the exact alias database used for the
  run
- `normalization_run_summary.json` / `.md`

Rows preserve the original `raw_name`, `raw_version`, source firmware
provenance, all canonical aliases as `aliases_json`, match type, rank,
confidence, PURL, and CPE. `raw_version = "unknown"` remains visible in the
row, but the generated PURL/CPE omit a concrete version value so downstream CVE
mapping does not accidentally treat `unknown` as an upstream release.

List stored normalized components:

```bash
firmtrace --db data/firmtrace.sqlite normalized-component-list --limit 20
```

Evaluate normalization predictions:

```bash
firmtrace normalization-eval \
  --predictions predictions.jsonl \
  --gold gold.jsonl \
  --confidence-threshold 0.7
```

Generate a manual gold sample from the normalized full run:

```bash
firmtrace normalization-gold-sample \
  --normalized-run-dir reports/component_normalization/full_run_precision8_normalized_20260605 \
  --output-dir reports/component_normalization/full_run_precision8_gold_sample_20260605 \
  --name full_run_precision8_gold_sample_20260605 \
  --sample-size 200 \
  --per-vendor 20 \
  --per-component 20 \
  --seed 1337
```

The sample CSV is designed for manual annotation. Fill:

- `gold_canonical_component`
- `gold_canonical_id`
- `decision`
- `notes`

Then convert the accepted gold rows into the `normalization-eval` input shape
(`sample_id`, `canonical_id`) for publication precision/recall. The automatic
silver alias consistency check is useful for pipeline QA, but it is not a
substitute for a manually reviewed gold set.

Generate LLM-assisted pseudo-human annotations for the normalization sample:

```bash
firmtrace normalization-llm-annotate \
  --gold-sample-dir reports/component_normalization/full_run_precision8_gold_sample_20260605 \
  --output-dir reports/component_normalization/full_run_precision8_normalization_llm_annotation_20260605 \
  --name full_run_precision8_normalization_llm_annotation_20260605 \
  --provider openai \
  --model gpt-5.2 \
  --request-delay-seconds 0.5
```

The OpenAI provider reads `OPENAI_API_KEY` from the environment unless
`--api-key` is supplied. Do not commit API keys or write them into experiment
logs. Use `--provider dry-run` to create prompt queues without calling an LLM,
`--provider fixture` for deterministic tests, and `--provider heuristic` only as
a non-LLM fallback sanity check.

LLM annotation outputs:

- `normalization_llm_annotations.jsonl` / `.csv`
- `normalization_llm_prompts.jsonl`
- `normalization_llm_eval_gold.jsonl` / `.csv`
- `normalization_llm_eval_predictions_decided.jsonl` / `.csv`
- `normalization_llm_annotation_summary.json` / `.md`

Rows with `llm_decision = uncertain` are excluded from the decided evaluation
files. The summary reports `estimated_top1_acceptance`, which should be
described as LLM-assisted audit evidence rather than a human gold result.

The standalone script and installed entry point expose the same metric:

```bash
PYTHONPATH=src python3 scripts/normalization_metrics.py \
  --predictions predictions.jsonl \
  --gold gold.jsonl
```

## Evaluation Metrics

Gold rows require:

- `sample_id`
- `canonical_id`

Prediction rows require:

- `sample_id`
- `canonical_id`

Recommended prediction fields:

- `rank`
- `confidence`

The evaluator reports:

- `normalization_precision`
- `normalization_recall`
- `top1_precision`
- `top1_recall`
- `topk_recall`
- `true_positives`
- `false_positives`
- `false_negatives`
- `evaluated_samples`
