# Evaluation and Ablation

This document records the reproducible evaluation artifacts used to qualify the
FIRMTRACE measurement pipeline.

## Component Identification Precision

Phase 3 component identification is evaluated with a stratified sample of
component evidence rows. The reviewer sees the proposed component name, version,
confidence, evidence types, and a bounded evidence excerpt.

Generate a sample:

```bash
PYTHONPATH=src python3 scripts/component_identification_llm_eval.py sample \
  --identifications-csv reports/component_identification/run/component_identifications.csv \
  --output-dir reports/component_identification/eval_120 \
  --sample-size 120 \
  --per-vendor 35 \
  --per-component 20
```

Run an LLM-assisted reviewer:

```bash
PYTHONPATH=src python3 scripts/component_identification_llm_eval.py annotate \
  --sample-file reports/component_identification/eval_120/component_identification_llm_sample.jsonl \
  --output-dir reports/component_identification/eval_120 \
  --provider openai \
  --model gpt-4.1-mini \
  --request-delay-seconds 0.5
```

For live API runs, prefer the resumable batch wrapper. It splits the sample,
applies a wall-clock limit per chunk, retries timed-out chunks at single-row
granularity, and then merges annotations, prompts, metrics, and chunk status:

```bash
PYTHONPATH=src python3 scripts/run_llm_annotation_batches.py component \
  --sample-file reports/component_identification/eval_120/component_identification_llm_sample.jsonl \
  --output-dir reports/component_identification/eval_120_batched \
  --provider openai \
  --model gpt-4.1-mini \
  --batch-size 5 \
  --request-delay-seconds 0.5 \
  --timeout 60 \
  --chunk-timeout-seconds 180
```

The output metrics include:

- `component_identification_precision`: accepted divided by decided samples
- `component_name_precision`: samples where the component name is supported
- `component_version_precision`: samples where the version or unknown-version
  state is supported

Rows marked `uncertain` are reported but excluded from decided precision.

## Normalization Precision

Phase 4 normalization uses the existing gold-sample and LLM reviewer pipeline:

```bash
firmtrace normalization-gold-sample \
  --normalized-run-dir reports/component_normalization/run \
  --output-dir reports/component_normalization/eval_120 \
  --sample-size 120

firmtrace normalization-llm-annotate \
  --gold-sample-dir reports/component_normalization/eval_120 \
  --output-dir reports/component_normalization/llm_eval_120 \
  --provider openai \
  --model gpt-4.1-mini

firmtrace normalization-eval \
  --predictions reports/component_normalization/llm_eval_120/normalization_llm_eval_predictions_decided.jsonl \
  --gold reports/component_normalization/llm_eval_120/normalization_llm_eval_gold.jsonl
```

The primary reported metric is top-1 normalization precision on decided samples.

## Vulnerability Mapping Precision

Phase 5 vulnerability mapping is evaluated with a sampled review packet:

```bash
firmtrace vulnerability-gold-sample \
  --vulnerability-mapping-dir reports/vulnerability_mapping/run \
  --output-dir reports/vulnerability_mapping/gold_120 \
  --sample-size 120

firmtrace vulnerability-review-pack \
  --gold-sample-dir reports/vulnerability_mapping/gold_120 \
  --output-dir reports/vulnerability_mapping/review_120

firmtrace vulnerability-llm-annotate \
  --review-packet-dir reports/vulnerability_mapping/review_120 \
  --output-dir reports/vulnerability_mapping/llm_eval_120 \
  --provider openai \
  --model gpt-4.1-mini

firmtrace vulnerability-eval \
  --predictions reports/vulnerability_mapping/llm_eval_120/vulnerability_llm_eval_predictions_decided.jsonl \
  --gold reports/vulnerability_mapping/llm_eval_120/vulnerability_llm_eval_gold.jsonl
```

For live API runs, the same resumable wrapper can annotate the review packet in
small chunks:

```bash
PYTHONPATH=src python3 scripts/run_llm_annotation_batches.py vulnerability \
  --review-packet-dir reports/vulnerability_mapping/review_120 \
  --output-dir reports/vulnerability_mapping/llm_eval_120_batched \
  --provider openai \
  --model gpt-4.1-mini \
  --batch-size 5 \
  --request-delay-seconds 0.5 \
  --timeout 60 \
  --chunk-timeout-seconds 180
```

The precision-oriented evaluation uses `CONFIRMED` mappings. Potential mappings
are retained for sensitivity analysis but are not part of the default confirmed
view.

## Confirmed vs Potential Sensitivity

To estimate the upper bound introduced by `POTENTIAL` mappings, run Phase 6,
Phase 7, and Phase 8 twice:

- `--mapping-status CONFIRMED`
- `--mapping-status ALL`

Compare the resulting timeline and graph summaries:

- vulnerability mapping rows used
- patch-delay rows
- unpatched rows
- firmware-CVE index rows
- CVE nodes
- affected-by edges

This ablation should be reported as a sensitivity table rather than merged into
the precision-oriented default results.
