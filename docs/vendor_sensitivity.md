# Vendor Sensitivity Artifacts

The vendor sensitivity runner measures how much the FIRMTRACE results depend on
large vendors in the dataset.

It consumes frozen Phase 6 and Phase 7 artifacts:

- `timeline_releases.csv`
- `component_version_evolution.csv`
- `firmware_cve_index.csv`

Run:

```bash
firmtrace vendor-sensitivity-artifact-run \
  --timeline-run-dir reports/timelines/<run> \
  --graph-run-dir reports/propagation_graph/<run> \
  --output-dir reports/vendor_sensitivity/<run> \
  --top-n 25
```

For an evaluation-ready balanced sensitivity run, exclude vendors that are too
small to support a meaningful per-vendor cap:

```bash
firmtrace vendor-sensitivity-artifact-run \
  --timeline-run-dir reports/timelines/<run> \
  --graph-run-dir reports/propagation_graph/<run> \
  --output-dir reports/vendor_sensitivity/<run>_balanced50 \
  --min-balanced-vendor-firmware 50 \
  --per-vendor-limit 50 \
  --top-n 25
```

Outputs:

- `vendor_dominance_summary.csv`: firmware, component-observation, and CVE-row
  share by vendor.
- `leave_one_vendor_out.csv`: top component and top vulnerability after removing
  each vendor in turn.
- `vendor_balanced_component_reuse.csv`: component reuse after sampling the same
  number of firmware releases per vendor.
- `vendor_balanced_vulnerability_propagation.csv`: vulnerability propagation
  after the same vendor-balanced sampling.

`--min-balanced-vendor-firmware` only affects the balanced sample. The dominance
table and leave-one-vendor-out table still include every vendor present in the
input artifacts.

Use this artifact to qualify RQ1, RQ2, and RQ5 when one vendor contributes a
large share of firmware releases or CVE rows.
