# Product Key and Comparability Specification

Product keys use vendor, canonical product, model, hardware revision, region, and release branch when those fields are available.
Unknown branch fields are not treated as proof of comparability. Two releases are comparable only when known fields agree and no known branch, hardware-revision, or region conflict is present.

## Transition comparability

1. Both releases must have dated release records.
2. Same-day releases are merged into an order-unknown state for directional transition claims.
3. A known hardware, region, or branch conflict makes the pair non-comparable.
4. Unknown fields may be bridged only when vendor/product/model agree and component evidence is otherwise consistent.
5. Partial extraction, missing component evidence, or known-to-unknown version changes are not range-exit evidence.
