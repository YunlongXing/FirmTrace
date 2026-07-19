# Comparability Predicate

`comparable(prev, next)` is true only when all of the following predicates hold:

1. The canonical vendor, product, and model agree.
2. There is no hardware-revision conflict.
3. There is no region conflict.
4. There is no branch conflict.
5. When branch, hardware, or region fields are unknown, positive equivalence evidence is required before a directional transition is emitted.
6. The releases have usable chronological order; same-day records are order-unknown unless vendor-specific ordering has been validated.
7. Extraction and component evidence are comparable; known-to-unknown version changes and partial extraction are not range-exit evidence.
