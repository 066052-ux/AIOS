# M021 — Evidence conflict resolution and dynamic reconciliation

## API
`reconcile_evidence(previous_records, current_records, ...)` compares two explicit evidence snapshots by stable `evidence_id`, reports added/removed/changed records, detects opposing supports/refutes stances for the same claim, and emits deterministic review events.

Optional `as_of` plus `freshness_days_by_domain` enables caller-policy-based freshness checks. Optional `source_priority` reports caller-supplied source ordering without treating it as truth or a calibrated reliability score.

## Safety and lifecycle
- Conflicts are surfaced, not automatically resolved by majority vote or source ranking.
- Removed evidence is not assumed retracted.
- Freshness windows and source priorities must be explicitly supplied by the caller.
- No verified knowledge is overwritten, deprecated, or promoted.
- Review and any catalog mutation must use the existing approval-gated M013 `KnowledgeLifecycle`; M021 does not create a parallel lifecycle.
- Event persistence and immutability are host responsibilities; returned events are deterministic audit records.

## Limitations
This version does not fetch sources, verify retractions, infer source authority, estimate evidence independence, or calculate calibrated reliability. Conflicting evidence remains unresolved until reviewed.
