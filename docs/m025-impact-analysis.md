# M025 — Incremental knowledge impact propagation

## API
`propagate_revalidation_impact(knowledge_records, seed_record_ids)` expands explicit review seeds through caller-declared `depends_on` relationships. If A is a dependency of B, B is downstream of A and appears after A in the revalidation order.

## Output
The report separates direct seeds from transitive dependents, provides dependency paths, unaffected counts and a deterministic SHA-256 input fingerprint. A topological order ensures a dependency is reviewed before its dependents. Unknown IDs are rejected. If a cycle exists, the function returns `dependency_cycle_detected` and no revalidation order.

## Integration
Pass the knowledge record IDs emitted by M024 as `seed_record_ids`, along with the same records extended with explicit `depends_on` edges. This enables incremental review planning without rescanning unrelated knowledge. The host remains responsible for persisting events, executing reviews and applying approved changes through M013.

## Safety boundaries
Dependencies are never inferred from text similarity, shared topics or co-occurrence. The graph is not a causal graph. A valid order is not a priority score, truth judgment or verification. This module does not execute revalidation or mutate knowledge lifecycle state.
