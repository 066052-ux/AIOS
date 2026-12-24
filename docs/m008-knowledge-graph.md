# M008 — Knowledge Graph

## Purpose
Add a deterministic, auditable graph for explicitly declared concepts, formulas, models, variables, evidence, claims, observations and sources.

## Contract
- Node types: concept, formula, model, variable, evidence, claim, observation, source.
- Relations: uses_variable, derived_from, supports, contradicts, depends_on, candidate_equivalent, applies_under, refutes.
- Every edge has a unique ID, existing endpoints, relation and status. Optional confidence is constrained to [0, 1]. Evidence references must point to evidence nodes.
- `causes` is intentionally unsupported. Correlation, shared variables and graph paths do not establish causality.
- candidate_equivalent cannot be marked verified. This module never promotes a relation to verified.
- Queries: report, neighbors (with optional relation/domain filters), shortest unweighted path, and conflicts/refutations.
- Orphan nodes and limitations are reported; JSON export is deterministic by ID.

## CLI
```bash
kee "inspect graph" --knowledge-graph '{"action":"report","nodes":[...],"edges":[...]}'
```

## Limitations
Graph validity is structural only. It does not establish scientific truth, semantic equivalence, causal direction, evidence independence or calibrated confidence. Verified is accepted only as externally reviewed metadata.
