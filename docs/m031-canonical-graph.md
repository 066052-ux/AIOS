# M031 — Canonical knowledge graph adapter

## Purpose
Connect M028/M029 canonical records to the existing M008 graph query engine. This is an adapter, not a second graph implementation.

## API
`build_canonical_knowledge_graph(records, *, action="report", node_id=None, relation=None, domain=None, start=None, end=None)`

Supported actions: `report`, `neighbors`, `path`, `conflicts`.

## Contract
- Every input record is validated and normalized by M028.
- Canonical IDs are preserved as graph node IDs; per-record SHA-256 fingerprints are returned.
- Only explicitly declared canonical `relations` are converted into graph edges.
- Provenance source IDs are represented as source-reference nodes and edge `source_refs`; they are not treated as verified evidence.
- Record statuses map conservatively to graph edge states. A verified record with `candidate_equivalent` is rejected for explicit review.
- Unsupported relations are reported as skipped; missing endpoints and duplicate IDs fail closed.
- All graph queries delegate to M008.

## Safety
No relation is inferred from text, formula similarity, shared provenance or retrieval ranking. A graph path is connectivity, not proof, causality or semantic equivalence. The adapter is stateless and does not mutate M029 snapshots or M013 lifecycle state.
