# M026 — Inference run ledger and conclusion diff

## Purpose
M026 records immutable-by-interface inference run snapshots and makes changes between runs inspectable. It complements rather than replaces:
- M013: approval-gated mutation and rollback of trusted knowledge catalog records.
- M021: reconciliation of explicit evidence snapshots.
- M024: monitoring which knowledge records need review.
- M025: propagation of review impact through declared knowledge dependencies.

## API
- `InferenceLedger.append_run(...)`: records query, input/output snapshots, algorithm versions, optional evidence/knowledge snapshot hashes and timestamp.
- `verify_chain()`: verifies sequence, input/output hashes, previous-entry links and entry hash.
- `compare_runs(first_run_id, second_run_id)`: compares top-level output fields and reports algorithm/provenance differences.

## Integrity model
Entries form a SHA-256 hash chain from a fixed genesis hash. The public `entries` property returns a deep copy. Duplicate run IDs are rejected. The interface exposes no update/delete operation.

## Boundaries
- The ledger is in-memory; durable append-only storage, identity, authorization, signatures, concurrency control and trusted head anchoring remain host responsibilities.
- Hash-chain validity is tamper evidence, not proof of author identity or factual correctness.
- Run comparison identifies observed differences; it does not claim causal attribution.
- Stored runs are not automatically re-executed. Exact replay requires the host to retain compatible executable code, configuration, dependencies and all external inputs.
- This module does not modify knowledge records or perform rollback. Use M013 for approved catalog lifecycle changes.
