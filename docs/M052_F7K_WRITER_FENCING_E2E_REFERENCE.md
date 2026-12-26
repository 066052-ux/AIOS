# M052 F7K End-to-End Writer Fencing Reference

## Purpose

This change composes the existing F7K coordinator contract with the per-writer
fencing reference store. It demonstrates the ordering and failure semantics
across the coordinator, token-provider callbacks, every declared write-capable
target, and the writer-receipt verification callback.

The integration is deliberately a local reference/test adapter. It does not
implement production failover infrastructure.

## Execution sequence

1. The coordinator validates source/target region freshness, replica quorum,
   approvals, and the pre-failover state digest.
2. The injected token provider issues a monotonically increasing token scoped
   by tenant, stream, drill, and target region.
3. The coordinator verifies the token before execution and rechecks it
   immediately before invoking the executor.
4. The reference executor advances the token on every writer in the exact
   configured inventory. Any target that rejects advancement aborts the
   executor path; the coordinator records an ambiguous outcome as UNKNOWN
   and retains the active stream claim.
5. The executor independently calls authorize_write for each target before
   producing its receipt.
6. The coordinator checks exact receipt inventory and scope. The injected
   receipt verifier then checks the receipt checksum and re-reads each local
   writer's current fencing state.
7. The coordinator verifies post-state and records completion. Missing,
   duplicate, stale, mismatched, or unverifiable receipts remain UNKNOWN;
   no automatic retry is performed.

## Reference implementation

- src/kee/writer_fencing_e2e.py provides WriterFenceE2EAdapter.
- tests/test_writer_fencing_e2e.py composes it with
  coordinate_disaster_recovery and SQLiteWriterFenceStore.
- The fake monotonic token authority exists only in tests.
- Reference receipt digests are SHA-256 integrity checksums, not signatures,
  identity proofs, or cryptographic authorization.
- SQLite stores are local per-writer references, not distributed replicas.

## Covered failure cases

- Every required writer advances and authorizes the new token.
- A writer that cannot advance prevents completion.
- A writer whose current fence changes after execution invalidates its receipt.
- Partial, duplicate, and scope-mismatched receipts fail closed.
- Writer-store and token-authority outages do not enable unsafe execution.
- Simulation does not issue tokens or mutate writer fence state.
- A former primary's lower token is rejected after all writers accept the
  newer token.
- Ambiguous post-start outcomes retain the active stream claim.

## Production requirements not delivered here

This PR does NOT provide:

- a linearizable, durable, cross-region fencing-token authority or consensus;
- authenticated and independently managed writer identities;
- signed receipts, key rotation/revocation, nonce replay protection, or KMS/HSM;
- an authoritative, versioned inventory of all write-capable targets;
- network-partition fencing or guaranteed propagation to every former primary;
- a production failover executor, IAM/RBAC, WORM audit, or operational runbooks.

Production safety requires every write path to enforce its own current token
immediately before mutation, and requires the authority to prevent two
concurrent owners from receiving valid tokens for the same fencing domain.
A reference test passing is not production security certification.