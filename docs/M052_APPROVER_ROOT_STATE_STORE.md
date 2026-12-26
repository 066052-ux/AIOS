# M052 F7D Approver Root State Store

## Purpose

Persist the verifier's accepted approver-root rotation high-water and active
public-key set. Subsequent transitions are verified against the root and
threshold loaded from the store, not a caller-supplied replacement.

## Atomic acceptance

1. Begin an exclusive SQLite write transaction.
2. Load the current root, threshold, transition sequence, and digest.
3. For an empty store only, require the initial root and threshold from
   independently pinned verifier configuration.
4. Verify old-root approval, new-root acceptance, exact old-root digest,
   validity window, sequence, and predecessor digest.
5. Append canonical transition/signature evidence and both root snapshots.
6. Atomically advance the active root and high-water.

Exact retries are re-verified against the originally stored old root and are
idempotent. Same-sequence different-digest transitions, rollback, sequence
gaps, invalid signatures, and expired transitions fail closed.

## Security boundary

This SQLite adapter is a local reference implementation, not independent
production custody. A host administrator can alter the database directly.
Production requires independently administered high-water storage, immutable
audit retention, protected initial root provisioning, trusted time, dual-control
key custody, backup/restore protection, and rehearsed emergency recovery.
The database must not be the only source of truth for production root trust.
