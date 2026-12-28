# Recovery Key Rotation and External Checkpoint Design

Status: design proposal only. No key resolver, key-rotation workflow, or external checkpoint integration is implemented by this document.

Target: AIOS Agent Harness H010-D3 recovery integrity  
Branch: `feat/aios-agent-harness-h010d3e4-fault-matrix`  
PR: #170 (Open / Draft / unmerged)

## 1. Why this design is separate

Schema v4 authenticates recovery records, migration anchors, audit events, and per-record event-chain heads with a host-supplied protector. The current store accepts one active protector and requires persisted key IDs to match that protector in migration and chain-head initialization paths.

That contract is intentionally fail-closed, but it does not support historical key lookup or safe key rotation. A local authenticated event chain also cannot detect replacement of the entire database with an older, internally valid snapshot. These are two separate trust problems and must not be conflated.

This document defines the target interfaces and acceptance criteria before implementation.

## 2. Key resolver contract

Retain the current active write protector abstraction and add a separate host-supplied historical key resolver:

- `PreparedCallRecordProtector`: active write key; exposes immutable `key_id`, `protect(bytes)`, and `verify(bytes, authenticator)`.
- `PreparedCallRecordKeyResolver`: resolves an exact persisted `key_id` to a verifier for that key version. It must not guess, derive, or fall back to another key.
- A resolved verifier must expose the same immutable key identity and verification behavior. Write capability should not be required for historical keys.

Required semantics:

1. New records, events, anchors, and chain-head updates use only the configured active protector.
2. Each persisted authenticated object is verified with the resolver entry matching that object's exact `key_id`.
3. An unknown, unavailable, disabled, or revoked historical key fails closed. It must never be retried with the active key.
4. A known key with a bad authenticator is an integrity failure. An unavailable key is a key-availability failure; do not mislabel it as proven tampering.
5. The key ID is a stable, non-secret immutable version identifier, not a mutable alias such as `current` or `latest`.
6. Resolver output must be checked to ensure its `key_id` exactly equals the requested ID.
7. Key material remains outside SQLite and application logs. Audit metadata may contain the non-secret key ID only.

Suggested error taxonomy:

- `RecoveryKeyUnavailable`: exact key ID cannot be resolved or is not permitted for verification.
- `RecoveryIntegrityError`: key is available but authenticated content, digest, linkage, or MAC is invalid.
- `RecoveryProtectionError`: active signing operation fails or returns malformed authentication material.

The resolver is an interface boundary. It does not prescribe whether the host uses KMS, HSM, a secrets service, or an offline key archive.

## 3. Rotation protocol

Use an overlap rotation; never rewrite historical authenticators implicitly.

### Phase A — Provision

1. Provision key version B in the host key system.
2. Configure the resolver to verify both A and B.
3. Keep A enabled for verification.
4. Confirm the active writer can sign with B and that resolver lookup of both IDs returns the exact versions.

### Phase B — Activate

1. Switch the active write protector from A to B through an explicit host configuration change.
2. New events and newly written chain heads use B and record B's immutable key ID.
3. Existing events and migration anchors remain signed by A.
4. Reads verify each object using its own persisted key ID. A record may therefore contain a historical chain with events signed by A and B, while its current chain head is signed by B.
5. Do not bulk rewrite historical event rows, digests, timestamps, or key IDs during activation.

### Phase C — Retain and retire

1. Keep A available for verification while any retained authenticated object references A.
2. Key retirement requires an explicit inventory proving no retained record, event, migration anchor, or chain head depends on A, or a separately reviewed archival/re-attestation protocol.
3. If historical events remain in the database, do not claim A is safely retireable merely because the active chain head is signed by B.
4. Resolver removal of A must be an explicit administrative action with a documented recovery impact and tested failure behavior.

### Rotation failure behavior

- If B cannot sign, writes fail before any state transition is committed.
- If A is unavailable while reading an A-authenticated object, reads and transitions fail closed with key-unavailable status.
- A failed rotation must not silently switch back to A.
- A restart must reconstruct resolver state from host configuration; in-memory verifier handles are never persisted or reused across process restarts.

## 4. External trusted checkpoint model

The local chain head protects consistency inside the current database snapshot. It does not prove that the snapshot is the newest one. An attacker or operator able to replace the complete database with an older valid copy can restore an internally consistent historical state.

To detect this, publish checkpoints to a trust domain independent of the SQLite file and its ordinary backup/restore path.

A checkpoint should bind at minimum:

- deployment or database identity;
- checkpoint protocol version;
- record ID (or a batch root covering a deterministic set of records);
- last event ID and last record version;
- authenticated chain digest;
- checkpoint sequence / monotonic position;
- checkpoint creation time;
- signing key ID and authenticator.

The external service must provide append-only or monotonic semantics that the SQLite operator cannot rewrite together with the database. Suitable implementations may include a separately administered append-only log, a transparency log, or a host-controlled monotonic checkpoint service. A second SQLite table in the same database is not an independent trust anchor.

### Per-record versus batch checkpoints

- Per-record checkpoints are straightforward to verify but may create high write volume.
- Batch checkpoints can publish a Merkle root over sorted per-record heads. The manifest must define canonical ordering, leaf encoding, tree construction, inclusion proofs, and empty-set behavior.
- The first implementation should choose one model explicitly; it must not mix ad hoc per-record and batch semantics.

### Publication and crash consistency

SQLite and an external checkpoint service do not share an atomic transaction. The design must expose this boundary.

Recommended initial model:

1. Commit the record/event/chain-head transaction locally.
2. Persist a checkpoint-outbox item in the same SQLite transaction, containing only the checkpoint metadata and digest required for publication.
3. A publisher sends the item to the external service using a stable idempotency identity.
4. The service returns a durable monotonic receipt / sequence.
5. The local outbox marks the item published only after receipt verification.
6. On restart, retry publication of the same checkpoint identity; never invent a new checkpoint for an ambiguous response without first querying the external service.

This model provides eventual external anchoring, not synchronous protection at the instant the local transaction commits. Until a checkpoint receipt is verified, the latest local state is explicitly `UNANCHORED`.

If product requirements demand that a state transition is not considered fully accepted until external anchoring completes, define a separate pending/confirmed protocol. Do not claim cross-system atomicity or exactly-once publication.

## 5. Startup and recovery verification

At startup or before a protected operation:

1. Fetch the latest trusted external checkpoint for the configured deployment identity.
2. Verify its signature / receipt and monotonic sequence using the external trust contract.
3. Verify the local database's relevant chain heads against the checkpoint.
4. Classify each record as:
   - `MATCHED`: local chain head equals the latest trusted checkpoint.
   - `LOCAL_AHEAD_UNANCHORED`: local state is newer than the latest external checkpoint; recovery must follow an explicit publication policy.
   - `LOCAL_BEHIND_OR_ROLLED_BACK`: local state is behind the trusted checkpoint; fail closed and require restore/reconciliation.
   - `CHECKPOINT_UNAVAILABLE`: external trust service cannot be consulted; apply an explicit availability policy, never silently downgrade to local-only verification.
   - `MISMATCH`: same checkpoint position but digest or identity differs; fail closed.
5. A checkpoint from another deployment/database identity must never be accepted.

The policy for service outage must be explicit per operation class. A read-only diagnostic may report unavailable status; a consequential transition should not silently proceed as if externally anchored.

## 6. Required test matrix before implementation is accepted

### Resolver and rotation

- A-only database opens with resolver A.
- Mixed A/B event chain verifies each event with its own key ID.
- Chain head signed by B verifies while legacy anchor remains signed by A.
- Unknown key ID fails closed and is distinguishable from a bad MAC.
- Resolver returning a verifier whose key ID differs from the requested ID is rejected.
- B signing failure rolls back record, event, and chain-head writes.
- A missing/revoked key blocks verification without trying B.
- Restart reconstructs resolver state; no in-memory verifier handle is reused.
- Rotation activation does not rewrite historical event bytes or key IDs.
- A cannot be retired while retained authenticated rows still reference it.

### External checkpoint

- Valid receipt and matching local head produce `MATCHED`.
- Replacing local DB with an older valid snapshot produces `LOCAL_BEHIND_OR_ROLLED_BACK`.
- Same sequence with a different digest produces `MISMATCH`.
- External service outage produces `CHECKPOINT_UNAVAILABLE`, not local-only PASS.
- Local commit followed by publisher crash leaves a retryable outbox item.
- External publish succeeds but response is lost; retry/query returns the same durable receipt.
- Outbox acknowledgement failure does not duplicate the logical checkpoint.
- Checkpoint from another deployment identity is rejected.
- Batch mode (if selected) verifies leaf ordering, Merkle inclusion, missing leaves, and root mismatch.

## 7. Explicit non-goals

- No exactly-once external side-effect guarantee.
- No distributed transaction between SQLite and the external checkpoint service.
- No non-repudiation from HMAC alone.
- No automatic key fallback or implicit key rotation.
- No guarantee against a compromised host that controls both the signing key and the external checkpoint trust domain.
- No production-readiness claim from design documentation or unit tests alone.

## 8. Implementation gate

Do not implement schema changes until the host key-resolver contract, key-retention policy, checkpoint service trust model, deployment identity, outage policy, and per-record versus batch checkpoint choice are approved. The implementation should be split into independent PR slices: (1) resolver and mixed-key verification, (2) rotation lifecycle tests, (3) external checkpoint protocol and outbox, and (4) rollback-detection acceptance tests.
