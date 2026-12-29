# H010-D3 Event ID Integrity and Schema v6 Design

Status: Schema v6 authenticated event-identity-head implementation is present in PR #170; exact-head validation of the latest tamper-test additions is pending.
Target: `src/aios_harness/recovery.py`
Branch: `feat/aios-agent-harness-h010d3e4-fault-matrix`
PR: #170 (Open / Draft / unmerged)

## 1. Confirmed v5 gap

The v5 authenticated event envelope binds:

- `record_id`
- `record_version`
- `event_type`
- `payload`
- `created_at`
- `previous_digest`
- `protocol_version`
- `key_id`

It does not bind the SQLite-generated `event_id`.

The chain verifier checks that event IDs increase and that record versions advance contiguously. The authenticated chain head binds the final `last_event_id`, but does not bind each intermediate event ID. Consequently, changing an intermediate event ID to another value that preserves ordering can evade event-envelope authentication. The head may remain unchanged if the final event ID is not changed.

This is a bounded integrity gap: event content and per-record version progression remain authenticated, but the physical event identifier and its pagination/order role are not individually authenticated for every post-anchor event.

## 2. Design goals

1. Authenticate the event identifier used by the public event cursor.
2. Detect event ID modification, reassignment, and cross-record swapping after the v6 trust boundary.
3. Preserve monotonic, globally unique integer event IDs for existing API compatibility unless a separately versioned API change is approved.
4. Keep KMS signing outside SQLite write transactions.
5. Preserve existing v5 history without falsely claiming retroactive authentication.
6. Keep append, event row, chain head, and recovery record commit atomic within SQLite.
7. Permit gaps in event IDs; never rely on gap-free allocation.

## 3. Schema v6 event envelope

Add required `event_id` to the versioned canonical event envelope. The authenticated event digest and authenticator then bind the exact persisted integer ID:

```json
{
  "created_at": "...",
  "event_id": 123,
  "event_type": "record.transitioned",
  "key_id": "immutable-key-version",
  "payload": {},
  "previous_digest": "sha256-hex",
  "protocol_version": 2,
  "record_id": "recovery-id",
  "record_version": 2
}
```

Use a new protocol version/domain separator for v2. Do not reinterpret v1 canonical bytes. The verifier must dispatch by the persisted protocol version and reject unknown versions. Event ID must be a positive integer; booleans are invalid even though Python treats bool as int.

The chain head continues to authenticate the final event ID and digest. The per-event signature now independently binds every event ID in the chain.

## 4. ID reservation compatible with remote signing

A SQLite `INTEGER PRIMARY KEY AUTOINCREMENT` value is normally assigned by INSERT, which is too late for a remote signature prepared before the final write transaction. Do not move a KMS call into the transaction merely to learn the generated ID.

Introduce a small durable allocator table with one monotonically increasing integer counter. Allocate IDs in a separate short SQLite transaction:

1. `BEGIN IMMEDIATE` on the allocator connection.
2. Read and increment the counter atomically.
3. Commit the reservation and return the reserved ID.
4. Build the v2 canonical event envelope including that ID.
5. Obtain remote signature outside all SQLite write transactions.
6. Begin the final recovery write transaction.
7. Re-read and compare the recovery snapshot and chain head; verify the signature locally; insert the event with the explicitly reserved `event_id`; update record and chain head; commit.

The reservation transaction is not part of the recovery state transition. A crash, KMS failure, or CAS loser may leave an unused ID. Gaps are expected and harmless. The allocator must never reuse a reserved ID during normal operation. The final insert's primary-key constraint remains the last collision guard.

For a new database, initialize the counter above the maximum allocated ID. For v5 migration, initialize it above the maximum existing event ID in the same schema migration transaction. Handle integer exhaustion as a hard error.

A single allocator row serialized by SQLite is acceptable for this ID-allocation critical section. It does not imply general concurrent SQLite write transactions are parallel.

## 5. v5-to-v6 trust boundary

Existing v5 events cannot be retroactively signed with their historical event IDs while preserving the claim that their original signatures covered those IDs.

Migration must:

1. Read a stable v5 database snapshot and verify existing record, anchor, event chain, and chain-head authenticators using local historical verifiers.
2. Compute a deterministic ordered digest over all existing event identity tuples, including `event_id`, `record_id`, `record_version`, event digest/status, and relevant row metadata.
3. Prepare an authenticated v6 migration identity anchor outside the final schema write transaction if a remote signer is used.
4. Begin a short `BEGIN IMMEDIATE` transaction, re-check schema version and recompute the exact source digest/count/max ID.
5. Abort if the source changed. Otherwise persist the migration identity anchor and allocator baseline, update schema metadata and `PRAGMA user_version = 6`, and commit atomically.

The v6 migration identity anchor protects the observed v5 event-ID mapping from subsequent alteration. It does not prove that the mapping was authentic before migration. Any v5 event-ID tampering that occurred before the v6 anchor was created may be incorporated into the observed baseline. State this limitation explicitly.

Historical v1 events remain `legacy_unverified`; the migration anchor does not convert them into authenticated events.

## 6. Read and pagination behavior

- Verify the v6 migration identity anchor before using any pre-v6 event IDs.
- Verify each v2 event envelope including its exact `event_id`.
- Verify contiguous `record_version` progression and increasing event IDs independently.
- Verify the chain head against the final authenticated event ID, version, and digest.
- Continue returning the existing `event_id` field to callers.
- Preserve `after_event_id` pagination semantics; any post-boundary ID modification must fail verification before a page is returned.
- Verify the full chain before returning a page, as v5 currently does.

## 7. Key rotation interaction

Each v2 event stores the immutable key ID used to authenticate its envelope. The migration identity anchor stores its own immutable key ID. A/B rotation continues to resolve each historical key exactly; no active-key fallback is allowed.

If the v5-to-v6 migration anchor is signed by key B while historical events use A, both verifiers must remain available. The migration anchor does not replace or rewrite historical event authenticators.

## 8. Required tests

### Canonical envelope

- v2 canonical bytes include event ID and use a distinct domain/protocol version.
- Different event IDs produce different digests and authenticators.
- Reject zero, negative, bool, string, and out-of-range event IDs.
- v1 canonical fixtures remain byte-for-byte unchanged.

### Tampering

- Change one middle event ID while preserving sort order: read fails closed.
- Swap event IDs between two records: both affected histories fail closed.
- Change first, middle, and final IDs independently.
- Delete an event and shift later IDs while preserving order: fails closed.
- Change ID after obtaining page one but before requesting page two: second request fails closed before returning a page.
- Tamper the migration identity anchor, allocator baseline, or schema metadata: fail closed.

### Allocation and failure

- Two processes reserve IDs concurrently: unique IDs, no reuse.
- A reservation followed by signer failure leaves recovery record/event/head tables unchanged; allocator gap is permitted.
- A reservation followed by CAS conflict leaves no event row; gap is permitted.
- A process killed after reservation does not cause ID reuse after reopen.
- A primary-key collision fails the final transaction without partial record/event/head state.
- Integer exhaustion fails explicitly.
- No remote signer or verifier is called while a SQLite write transaction is open.

### Migration

- v5-to-v6 migration anchors exact current event-ID mapping.
- Source changes between candidate preparation and commit cause clean rollback.
- Migration signing failure leaves schema and data unchanged.
- Existing v1 legacy events remain `legacy_unverified`.
- Historical key A plus migration-anchor key B verifies correctly.
- v5 history that is structurally inconsistent or fails authentication is rejected, not repaired.

## 9. Rollout sequence

1. Land this design and threat-boundary review.
2. Implement v6 canonical envelope helpers and deterministic tests without changing store writes.
3. Implement v6 migration identity anchor and allocator with crash/concurrency tests.
4. Update create/transition to reserve IDs, prepare signatures outside transactions, and locally verify during CAS commit.
5. Update read/list verification and pagination tests.
6. Run the full suite on the exact PR HEAD.
7. Only then resume the KMS provider adapter work.

## 10. Non-goals and guarantee boundary

- No retroactive authenticity for pre-v6 event IDs.
- No whole-database rollback detection without an external trusted monotonic anchor.
- No exactly-once external side-effect guarantee.
- No distributed transaction between ID reservation, KMS, and SQLite recovery commit.
- No guarantee of gap-free event IDs.
- No production-readiness or compliance claim.

Acceptance claim: from the v6 migration boundary onward, each newly written authenticated event binds its exact event ID into its canonical authenticated envelope. Pre-v6 IDs are protected only from the authenticated migration boundary forward.


## 11. Implementation refinement: authenticated identity head

The first implementation slice uses a signed per-record event-identity head rather than changing the v1 event envelope in place. The head authenticates a deterministic digest over the complete ordered event identity mapping: event ID, record version, event type, payload JSON, timestamp, and event digest. Reads and pagination recompute the mapping and compare it with the authenticated head; successful appends advance the head in the same SQLite transaction as the event and recovery-record transition.

This provides tamper detection for every observed event ID, including middle IDs, without rewriting historical v1 event authenticators. The v6 migration anchors the exact mapping observed at migration time; it does not establish authenticity before that boundary. New records initialize the head at creation, and every subsequent append refreshes it atomically.

This is an implementation refinement to the earlier per-event protocol-v2 proposal, not a claim that the v2 envelope or external allocator has shipped. The current local HMAC protector still performs signing inside SQLite transactions. A remote KMS adapter remains blocked until the separately documented prepare/sign-outside-transaction and local-verify/CAS-commit refactor is complete. Do not connect a network-backed signer or verifier to these call sites.

## 12. Implemented Schema v6 contract and test boundary

The current implementation uses `prepared_call_recovery_event_id_heads`, not the originally proposed per-event protocol-v2 envelope or external allocator.

The table stores one authenticated identity head per recovery record:

- `record_id`
- `event_count`
- `last_event_id`
- `identity_digest`
- `key_id`
- `authenticator`

The identity digest is computed from the complete ordered event mapping, including each event's ID, record version, type, payload JSON, timestamp, and event digest. The head authenticator binds the record ID, count, maximum ID, digest, key ID, and protocol version. Create and append refresh this head in the same SQLite transaction as the event and recovery-record changes. `get()`, `transition()`, and `list_events()` verify it before returning data or mutating state.

The v5-to-v6 migration runs under `BEGIN IMMEDIATE`. It verifies the legacy anchor and authenticated event chain, validates the recovery record, then creates the identity head for the exact mapping observed at migration time. The schema version update is committed atomically with the new heads. This protects the observed mapping from subsequent changes; it cannot prove that the mapping was untampered before migration.

Tamper coverage now includes event-ID swaps between two records and mutations/deletion of the identity-head fields. The identity-head tamper matrix exercises all three public access paths: `get()`, `list_events()`, and `transition()`. Exact-head CI for the expanded matrix remains pending until the latest PR HEAD completes.

This implementation does not include a global ID allocator, does not bind event_id into the v1 per-event envelope, and does not provide remote-KMS-safe signing. The local protector still signs inside SQLite write transactions. The prepare/sign-outside-transaction and local-verify/CAS-commit refactor remains a prerequisite for any network-backed KMS.
