# Recovery Audit Event Integrity Design

Status: partially implemented; canonical helpers, schema v2 metadata, stable protector key identity, schema v3 legacy-prefix anchors, and schema v4 authenticated baseline chain-head storage are implemented; authenticated post-anchor event persistence and full chain verification are not yet implemented  
Target: AIOS Agent Harness H010-D3 recovery store  
Branch: `feat/aios-agent-harness-h010d3e4-fault-matrix`

## 1. Problem statement

`prepared_call_recovery` records are authenticated with the host-supplied record protector. The separate `prepared_call_recovery_events` table is not. SQLite UPDATE/DELETE triggers provide an ordinary-SQL guardrail, but they are not cryptographic integrity controls: a party able to edit the database file can drop triggers or rewrite event rows. `list_events` currently parses JSON without authenticating it.

The design must close this gap without overstating what a local SQLite database can prove.

## 2. Security goals and non-goals

### Goals

1. Detect modification, substitution, reordering, and interior deletion of authenticated audit events.
2. Detect missing tail events by reconciling the authenticated event-chain head with the authenticated recovery record version.
3. Bind each event to its record ID, record version, event type, timestamp, payload, schema/protocol version, and predecessor digest.
4. Verify event integrity before returning audit data and before any state transition can append another event.
5. Keep the HMAC key outside SQLite and reuse the host-provided protection boundary without persisting key material.
6. Preserve transaction atomicity: recovery-row update, event append, and chain-head update commit in one SQLite transaction.
7. Fail closed on malformed, missing, mismatched, or unauthenticated chain data.

### Non-goals

- This does not provide non-repudiation. HMAC is symmetric authentication.
- It does not protect against a compromised process that can access the HMAC key.
- It does not prevent deletion of the entire database or rollback to an older complete database snapshot unless an external trusted checkpoint/monotonic counter is added.
- It does not retroactively prove the authenticity of legacy events written before this feature.
- It does not provide exactly-once external side effects or cross-store atomicity.

## 3. Canonical event envelope

Define a versioned canonical event envelope. The authenticated bytes must be produced from a fixed field allowlist, never from arbitrary dictionary iteration or untrusted serialized input.

Required fields:

- `protocol_version`: integer, initially 1.
- `record_id`: recovery record identifier.
- `record_version`: corresponding durable recovery-record version.
- `event_type`: stable event type string.
- `payload_json`: canonical JSON for the event payload.
- `created_at`: timezone-aware ISO-8601 timestamp.
- `previous_digest`: digest of the immediately preceding event in this record's chain; for the first authenticated event this is the migration anchor.
- `key_id`: non-secret identifier for the host-managed key version.

Canonicalization requirements: UTF-8; sorted object keys; compact separators; `ensure_ascii=False`; `allow_nan=False`; fixed field names; no raw tool arguments, credentials, secrets, or idempotency keys.

Compute `event_digest = SHA256(domain_separator || canonical_envelope)`. Compute an HMAC-SHA256 authenticator over a distinct event domain separator plus the canonical envelope and digest. Use constant-time comparison during verification. The domain separator must be distinct from the existing prepared-call-record domain.

The event digest is a chain link, not a replacement for HMAC. The HMAC authenticates the envelope and predecessor binding.

## 4. Persistence model

A schema migration is required. Do not silently reinterpret existing rows as authenticated.

Add event integrity metadata (either columns on the event table or a normalized companion table) for:

- protocol version / integrity status;
- key ID;
- previous digest;
- event digest;
- authenticator.

Add one per-record chain-head row containing at least:

- record ID;
- last event ID;
- last record version;
- chain digest;
- key ID;
- authenticated head value.

The head is updated in the same `BEGIN IMMEDIATE` transaction as the recovery record and event. The head authenticator binds the record ID, last event ID, last record version, chain digest, protocol version, and key ID.

The implementation must choose one storage representation and document it before coding. Avoid duplicating mutable chain state unless verification checks all copies against each other.

## 5. Legacy migration and trust boundary

Existing event rows have no cryptographic authenticator. Migration must not label them as historically authenticated.

For each existing record:

1. Read and validate the available legacy event rows structurally (JSON validity, unique record versions, expected ordering, and relationship to the current recovery-record version).
2. Compute a deterministic digest over the legacy prefix and its ordered event metadata.
3. Store this digest as a **legacy migration anchor**, authenticated by the host key and explicitly marked `legacy_prefix_unverified`.
4. Start cryptographic event chaining from that anchor for the first post-migration event.
5. Record the migration protocol version and key ID.

This provides a verifiable boundary from migration onward. It does not establish that legacy events were authentic before migration. If legacy structure is inconsistent or cannot be reconciled with the recovery record, migration must stop with an integrity error; do not silently repair, drop, or re-sign inconsistent history.

A database with no prior events is initialized with a well-defined empty-chain anchor.

## 6. Verification algorithm

For a record:

1. Load the recovery record and verify its existing HMAC and indexed columns.
2. Load the authenticated chain head and verify its HMAC.
3. Load the event history in ascending event order, including the complete legacy prefix and all authenticated events. Paginated reads must verify the complete chain (or rely on a separately authenticated, verified checkpoint whose semantics are explicitly defined); never authenticate a page using only its first visible row.
4. Recompute the legacy-prefix anchor and compare it with the authenticated migration anchor.
5. For each authenticated event, verify canonical encoding, record binding, expected version progression, predecessor digest, event digest, key ID, and HMAC.
6. Verify the final event ID/version/digest matches the authenticated chain head.
7. Verify the chain head's last record version equals the authenticated recovery record version. For the initial version-1 record, the create event must exist.
8. Any mismatch raises `RecoveryIntegrityError`; return no partial event list.

The verification path must detect tail truncation by comparing the verified final event and chain head to the authenticated recovery record version. It must detect interior deletion/reordering through version continuity and predecessor-digest mismatch.

## 7. Write-path transaction rules

For `create` and `transition`:

1. Start `BEGIN IMMEDIATE`.
2. Verify the current recovery record and the complete existing event chain/head before mutation.
3. Construct the next event using the current authenticated head digest.
4. Generate event digest and HMAC using the host protector.
5. Persist recovery-row update (where applicable), event row, and chain-head update.
6. Commit once.

Any protector failure, integrity failure, CAS conflict, or SQLite error must roll back the entire transaction. No event or head may be left behind without its matching recovery state, and no recovery state may advance without its matching event and head.

Do not perform a state mutation after verifying only the recovery record while ignoring an invalid event chain.

## 8. Key rotation

Key rotation must be explicit and versioned. Persist only a non-secret `key_id`; resolve the corresponding key through the host key provider. Never persist the HMAC key in SQLite or logs.

The protector contract exposes a stable, non-empty `key_id`. A host KMS/HSM integration should provide its immutable key-version identifier. The built-in `HMACSHA256RecordProtector` accepts an explicit host identifier; when omitted, it derives a stable opaque fingerprint from the 256-bit-or-stronger key bytes. This fingerprint is an identifier only, not key material or an authenticator. Hosts must still manage key entropy, storage, access, rotation, and historical key availability.

A rotation operation must authenticate the existing chain under the old key, then append a signed key-rotation checkpoint under a defined transition protocol. Verification must support the declared key IDs needed to validate retained history. Unknown or unavailable key IDs fail closed.

Do not implement implicit key fallback or silently re-sign the full event history with a new key.

## 9. Required tests

### Event tampering

- payload JSON mutation;
- event type mutation;
- timestamp mutation;
- record ID / record version mutation;
- predecessor digest mutation;
- event digest mutation;
- authenticator mutation;
- event deletion from the middle;
- tail event deletion;
- event reorder;
- duplicate / skipped record version;
- chain-head mutation and deletion;
- recovery record version advanced or rolled back independently.

Each test must assert `RecoveryIntegrityError`, no returned partial audit history, and no state/event/head writes on attempted transition.

### Migration

- valid legacy history migrates and is explicitly marked unverified-prefix;
- legacy payload mutation before migration is not falsely described as detectable historical tampering;
- malformed legacy JSON blocks migration;
- missing or duplicate legacy versions block migration;
- legacy event count/version mismatch blocks migration;
- empty database initializes correctly;
- interrupted migration is atomic and safely retryable.

### Concurrency and crash consistency

- two processes append transitions to the same record; exactly one expected-version winner;
- different records transition through separate processes without logical cross-record conflicts;
- process termination before commit leaves record, event, and head unchanged;
- process termination after commit preserves all three;
- lock timeout and protector failure roll back all three;
- migration races are serialized and idempotent.

### API behavior

- `list_events` verifies the full chain before returning any page;
- `get` and `transition` fail closed on event-chain corruption;
- no raw arguments or sensitive values appear in event payloads, error messages, logs, or metrics.

## 10. Implementation sequence

1. Add pure canonicalization, digest, and authenticator helpers with unit tests.
2. Add a schema migration that introduces nullable authentication metadata and marks every pre-existing event as `legacy_unverified`; test migration independently. This is metadata scaffolding only and does not authenticate legacy history.
3. Define a stable host-protector key identity contract. Implemented: `key_id` is required by the protector protocol; the built-in HMAC protector accepts a host key-version ID or derives a stable opaque fingerprint from the key bytes.
4. Implement schema v3 migration anchors. Implemented: each existing record's structurally valid event prefix is checked for contiguous versions, valid object JSON, timezone-aware timestamps, and count agreement with the authenticated recovery-record version. A deterministic digest is HMAC-authenticated with the current protector and stored with the key ID and prefix boundary. Malformed or inconsistent history aborts the migration transaction. The anchor explicitly captures the history as observed at migration; it does not prove pre-migration authenticity.
5. Implemented: `get()`, `transition()`, and `list_events()` authenticate the migration anchor and recompute its exact legacy prefix digest before proceeding. This detects mutation, deletion, or reordering inside the anchored prefix. It does not authenticate events appended after the anchor.
6. Implemented in schema v4: persist an authenticated chain-head baseline matching the v3 legacy anchor, verify its authenticator and anchor binding on reads/transitions, and fail closed if the baseline is modified or missing. This is scaffolding only; it does not yet advance the head for post-anchor events.
7. Integrate authenticated post-anchor event append and chain-head advancement with create/transition/list_events in one transaction boundary.
8. Add full-chain tamper, truncation, migration, multiprocess, and crash tests.
9. Update acceptance documentation only after exact-head CI passes.

Do not combine schema migration, chain format, and all write-path changes in one unreviewable patch. Each stage should have a focused commit and exact PR-head CI evidence.

## 11. Acceptance statement

The feature may be described as **authenticated audit-event integrity from the migration boundary onward**, subject to host key protection and the stated rollback limitations. Legacy history remains explicitly unverified. It must not be described as immutable against a compromised host, non-repudiable, or protected against whole-database rollback without an external trusted anchor.


## Implemented migration-anchor boundary

Schema version 3 adds `prepared_call_recovery_legacy_anchors` with the prefix event boundary, deterministic SHA-256 prefix digest, protector key ID, protocol version, anchor timestamp, and HMAC authenticator. Migration validates every existing recovery record and its ordered event prefix before writing any anchor. The migration runs under `BEGIN IMMEDIATE` and updates `PRAGMA user_version` in the same transaction. Freshly created records receive a baseline anchor in the same transaction as their initial recovery row and create event.

This phase verifies the migration anchor and its prefix on each record read, transition, and event-list request. It detects modifications to the anchored prefix after migration. It does not authenticate post-anchor transition events and does not establish a chain head; event rows remain `legacy_unverified`. These limitations are deliberate until chain verification and write-path integration are complete.


## Schema v4 baseline chain-head scaffolding

Schema v4 adds `prepared_call_recovery_event_chain_heads`, one authenticated baseline row per recovery record. During migration, each baseline is derived from the already authenticated v3 legacy-prefix anchor: the last event ID, last record version, prefix digest, key ID, protocol version, and HMAC authenticator are persisted together. The migration runs under `BEGIN IMMEDIATE`; a missing, invalid, or key-incompatible legacy anchor aborts the migration.

Fresh record creation writes its legacy-prefix anchor and baseline chain-head row in the same SQLite transaction as the initial recovery record and create event. Current read, transition, and event-list paths verify that the baseline head authenticates and exactly matches the migration anchor.

This is deliberately an intermediate phase. The baseline head is not yet advanced when post-anchor transition events are appended, and post-anchor event rows remain unsigned. Therefore schema v4 does **not** yet detect post-anchor event tampering or tail truncation. Full event signing, chain-head advancement, and end-to-end chain verification remain pending.
