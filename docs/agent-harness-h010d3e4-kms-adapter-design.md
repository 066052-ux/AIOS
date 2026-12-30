# H010-D3 KMS Adapter and Key Lifecycle Design

Status: design only; no KMS provider integration or production key lifecycle is implemented by this document.

Target: AIOS Agent Harness H010-D3 recovery integrity  
Branch: `feat/aios-agent-harness-h010d3e4-fault-matrix`  
PR: #170 (Open / Draft / unmerged)

## 1. Objective and scope

Define a safe integration boundary between the recovery store and a host-controlled Key Management Service (KMS) or Hardware Security Module (HSM). The design must preserve the current fail-closed historical-key resolver contract, local SQLite transaction boundaries, and authenticated event-chain semantics.

This document does not select a cloud vendor, create credentials, provision keys, or claim compliance certification. The first implementation target should be a provider-neutral adapter contract plus deterministic fake-KMS tests. A real provider adapter is a separate, explicitly configured integration.

## 2. Current implementation boundary

The current code exposes:

- `PreparedCallRecordProtector`: active signer and verifier with `key_id`, `protect(bytes)`, and `verify(bytes, authenticator)`.
- `PreparedCallRecordVerifier`: read-only verifier with exact `key_id`.
- `PreparedCallRecordKeyResolver`: resolves one verifier by persisted key ID.
- `StaticPreparedCallRecordKeyResolver`: in-process exact-ID resolver used by tests and simple host configuration.
- `RecoveryKeyUnavailable`: fail-closed integrity error subtype for unknown or unavailable historical keys.

The SQLite store calls protector/verifier operations as part of record, anchor, event, and chain-head persistence/verification. Therefore, directly implementing `protect()` or `verify()` as a network KMS call would risk holding a SQLite transaction or write lock across network I/O. That is not an acceptable integration.

## 3. Non-negotiable invariants

1. No network request, KMS RPC, retry sleep, or remote credential refresh occurs while a SQLite transaction is open or a SQLite write lock is held.
2. No remote call occurs inside `BEGIN IMMEDIATE`, schema migration transactions, or a callback invoked from those transactions.
3. The exact immutable key version used for each authenticated object is persisted as `key_id`; key aliases such as `current` or `latest` are not acceptable persisted identities.
4. Historical verification resolves the exact persisted key version. Unknown, disabled, deleted, or inaccessible historical keys fail closed; never fall back to the active key.
5. Signing failure means no durable state transition. The caller may retry the signing preparation only when it is known that no external business side effect was invoked.
6. A signing response lost after remote key service execution is an ambiguous signing operation, not evidence that the database commit happened. Signing is not an external business action and can be repeated with the same canonical payload only if the signature scheme and provider contract make that safe; the resulting signature must still be committed only after local CAS validation.
7. The external KMS does not participate in a distributed transaction with SQLite. Never claim atomicity between KMS and SQLite.
8. Key deletion/retirement is prohibited while any retained record, legacy anchor, event, or chain head still requires that key for verification.
9. Secret key bytes, credentials, raw tool arguments, and idempotency secrets never enter SQLite, logs, traces, metric labels, or exception text.
10. No automatic replay of a D3 external adapter invocation is introduced by KMS retry logic.

## 4. Preferred cryptographic integration profile

### 4.1 Separate remote signing from local verification

Preferred profile: KMS/HSM holds a non-exportable asymmetric private key; the host receives a signature from KMS and uses a locally cached, authenticated public key for verification.

- Signing: remote KMS operation, performed before opening the SQLite write transaction.
- Verification: local cryptographic verification using a public key pinned to the exact immutable `key_id`; no KMS network call.
- Key resolver: returns a read-only local verifier for the exact key version.
- Public-key cache: keyed by immutable key version, bounded, integrity-protected, and refreshable outside SQLite transactions. Cache refresh failure for a required version fails closed unless a previously authenticated, policy-valid public key is still available.
- Key metadata: binds provider, tenant/account, key resource, immutable version ID, algorithm, public-key fingerprint, activation time, and retirement state. Do not persist provider credentials.

The exact algorithm and signature encoding must be selected after reviewing supported provider capabilities and the host threat model. Do not silently substitute algorithms or key versions.

### 4.2 HMAC-only KMS limitation

A remote HMAC `Sign` and remote HMAC `Verify` API cannot safely be dropped into the current synchronous protector/verifier protocol without redesign: verification may occur while a database transaction is open. A remote HMAC verifier would violate invariant 1.

HMAC may remain supported through the current local `HMACSHA256RecordProtector` where the host explicitly supplies an in-process secret, or through a future architecture that proves all remote verification is completed outside transactions and revalidates the complete snapshot before commit. That alternative is not part of the initial adapter.

## 5. Required write-path refactor before a remote signer is enabled

The current store performs authentication operations in its persistence flow. Before any network-backed signer is introduced, refactor writes into a prepare / validate / commit sequence:

1. **Read snapshot:** read the record, current chain head, and required metadata without holding a write transaction. Verify using local verifiers.
2. **Prepare candidate:** deterministically construct the candidate record, event envelope, digest, and next chain-head envelope from the observed snapshot and requested transition.
3. **Remote sign:** request signatures for the exact canonical byte strings using the active immutable key version. This phase must not hold a SQLite write transaction.
4. **Local CAS commit:** open `BEGIN IMMEDIATE`; re-read the record, chain head, and required index fields; verify that the observed version and chain-head tuple are unchanged; re-check allowed state transition and expected version; verify locally the prepared signatures; insert/update all rows and commit atomically.
5. **Conflict handling:** if the snapshot changed, roll back and return the existing conflict outcome. Discard the unused signatures. Do not apply stale prepared bytes to a newer record version.
6. **Failure handling:** if KMS signing fails or times out, do not mutate durable recovery state. If KMS returned a signature but the response was lost, no SQLite mutation is assumed; a later attempt may prepare a new candidate after re-reading state.

For `create()`, construct and sign the record, creation event, legacy anchor, and chain head before the transaction, then validate uniqueness and insert them in one short local transaction. Duplicate create conflicts discard the unused signatures.

The transaction must perform local cryptographic verification only. A local public-key verifier is therefore a prerequisite for the preferred profile.

## 6. Migration strategy

Schema migration must not make remote KMS calls inside its transaction.

- Existing v5 records retain their historical `key_id` values.
- A migration that needs to create a new authenticated object must first enumerate and validate a stable migration candidate outside the write transaction.
- Any required remote signature is prepared outside the transaction.
- The migration then opens a write transaction, rechecks schema version and all source-row digests/counts/versions, verifies prepared signatures locally, applies the schema/data changes, and updates `PRAGMA user_version` in the same transaction.
- If the source snapshot changed, abort and rebuild the candidate; do not partially migrate.
- Never rewrite legacy rows as historically authenticated. Preserve `legacy_unverified` status and the existing explicit migration trust boundary.
- If the exact historical signing/verification key is unavailable, migration and reads fail closed. Do not mint a new anchor that disguises an unknown old key.

## 7. Key lifecycle contract

### Provisioning

- Host creates or imports a key through its approved KMS/HSM workflow.
- Host pins the immutable version identifier and expected algorithm/public-key fingerprint.
- Adapter startup validates key metadata and proves that the signer identity matches the configured immutable version.
- The adapter must not resolve mutable aliases for persisted writes.

### Rotation A to B

1. Provision B and register B's immutable key ID and local verifier.
2. Deploy readers that can resolve both A and B.
3. Confirm every runtime instance can verify A and B before switching writers.
4. Switch the active signer to B through explicit deployment configuration.
5. New records and transitions use B; historical A-authenticated material remains unchanged and verifiable with A.
6. Observe key-resolution failures and inventory all retained A references.
7. Retire A only after a separately reviewed retention/backup/restore policy proves no retained database, backup, export, or recovery workflow needs A.

Never rotate by changing what an existing key ID means. Never overwrite an old key version in place.

### Revocation and retirement

- A key that is suspected compromised may need immediate write disablement, but historical verification policy must be explicit.
- Disabling signing does not automatically mean historical verification is impossible; provider policy may permit verify-only operation.
- If a historical verifier is revoked or unavailable, records depending on it become unavailable for verified use and fail closed.
- Do not silently re-sign historical events under B. Any re-attestation requires a separately specified migration record that preserves the original key identity and states exactly what was re-attested; it cannot retroactively prove old authenticity.
- Destruction is the final step and requires retention, backup, disaster-recovery, legal-hold, and rollback review.

## 8. Failure, timeout, and retry policy

- Use bounded connect/read deadlines and bounded retries with jitter only for idempotent KMS metadata/read operations.
- Do not blindly retry an unknown provider operation outcome. Re-read key metadata and reconcile by immutable key version and request correlation where the provider supports it.
- A signing timeout is a signing-preparation failure; no recovery record state transition is committed.
- A local CAS conflict after successful signing discards the unused signature bundle.
- A KMS outage blocks writes that require the unavailable active signer. Reads may continue only when all required historical verification keys are locally available and authenticated.
- A missing historical verification key blocks the affected read/transition. No key fallback.
- Never translate KMS unavailability into `UNKNOWN` for an external adapter call unless the adapter call itself crossed the D3 execution-claim boundary; signing is not adapter execution.
- Expose bounded error classes and operation categories, not raw provider error bodies or key material.

## 9. Adapter interface requirements

A future provider-neutral adapter should expose distinct capabilities rather than one ambiguous `protect` method:

- `active_signing_key_id()`: immutable active version identity.
- `sign(key_id, canonical_payload, context)`: signs exact bytes with the requested immutable version; returns a typed signature envelope.
- `load_verifier(key_id)`: obtains authenticated public verification material outside a SQLite transaction.
- `verify_local(key_id, canonical_payload, signature)`: performs deterministic local verification without network access.
- `describe_key(key_id)`: returns bounded, non-secret metadata and lifecycle status.

The signature envelope should carry algorithm ID, immutable key ID, signature bytes, and protocol version. The canonical payload already includes its domain separation and protocol-specific fields. The envelope must not permit algorithm downgrade or key-ID substitution.

The adapter must be injectable. Tests must not require cloud credentials or external network access.

## 10. Required test matrix before enabling a provider adapter

- Exact immutable key ID is persisted for every new record/event/head.
- Alias or mutable key names are rejected as persisted IDs.
- A/B rotation: old A records verify with A; new B writes verify with B; mixed chains validate end-to-end.
- Missing A verifier fails closed even when B is active.
- A verifier whose returned key ID differs from the requested ID fails closed.
- KMS signing timeout/failure leaves all SQLite tables and `user_version` unchanged.
- Remote signer spy asserts no call occurs while `connection.in_transaction` is true.
- Local verifier spy asserts all verification inside transactions is offline.
- Two writers prepare signatures from the same snapshot; exactly one CAS commit succeeds and the loser discards its signature bundle.
- KMS success followed by local SQLite failure leaves no partial record/event/head state.
- KMS signing success followed by process termination before SQLite commit leaves no committed transition; restart safely re-reads and prepares again.
- Migration signing failure leaves schema and data unchanged.
- Migration source changes between preparation and commit cause a clean abort and retry from a new snapshot.
- Key disablement, verify-only status, revocation, retention, and retirement behavior are tested.
- No provider secret, canonical payload content beyond allowlisted digests, or raw provider response appears in logs.

## 11. Rollout gates

Gate 0 — design: this document and provider-neutral threat model reviewed.

Gate 1 — local contract: refactor persistence into prepare / local-CAS-commit with a fake signer/verifier; prove zero network-capable calls inside transactions.

Gate 2 — cryptographic adapter: implement one provider adapter using immutable asymmetric key versions and local public-key verification; test offline verification and A/B rotation.

Gate 3 — operational lifecycle: deployment configuration, access controls, key inventory, backup/restore verification, revocation and retirement runbooks, and monitored outage behavior.

Gate 4 — production review: security review, threat model, operational recovery drill, and explicit owner approval. Passing unit tests alone is not production approval.

## 12. Explicit non-goals and guarantees

- No exactly-once external side-effect guarantee.
- No distributed transaction between KMS and SQLite.
- No detection of whole-database rollback without an external trusted monotonic anchor.
- No retroactive authenticity for legacy-unverified events.
- No automatic key fallback, alias substitution, or silent algorithm migration.
- No production readiness or regulatory compliance claim.
- No KMS vendor or cloud account selection in this design.

## 13. Acceptance statement

A KMS adapter is not safe to enable until the recovery store can complete all remote signing before entering SQLite write transactions and perform all in-transaction verification locally. Historical key IDs must remain immutable and resolvable. Any missing key, failed signature, stale snapshot, or unavailable provider must fail closed without creating partial recovery state.

## 14. Current code call-site audit

The current implementation has not yet met the no-remote-I/O transaction boundary. The following call sites were inspected in `src/aios_harness/recovery.py`:

| Path | Current authentication operation | Transaction context | Required Gate 1 change |
|---|---|---|---|
| `create()` | Protect record; authenticate creation event; create legacy anchor and chain head | Record/event/anchor/head are created inside one `BEGIN IMMEDIATE` transaction | Prepare all signatures before opening the transaction; transaction performs local verification and inserts a complete bundle |
| `transition()` | Verify record, anchor, chain head and events; protect updated record; sign appended event and new chain head | Verification and signing currently occur after `BEGIN IMMEDIATE` | Move snapshot verification and candidate signing before transaction; inside transaction re-read and compare snapshot, then perform local verification only |
| `_append_authenticated_event()` | Signs event and next chain head | Called from `transition()` transaction | Accept a prepared event/head signature bundle; do not call a signer |
| `_insert_legacy_anchor()` | Protects migration-prefix anchor and initializes chain head | Called from `create()` transaction | Prepare anchor/head signatures before transaction or remove unnecessary legacy-anchor creation for new authenticated records through a separately tested schema change |
| `_migrate_v3()` | Protects legacy-prefix anchors | Executes inside `BEGIN IMMEDIATE` | Split migration candidate enumeration/signing from short transactional revalidation and insertion |
| `_migrate_v4()` | Verifies anchors and authenticates chain-head baseline | Executes inside `BEGIN IMMEDIATE` | Require local verifiers; if a verifier can perform network I/O, migration is blocked until the verification is moved out and the source snapshot is revalidated |
| `_migrate_v5()` | Loads/authenticates existing records | Executes inside `BEGIN IMMEDIATE` | Require local verifiers and exact key metadata; no remote verification in migration transaction |
| `get()`, `list_events()` | Verify record, legacy anchor, chain head and event chain | No explicit write transaction; reads run under the store lock | Use local verifiers for deterministic offline reads; remote verifier calls are not allowed to hold store locks |
| `_load_row()`, `_verify_legacy_anchor()`, `_verify_event_chain_head()` | Resolve and invoke historical verifiers | Call context depends on caller; some callers are inside write transactions | Resolver must return a local-only verifier; enforce and test this contract |

This audit is the implementation baseline for Gate 1. It is not evidence that the current code is already safe for a remote KMS signer. In particular, the current `protect()` calls in `create()`, `transition()`, `_append_authenticated_event()`, `_insert_legacy_anchor()`, and `_migrate_v3()` occur in transaction-controlled paths.

## 15. Immediate implementation sequence

1. Introduce a typed prepared-authentication bundle for record, event, anchor, and chain-head artifacts.
2. Refactor `create()` to build and authenticate a complete candidate before `BEGIN IMMEDIATE`; commit only after local verification and uniqueness checks.
3. Refactor `transition()` into snapshot-read, candidate-authentication, and CAS-commit phases. Revalidate record version, state, key ID, and chain-head tuple inside the write transaction.
4. Change `_append_authenticated_event()` to persist prepared bytes only; remove all signer calls from the transaction helper.
5. Add instrumented signer/verifier tests that fail if a remote-capable operation is invoked while `connection.in_transaction` is true.
6. Refactor migrations separately with explicit versioned candidate snapshots; do not combine schema migration refactoring with the first create/transition refactor.
7. Only after exact-head CI passes these tests may a provider adapter be considered.


## 16. Additional Gate 1 dependency: durable event-ID reservation

A code-level review of the Schema v6 identity-head implementation found an additional prerequisite not captured in the initial prepare/sign/commit sequence.

The event-ID identity head authenticates the complete ordered event mapping, including each globally allocated `event_id`. A new identity-head signature therefore cannot be prepared until the candidate event ID is known. Today, SQLite assigns `event_id` during the event INSERT inside the write transaction. Signing the new identity head after that INSERT would still invoke the signer while the transaction is open and would violate invariant 1.

Before enabling a remote signer, introduce a durable event-ID reservation mechanism:

1. Add a dedicated allocator/reservation table with a monotonically increasing high-water mark.
2. Reserve one ID in a short, independent SQLite transaction before candidate signing. Commit the reservation and close that transaction before any KMS/network call.
3. Permit gaps: a failed signature, CAS conflict, process crash, or rejected create/transition may consume a reserved ID. IDs must never be reused.
4. Prepare the event envelope, event signature, chain-head signature, and event-ID identity-head signature using that reserved ID outside the main write transaction.
5. In the main `BEGIN IMMEDIATE` transaction, re-read the record and authenticated heads, verify the snapshot/CAS conditions, locally verify every prepared signature, then INSERT the event with the explicit reserved `event_id` and update record, event-chain head, identity head, and related rows atomically.
6. Ensure the event table continues to enforce global uniqueness. A reservation is not evidence that an event was committed; unused IDs remain harmless gaps.
7. Initialize the allocator during migration to a value strictly greater than the maximum existing event ID. The migration must preserve all existing IDs and must not rewrite history.
8. Test concurrent reservations across independent SQLite connections/processes, crash after reservation, duplicate/invalid reservation rejection, CAS losers, and no ID reuse after restart.

The allocator reservation is a separate local database transaction, not a distributed transaction with KMS. It must finish before remote signing begins. Never hold the allocator transaction or a SQLite write lock while waiting for KMS.

This dependency also applies to `create()`, `transition()`, and any migration that must create a newly authenticated identity head. Schema v6's current local-HMAC path may continue to allocate IDs through SQLite, but the remote-KMS Gate 1 refactor must not be implemented until explicit ID reservation is designed, migrated, and tested.

Accordingly, Gate 1 is refined into two prerequisites: (a) durable event-ID reservation, then (b) prepare/sign outside transaction with local-verify/CAS commit. The existing design's step that pre-signs a complete identity-head bundle before the main transaction is incomplete without this allocator.


## 17. Schema v7 durable event-ID reservation implementation

PR #170 now contains an initial local allocator implementation:

- Schema v7 adds `prepared_call_recovery_event_id_allocator(singleton, high_water)`.
- The v6→v7 migration verifies each existing record's legacy anchor, authenticated event-chain head, and authenticated event-ID identity head before seeding the allocator from the maximum existing `event_id`.
- `_reserve_event_id()` uses a separate `BEGIN IMMEDIATE` transaction, compare-and-swap updates the high-water mark, commits, and returns the reserved ID before the caller opens its record/event write transaction.
- `create()` and `transition()` reserve IDs before their main write transaction and insert the event using the explicit reserved ID.
- Abandoned reservations and failed CAS attempts may create gaps. IDs are not intentionally reused. SQLite's global primary-key constraint remains the final uniqueness guard.
- The intended tests cover reservation durability across reopen, six-process reservation races, and v6→v7 migration seeding.

This is a partial Gate 1 prerequisite, not a completed KMS-safe persistence refactor. Record, event, chain-head, legacy-anchor, and event-ID-head authentication still uses the current protector in transaction-controlled paths. No remote signer or remote verifier may be configured on this implementation.

The allocator's guarantee is limited to SQLite's committed local high-water state under the configured database durability model. It does not provide an external monotonic anchor and cannot detect whole-database rollback or a privileged attacker rewriting an unused reservation gap. Do not describe it as protection against arbitrary database-file tampering. A future threat model requiring rollback resistance must add a separately trusted monotonic anchor.

Validation: exact code commit `dcc813187114271c95c17f18b154aba7dc1ccdad` passed GitHub Actions Run `52328617068` with 1,194 tests in 37.19 seconds. Coverage includes durable reservation gaps, six-process reservation races, v6→v7 migration seeding, rejection of allocator rollback below committed history, and a stale-CAS loser consuming an ID without reuse. This evidence validates the local allocator implementation, not remote-KMS transaction safety or production readiness.

### 17.1 Allocator exhaustion boundary and exact-head validation

The allocator now rejects a high-water mark at or above the signed SQLite INTEGER maximum (2^63 - 1) before attempting to increment it. The operation raises `RecoveryStoreError`, rolls back the reservation transaction, and leaves the persisted high-water mark unchanged. It must not wrap, overflow, or reuse an earlier event ID.

Validation: exact PR head `26561828c3c4f9f0e87fdaa87e6e50d5b9a5a9f1` passed GitHub Actions Run `52329306962` with **1,195 tests passed** in 53.71 seconds. The workflow checked out PR merge commit `63df25bbc08019ef862963b4ac122b5bee7a59a5`, which contains that exact PR head. The additional test `test_recovery_event_id_allocator_exhaustion_fails_without_overflow` verifies the exhaustion error and unchanged high-water state.

This validation covers the local Schema v7 allocator and its exhaustion boundary only. It does not establish that remote signing or remote verification is safe inside the current store; Gate 1's prepare/sign/local-verify/CAS refactor remains outstanding.

## 18. Gate 1 contract foundation (not yet wired into the store)

The branch now defines `src/aios_harness/authentication.py` with distinct contracts:

- `RemotePreparedCallSigner.sign(key_id, canonical_payload)` represents host-managed signing that may perform network/KMS I/O.
- `LocalPreparedCallVerifier.verify(canonical_payload, authenticator)` represents deterministic verification using locally available public material.
- `LocalPreparedCallVerifierResolver.resolve_local(key_id)` explicitly represents no-network verifier resolution.
- `PreparedAuthenticationArtifact` is an immutable purpose/key/payload/authenticator tuple.
- `PreparedAuthenticationBundle` binds a record ID, expected record version, reserved event ID, one key identity, and unique immutable authentication artifacts.

The bundle validates its structural invariants but does not itself authorize persistence. The SQLite transaction must still re-read the snapshot, enforce CAS conditions, and locally verify every artifact before committing.

Initial tests cover immutable bundles, invalid event reservations, key-identity mismatch, duplicate artifact purposes, and empty authentication material. These contracts are a preparatory API foundation only: the existing `SQLitePreparedCallRecoveryStore` has not yet been rewired to consume them, and its current protector/resolver paths remain transaction-unsafe for remote KMS use. Do not configure a remote signer or remote verifier against the existing store.

### 18.1 Exact-key local verifier registry

The authentication foundation now includes `StaticLocalPreparedCallVerifierResolver`. It accepts only an immutable in-process mapping whose registry key exactly matches each verifier's `key_id`, and `resolve_local()` fails closed when an exact key is unavailable. It performs no network lookup and has no fallback to another key version.

Tests cover exact-key resolution, missing-key failure, and registry identity mismatch. This is a local verifier registry primitive; it is not yet connected to `SQLitePreparedCallRecoveryStore`. The existing store still uses its legacy resolver path until the transaction-safe integration is implemented.

### 18.2 Freeze the local verifier registry

The local verifier registry now copies the caller-provided mapping and stores the copy behind a read-only mapping proxy. Subsequent mutation of the caller's original dictionary cannot add, replace, or redirect a verifier after construction; direct mutation through the registry's internal mapping is rejected. This prevents a mutable key registry from changing verifier identity between preflight and local verification.

Regression coverage verifies source-map mutation isolation, exact-key lookup after construction, and read-only registry storage. This still does not integrate the new resolver into the SQLite store.

### 18.3 Freeze the legacy recovery key resolver registry

The store's existing `StaticPreparedCallRecordKeyResolver` now also copies the supplied verifier mapping and exposes the copy through a read-only mapping proxy. This closes the same registry-mutation window on the legacy `key_resolver` path used by the current SQLite store. Caller mutation after construction cannot replace a verifier or add a historical key; exact-key lookup continues to fail closed. A regression test covers both detached-copy behavior and rejected direct mutation.

This is a registry integrity hardening only. It does not make the current resolver remote-safe: the store still calls `resolve()` from verification paths that may execute while a SQLite transaction is open. Full Gate 1 remains blocked on moving all signing and verification preparation out of transaction control paths and using a strictly local verifier during commit.

### 18.4 Complete bundle preparation primitive

`prepare_authentication_bundle()` now accepts an explicit signer, key identity, record/CAS identity, reserved event ID, and an ordered tuple of purpose-bound canonical payloads. It signs the complete set before returning an immutable `PreparedAuthenticationBundle`; duplicate purposes, malformed payloads, and empty signer outputs are rejected. If any signer call fails, no partial bundle is returned to the caller.

Regression tests cover all-artifact signing and snapshot binding, signer failure partway through preparation, duplicate/invalid payload sets, and empty signer output.

This is still a preparation primitive, not SQLite store integration. The caller must invoke it outside a SQLite transaction/write lock. `SQLitePreparedCallRecoveryStore.create()` does not yet build or consume this bundle, and no claim is made that the transaction boundary has been refactored.


### 18.5 Remote-signing integration for record creation only

The store now has an opt-in remote-signing path for `create()`. It is intentionally narrower than full Gate 1 and must not be generalized to transitions or migrations.

When configured with all three values — `signer`, `signing_key_id`, and `local_verifier_resolver` — `create()` performs the following sequence:

1. Reserve the event ID through the existing independent Schema v7 allocator transaction.
2. Outside the record write transaction, construct the canonical record payload, authenticated creation-event envelope and digest, legacy-prefix anchor payload, event-chain-head payload, and event-ID identity-head payload.
3. Call `prepare_authentication_bundle()` to sign all five purpose-bound payloads. A signer failure aborts before any record/event/head row is written; the already-reserved event ID remains a permitted gap.
4. Resolve the exact local verifier once, also before `BEGIN IMMEDIATE`.
5. Open the main write transaction, verify all five prepared artifacts with that verifier, and insert the record, creation event, legacy anchor, chain head, and event-ID identity head atomically. The new path does not call `_insert_legacy_anchor()` or `_refresh_event_id_head()`, because those helpers sign while the transaction is open.
6. A duplicate-record loser rolls back all rows. Its prepared signatures are discarded and its reserved event ID is not reused.

The regression suite `tests/test_recovery_remote_signing.py` instruments signer, resolver, and verifier calls. It checks that all signer calls and the one resolver call occur outside the write transaction, all five verifier calls occur inside it, and signing/verification failures leave no partial record or event/head rows. It also checks that a duplicate create consumes a fresh reservation and does not reuse the first bundle.

**Scope boundary:** this does not complete Gate 1. The existing `transition()` path still uses the legacy protector and invokes record/anchor/chain verification through the store's resolver while its SQLite transaction is open. Schema migrations also retain their existing local-protector behavior. Do not configure a remote-capable resolver for those paths and do not claim remote-KMS safety for transition, migration, or the store as a whole. Those paths require their own prepare/resolve-before-transaction and local-verify/CAS refactors, including careful handling of changing record and chain-head snapshots.


### 18.6 Verifier-only reopen mode and read-only verification contract

The store constructor now permits a verifier-only configuration: provide `signing_key_id` and `local_verifier_resolver`, while omitting `signer`. This allows a process that has public verification material but no signing/KMS permission to reopen and verify records created by that key. Remote creation still requires all three configuration values. If no signer is configured, `create()` continues to use the legacy local protector path.

The event and chain-head verification helpers now consume the `PreparedCallRecordVerifier.verify()` interface directly; they no longer require a verifier to expose `protect()`. This preserves the intended separation between signing authority and read-only verification authority.

Regression coverage includes closing a remotely signed store and reopening it with only a local verifier, with all five historical authentication checks resolving outside a write transaction.

**Remaining boundary:** `transition()` is not yet Gate 1-safe. Its current verification calls still resolve historical verifiers from within the SQLite write transaction, and its record/event/head signing remains on the legacy protector path. The local resolver contract forbids network access, but the stricter prepare/resolve-before-transaction requirement has not yet been applied to transitions. Migration signing also remains unchanged.


### 18.7 Remote-signing integration for state transitions

The opt-in remote-signing path now covers `transition()` as well as `create()`. The transition path is deliberately snapshot-bound:

1. Reserve a database-wide event ID before signing. A failed attempt may leave a permanent allocator gap.
2. Discover the record, legacy-anchor, event-chain-head, event-ID-head, and authenticated event key IDs. Resolve every required verifier through `resolve_local()` before opening a SQLite transaction. Missing historical verification material fails closed.
3. Open a read transaction, install only the pre-resolved verifier cache, authenticate the legacy anchor, full event chain, event-ID mapping, and current record, then capture the complete record/anchor/head/event snapshot. Commit the read transaction before remote signing.
4. Construct the next record payload, transition event envelope, event-chain-head payload, and event-ID identity-head payload from that authenticated snapshot. Sign the four purpose-bound artifacts outside SQLite transactions.
5. Open `BEGIN IMMEDIATE`, re-read and compare the complete snapshot (including all event rows and all three integrity metadata rows), locally verify all prepared artifacts, then perform the record-version CAS and update the event, chain head, and event-ID head in one transaction.
6. If another writer changes any snapshot component during signing, the transition aborts with a version conflict. Prepared signatures are discarded; the reserved event ID is not reused.

The implementation does not re-sign the legacy migration anchor during transitions. It preserves that anchor and advances the authenticated event-chain and event-ID heads using the newly signed transition event.

Regression tests cover successful remote transitions, signer calls outside transactions, local verifier resolution outside transactions, local verification during transaction-scoped snapshot validation and final commit, and signing failure without partial state/event/head updates.

**Scope boundary:** remote-signing mode for `create()` and `transition()` is now implemented, but this is not a claim that all store operations are KMS-safe. Schema migrations still use their existing local-protector path. Read APIs continue to use the configured verifier resolution behavior outside this transition-specific cache. Production KMS integration still requires a concrete host signer and a strictly local public-key verifier implementation, plus separate migration refactoring and operational key lifecycle validation.


### 18.8 Historical-key verification during active-key rotation

Remote transition now has a regression matrix for a record created under key A and transitioned under active key B:

- The preflight resolver discovers and resolves every key identity referenced by the record, legacy anchor, event-chain head, event-ID identity head, and authenticated event rows before opening the read transaction.
- The old creation event and legacy migration anchor remain authenticated under key A. The new transition event and the two advancing heads are authenticated under key B. The record payload is re-authenticated under key B.
- The transition's read snapshot verifies the complete historical chain using the pre-resolved local A/B verifiers. The write transaction uses the already-resolved B verifier for the four prepared artifacts.
- If any historical verifier is unavailable, the transition fails closed before asking the remote signer to create a new bundle. The event-ID reservation may remain as a gap; no record, event, or integrity-head state is changed.
- The store's ordinary read path still requires its configured historical key resolver to retain old verification material. The local resolver used by remote transition is not a replacement for durable historical key-retention policy.

This test coverage validates key identity continuity and fail-closed behavior at the application boundary. It does not implement key revocation policy, KMS key deletion recovery, cross-database key migration, or automated retirement of old public verification material.


### 18.9 Fail-closed schema migration boundary for remote-signing mode

The schema v2–v7 migration routines still perform their own local-protector operations and may resolve historical verifiers while holding SQLite migration transactions. They have not been refactored into a prepare/verify/CAS migration protocol. Therefore the remote-signing constructor now refuses to open a populated database whose schema version is below v7.

- An empty database may still initialize to v7 because no historical record or event authentication is needed during migration.
- A populated v1–v6 database must first be upgraded through the dedicated local migration workflow, then reopened in remote-signing mode.
- The guard executes before schema DDL or migration mutation and leaves the populated legacy database unchanged.
- A regression test verifies that no remote signature is requested, the schema version remains v6, and existing records remain present after rejection.

This is an intentional safety barrier, not a completed remote-KMS migration implementation. A future migration adapter must pre-resolve every historical verifier and prepare every required authenticator outside the migration transaction, then revalidate a complete migration snapshot and commit only local verification plus CAS-bound writes. Until that work is complete, do not describe schema migration as KMS-safe.


#### Safe operator handoff for a populated pre-v7 database

Until the dedicated remote migration adapter exists, the supported boundary is:

1. Stop writers and take the host's normal recoverable database backup.
2. Open the populated database in migration-only mode with the historical local protector and the historical key resolver. Do not configure a remote signer for this migration process.
3. Allow the existing v1–v7 migration chain to complete and validate schema v7. Preserve the historical local verification material; do not silently replace or relabel its key identity.
4. Close the migration process. Reopen the v7 database in remote-signing mode with the active KMS signer/key ID, a local verifier resolver that can verify both historical and active keys, and a historical key resolver that retains the old key versions for ordinary read APIs.
5. Verify a read-only record/event audit before enabling writes. The first successful remote transition re-authenticates the record under the active KMS key while preserving the historical creation event and legacy anchor under their original key.

This handoff is an operational sequence, not an automated migration command. It assumes the historical local key is still available and does not make a legacy HMAC key equivalent to a KMS-managed key.


### 18.10 Snapshot-bound migration authentication primitive (not yet Store-integrated)

A first reusable migration-authentication primitive now exists in `src/aios_harness/migration.py`.

`prepare_recovery_migration_bundle()` accepts a stable logical database identity, source/target schema versions, a 32-byte digest of the complete migration snapshot, the target key identity, and a set of `(record_id, purpose, canonical_payload)` artifacts. It derives a deterministic migration ID from the database/schema/snapshot identity, then signs each artifact outside SQLite transaction control. Every signed canonical envelope binds:

- logical database identity and deterministic migration ID;
- source and target schema versions;
- the complete snapshot digest;
- record ID, artifact purpose, exact key ID, and the full canonical migration payload.

The immutable bundle rejects duplicate `(record_id, purpose)` pairs and mixed key identities. `verify_prepared_recovery_migration_bundle()` accepts an already-resolved local verifier, checks exact key identity, and verifies every artifact without performing key resolution. The caller is responsible for resolving the verifier before opening the write transaction.

Regression tests cover stable migration identity for the same snapshot, identity changes for a different database or snapshot, artifact verification, immutable output, duplicate/malformed input rejection, wrong-key rejection, and signer failure without a returned partial bundle.

**Critical scope boundary:** this is a preparation/verification contract only. `SQLitePreparedCallRecoveryStore._initialize()` and `_migrate_v2()` through `_migrate_v7()` are not yet integrated with it. No automated remote-KMS schema migration is implemented, and populated pre-v7 databases remain blocked from remote-signing startup. The next implementation stage must add a read-only migration snapshot/fingerprint, derive exact v2–v7 DDL and per-record artifacts, resolve historical verifiers before signing, prepare all remote signatures, then use one `BEGIN IMMEDIATE` transaction to revalidate the full snapshot, verify the prepared artifacts locally, apply all DDL/data changes, and advance `user_version` atomically. The migration must preserve `legacy_unverified` history semantics and must never claim that migration-time authentication proves pre-migration historical truth.


**Signing failure and retry semantics:** if the signer succeeds for earlier artifacts and then fails, those earlier remote signatures may already exist in the KMS audit trail, but the helper returns no partial bundle and the database remains untouched. A retry against the identical database/schema/snapshot derives the same migration ID and canonical artifact payloads; it may request signatures again. This is not an exactly-once KMS invocation guarantee. The eventual coordinator must treat any incomplete preparation as abandoned, never commit a subset, and only accept a complete bundle whose every artifact verifies locally against the unchanged snapshot.



### 18.11 Authenticated migration artifact inventory

The migration bundle primitive now includes a separately signed canonical manifest. The manifest binds the database and migration identity, source/target schema versions, snapshot digest, key identity, and a deterministically sorted inventory of every artifact. Each inventory entry includes the artifact's record ID, purpose, key ID, canonical-payload digest, and authenticator digest.

Verification reconstructs the expected manifest from the received artifact tuple, requires byte-for-byte equality with the stored manifest payload, and verifies the manifest authenticator using the already-resolved local verifier before verifying individual artifacts. Removing an artifact, replacing an artifact, or modifying its authenticator therefore invalidates the inventory even if every remaining artifact is individually valid.

Regression coverage includes truncating a two-artifact bundle and tampering with the manifest authenticator.

**Scope boundary:** this closes artifact-inventory omission within the prepared bundle. It does not establish that the caller supplied a complete migration snapshot or complete set of migration artifacts. Only a future Store-integrated coordinator that derives the expected inventory from a validated database snapshot and compares it during the final transaction can establish that completeness. The migration primitive remains non-Store-integrated; no remote-KMS schema migration is claimed.


### 18.12 Deterministic recovery migration snapshot

`src/aios_harness/migration.py` now provides `RecoveryMigrationSnapshot` and `capture_recovery_migration_snapshot()`.

The snapshot captures, under one consistent SQLite read transaction when the caller has not already opened a transaction:

- `PRAGMA user_version` and the logical database identity;
- SQL definitions for recovery tables, indexes, and triggers;
- column metadata and all rows from the known recovery record, event, legacy-anchor, event-chain-head, event-ID-head, and event-ID allocator tables;
- the event table's `sqlite_sequence` AUTOINCREMENT high-water value when present.

Rows are normalized deterministically, BLOB values are represented as hex, and the canonical JSON envelope is SHA-256 hashed. The returned immutable snapshot carries both canonical bytes and the digest; construction rejects a digest that does not match the payload. If a caller already owns a transaction, capture preserves it and reads from that transaction rather than committing or rolling it back.

Regression tests cover repeatability, database identity binding, record/allocator/schema mutations, schema-object changes, read-only behavior, and caller-owned transaction preservation.

**Scope boundary:** this is a logical snapshot of the enumerated recovery schema, not a byte-for-byte database image. It does not include unrelated application tables, SQLite page layout, WAL bytes, filesystem metadata, or protection against whole-database rollback. The future coordinator must ensure the allowlist is complete for every migration input and must compare a freshly captured snapshot inside its final write transaction before applying prepared artifacts.


### 18.13 Snapshot-bound bundle preparation and final revalidation guard

`prepare_recovery_migration_bundle_from_snapshot()` derives database identity, source schema version, and snapshot digest directly from a `RecoveryMigrationSnapshot`, reducing caller-side identity mismatch.

`assert_recovery_migration_snapshot_unchanged()` is the final compare-and-swap precondition primitive. It requires an active caller-owned SQLite transaction, captures the live logical snapshot again, and raises `RecoveryMigrationSnapshotConflict` if its digest differs from the prepared snapshot. It neither commits nor rolls back the caller's transaction.

The eventual migration coordinator must call this guard only after acquiring `BEGIN IMMEDIATE`, then perform local signature verification and all schema/data writes before committing. The helper checks that a transaction exists; it cannot independently prove that the caller acquired an immediate write reservation. It is a guard primitive, not yet a complete migration executor.


### 18.14 Snapshot-bound bundle verification

`verify_prepared_recovery_migration_bundle_for_snapshot()` checks that the bundle's database identity, source schema version, and digest exactly match the supplied immutable snapshot before performing manifest and artifact signature verification. A valid signature over a different snapshot is rejected with `RecoveryMigrationSnapshotConflict`.

This prevents a correctly signed but stale or cross-database bundle from being accepted by a caller that has the current snapshot available. The final transactional revalidation guard remains separately required immediately before writes.


### 18.15 Snapshot schema coverage against the production recovery schema

The snapshot table allowlist has been checked against the actual SQLitePreparedCallRecoveryStore v7 schema: the recovery record, event log, legacy anchors, event-chain heads, event-ID heads, and event-ID allocator. Snapshot coverage tests instantiate the real store, create a recovery record, and assert that all six tables, their expected rows, the event index, and append-only triggers are represented. Synthetic SQLite fixtures remain useful for focused isolation tests but are not the sole evidence of schema coverage.


### 18.16 Snapshot-derived complete artifact inventory

`prepare_complete_recovery_migration_bundle_from_snapshot()` derives the signed inventory directly from the immutable snapshot. It emits a database-metadata artifact, one schema artifact for every allowlisted recovery table (including explicitly absent tables), and one row artifact for every captured row. Row identities use declared SQLite primary-key columns; rows without a primary key use deterministic sorted-row positions. The database metadata artifact binds the captured schema-object inventory and event AUTOINCREMENT sequence.

`verify_complete_recovery_migration_bundle_for_snapshot()` first verifies the snapshot binding, manifest, and signatures, then independently derives the expected inventory from the supplied snapshot and requires exact identity and payload equality. A caller-created, correctly signed but incomplete artifact list is therefore not accepted by the complete-verification API. This proves completeness relative to the captured snapshot protocol and its fixed table allowlist; it does not cover unrelated application tables or provide a byte-for-byte database image.

The complete-inventory derivation also rejects snapshots whose table-name set is not exactly the six-table migration allowlist. This prevents a syntactically valid, re-digested snapshot that omits an allowlisted table from being treated as complete. This remains a logical snapshot contract, not a defense against a caller that substitutes a wholly different trusted database identity or an out-of-band database rollback.

The complete-inventory parser also validates the snapshot envelope's schema-object tuple shape, event AUTOINCREMENT sequence shape, table presence/absence consistency, non-empty column metadata for present tables, unique column names, and row-to-column cardinality. Malformed or internally inconsistent snapshot envelopes are rejected before any remote signing request is made.


### 18.17 Deterministic schema migration plan

`build_recovery_migration_plan(snapshot, target_schema_version=...)` now emits an immutable, snapshot-bound plan for adjacent schema transitions within the currently implemented v1–v7 schema history. The plan binds database identity, source/target versions, snapshot digest, and deterministic migration ID. It enumerates each adjacent transition and its required invariants: v1→v2 event-integrity metadata (legacy events remain explicitly unverified); v2→v3 legacy-prefix anchors (without re-certifying legacy events); v3→v4 authenticated event chain; v4→v5 key identity/resolution; v5→v6 event identity head; v6→v7 monotonic event-ID allocator.

This is a reviewable planning primitive only. It does not execute or transform schema/data, does not prove that each legacy migration can be safely replayed against every database shape, and does not yet implement a coordinator. Targets above v7 are rejected until a concrete schema migration and acceptance matrix are defined. The executor must consume the immutable plan, derive its writes from the captured snapshot, prepare remote signatures outside SQLite transactions, then acquire `BEGIN IMMEDIATE`, revalidate the snapshot, verify locally, apply all changes, update `user_version`, and commit atomically.


#### 18.18 Canonical migration-plan authentication

The complete snapshot-derived artifact inventory now includes a dedicated `snapshot:migration:plan` artifact. Its canonical payload binds database identity, migration ID, source and target schema versions, snapshot digest, every adjacent step ID, and each step's required invariants. `RecoveryMigrationPlan` also rejects step IDs or invariant sets that differ from the fixed v1→v7 transition contract. This closes a semantic gap in which the prior migration ID bound source/target/snapshot but did not authenticate the exact operation sequence. The signed plan remains a declarative contract; it is not executable DDL and does not make the current per-version store migration methods atomic as a group.


#### 18.19 Executor refactor gate — per-version CAS is implemented; multi-version atomicity remains open

The current `SQLitePreparedCallRecoveryStore._initialize()` creates the base schema in its own transaction, then invokes `_migrate_v2()` through `_migrate_v7()` sequentially. Each version step owns a separate write transaction and validates between commits. Therefore a multi-version upgrade can still leave a valid intermediate schema version if a later step fails. The current implementation does **not** provide one atomic transaction for a multi-version upgrade. Do not claim all-or-nothing behavior.

The base-schema creation has already been extracted into transaction-neutral `_create_recovery_base_schema(connection)`, and v1→v2 into `_apply_recovery_schema_v2(connection)`. These primitives avoid `executescript()` and preserve a caller-owned transaction. Equivalent transaction-neutral apply primitives have not yet been extracted for v3→v7.

The per-version preparation boundaries have since been hardened:
- v3 prepares legacy-anchor signatures outside the write transaction and compares a source fingerprint after `BEGIN IMMEDIATE`.
- v4 pre-resolves historical verifiers, validates the read snapshot, signs chain-head artifacts outside the write transaction, and applies them after source-fingerprint comparison.
- v5 pre-resolves historical verifiers and validates the source before applying record key identities under a write transaction.
- v6 verifies existing heads or prepares new event-ID-head signatures outside the write transaction, then compares the complete source fingerprint before applying. Verified existing heads are preserved when a schema-version marker is repaired.
- v7 pre-resolves historical verifiers, validates the v6 state in a read transaction, and compares the source fingerprint before initializing the allocator.
- v2 remains a transaction-neutral DDL primitive wrapped by the existing per-step transaction owner.

These changes establish per-step preparation/CAS boundaries. They do not make the sequence v2→v7 atomic, and they do not yet constitute a single migration coordinator. A coordinator must prepare all required artifacts against one immutable source snapshot, then acquire one `BEGIN IMMEDIATE`, revalidate the exact source snapshot, verify prepared signatures using local verifiers only, apply transaction-neutral DDL/data transformations for the entire selected version range, update the final `PRAGMA user_version`, and commit once. It must not call the existing per-version transaction-owning methods from inside its transaction.

The snapshot inventory + signed plan bundle authenticates source state and declarative step semantics only; it is not yet a complete set of target write artifacts and is not executable.

Required acceptance gates before enabling the coordinator: (1) transaction-neutral apply primitives for v2→v7; (2) no remote signer or verifier calls under SQLite transactions; (3) exact whole-source snapshot CAS; (4) all target artifacts prepared and locally verified; (5) rollback of the entire multi-version range on DDL/data/verification/commit failure; (6) restart and retry behavior; (7) preservation of legacy-unverified status, historical key identities, and exact event IDs; (8) proof that no partial migration receipt or final `user_version` survives a failed transaction.


#### 18.20 Current-version snapshot attestation

Complete inventory bundles also support `target_schema_version == source_schema_version` as a zero-step snapshot-attestation plan. This is not a schema migration and performs no DDL; it allows a current v7 database to receive a complete, signed inventory without inventing a v8 target. Forward migrations still require every adjacent step and remain limited to the defined v1–v7 transition contracts.


#### 18.21 No-op attestation is restricted to snapshot-derived bundles

The generic `prepare_recovery_migration_bundle()` API continues to require a strictly forward schema transition. Equal source/target versions are accepted only through `prepare_recovery_migration_bundle_from_snapshot()` (and therefore the complete snapshot-derived wrapper), where the signed plan is a zero-step attestation of the exact captured database state. This prevents callers of the generic arbitrary-payload API from labeling a same-version artifact collection as a migration.


#### 18.22 First transaction-neutral schema primitive: v1→v2

`_apply_recovery_schema_v2(connection)` is extracted as a transaction-neutral primitive. It performs only idempotent event-table metadata DDL and sets `PRAGMA user_version=2`; it never issues `BEGIN`, `COMMIT`, or `ROLLBACK`. The existing store method `_migrate_v2()` remains the transaction owner and wraps this primitive in `BEGIN IMMEDIATE`/`COMMIT`, preserving existing initialization behavior. Tests prove that the primitive preserves a caller-owned transaction, that a caller rollback removes both its DDL and version update, and that repeated application within the same transaction is idempotent.

This is the first isolated migration primitive only. It does not yet make the v1→v7 sequence atomic. v3 still requires prepared authentication artifacts outside the transaction, while v4/v6 require local-verifier preparation and exact snapshot revalidation. Base schema creation also still uses `executescript()` and must be split into individual transaction-safe statements before a coordinator can own the complete upgrade transaction.


#### 18.23 Base schema creation no longer uses executescript()

`_create_recovery_base_schema(connection)` now creates the two base tables, event index, and append-only triggers through individual `execute()` statements and never owns transaction boundaries. `_initialize()` wraps this primitive and the initial `user_version=1` assignment in one `BEGIN IMMEDIATE` transaction. This removes `executescript()`'s implicit transaction behavior from base-schema initialization and allows a caller-owned coordinator transaction to reuse the same primitive later. A rollback test verifies the base tables and triggers disappear together. The base-schema transaction and subsequent v2–v7 migrations are still separate commits; whole-range atomic migration is not yet implemented.


#### 18.24 Per-version migration signer/verifier boundary audit

The v3→v7 preparation/apply paths have been revised so that migration signing and historical-key resolution are prepared before the corresponding write transaction. In particular, v6 no longer calls the active protector while holding `BEGIN IMMEDIATE`; it verifies any already-present event-ID heads and preserves their original key identities, or prepares signatures for missing heads before the write transaction. v5 similarly preserves an existing `key_id` column only when its values match the authenticated legacy-anchor identities. v7 resolves the historical verifiers before its read-snapshot validation and performs only local cached verification while preparing the allocator state.

The current PR CI run `52344821854` passed on exact HEAD `b4f4648d8d78fe1304a72033e4f756d424e9577a`. This is evidence for the current test suite only; it is not evidence of a unified atomic multi-version migration or production readiness.


#### 18.25 Second transaction-neutral schema primitive: v4→v5 key identity

`_apply_recovery_schema_v5(connection, prepared_key_ids)` is now extracted as a transaction-neutral apply primitive. It only applies deterministic schema/data writes derived from the previously verified legacy-anchor identities, sets `PRAGMA user_version=5`, and never begins, commits, or rolls back a transaction. The existing `_migrate_v5()` remains the transaction owner and invokes the primitive after its pre-transaction verifier resolution, read-snapshot validation, and write-transaction source-fingerprint CAS.

Tests verify that the primitive preserves a caller-owned transaction, that rollback removes both the additive key-identity column/data and schema-version update, and that an already-present key identity is preserved only when it matches the authenticated historical anchor identity. This is the second isolated apply primitive; v3, v4, v6, and v7 still need equivalent transaction-neutral apply extraction before a unified coordinator can execute the full range atomically.


#### 18.26 Transaction-neutral apply primitives v3→v7 extracted

The remaining per-version DDL/data apply operations are now extracted from their transaction-owning migration wrappers:
- `_apply_recovery_schema_v3(connection, prepared_anchors)`: creates the legacy-anchor table and inserts pre-signed anchor artifacts.
- `_apply_recovery_schema_v4(connection, prepared_heads)`: creates the authenticated event-chain-head table and inserts pre-signed chain heads.
- `_apply_recovery_schema_v5(connection, prepared_key_ids)`: adds/preserves record key identities after validating their expected historical anchor identity.
- `_apply_recovery_schema_v6(connection, prepared_heads, preserve_existing=...)`: creates pre-signed event-ID heads or preserves an already verified existing head table during schema-marker repair.
- `_apply_recovery_schema_v7(connection, high_water)`: creates the monotonic event-ID allocator from a pre-validated high-water value.

Together with the existing v1→v2 primitive, all adjacent schema-version apply operations now have transaction-neutral entry points. Their contract is that they do not begin, commit, or roll back SQLite transactions; the caller owns the transaction. Tests explicitly start a caller-owned transaction, invoke each primitive, verify the uncommitted schema/data state, then roll back and assert both DDL and `user_version` are reverted.

This is an important prerequisite, not the unified migration coordinator. The existing `_migrate_v2()`…`_migrate_v7()` wrappers still own separate transactions and perform per-version source checks. Next work is to define one coordinator preparation artifact set spanning the full requested version range, validate all historical data and prepare every signature outside the write transaction, then call these primitives under one coordinator-owned `BEGIN IMMEDIATE` after a full-source snapshot CAS. Do not invoke the existing transaction-owning wrappers from that coordinator.

#### 18.27 Unified preparation contract

The migration module now exposes one immutable preparation object and two orchestration functions:
- `prepare_recovery_migration(snapshot, target_schema_version, key_id, signer)` builds the canonical adjacent-version plan and signs the complete snapshot-derived inventory, including the plan artifact.
- `PreparedRecoveryMigration` binds the exact snapshot, plan, and signed bundle. Construction rejects mismatched database identity, source version, digest, migration ID, or target version.
- `verify_prepared_recovery_migration(prepared, local_verifier)` rebuilds the canonical plan and verifies the complete signed inventory against the captured snapshot.

This API is deliberately preparation/verification only: it has no SQLite connection and cannot apply DDL or commit state. Remote signing is therefore structurally outside SQLite transaction control. The next coordinator layer must still acquire `BEGIN IMMEDIATE`, compare the current full snapshot to the prepared snapshot, perform local verification, and apply every adjacent-version primitive in that same transaction. Atomic migration execution remains unimplemented until those steps and injected-failure rollback tests exist.

#### 18.28 Verified migration payload handoff

`verified_recovery_migration_payloads(prepared, local_verifier)` now provides the coordinator's read-only handoff boundary. It first revalidates the canonical plan, snapshot binding, complete artifact inventory, and every signature; only then does it decode the signed payloads into a deterministic immutable tuple of `(record_id, purpose, payload_bytes)`.

The helper has no SQLite connection and performs no writes. It does not convert snapshot inventory artifacts into executable per-version migration inputs, and it does not imply that a verified inventory is sufficient to authorize a schema transition by itself. The coordinator must still derive each transition's concrete prepared inputs from the exact source snapshot and enforce each transition's invariants before applying the transaction-neutral primitives.

A test confirms deterministic ordering, unique identities, complete artifact cardinality, and inclusion of the authenticated migration-plan artifact.

#### 18.29 First atomic apply coordinator: schema v6→v7

`apply_recovery_migration_v6_to_v7(connection, prepared, verifier)` now closes the first end-to-end adjacent-version migration path:
- It accepts only a prepared v6→v7 plan and requires an idle SQLite connection; the coordinator owns the transaction.
- The allocator high-water mark is derived from the signed snapshot's complete event-table inventory, not from a caller-supplied integer.
- It acquires `BEGIN IMMEDIATE`, re-captures and compares the full logical snapshot, then locally verifies the prepared plan, complete artifact inventory, and signatures while the write reservation is held.
- It applies the existing transaction-neutral v7 primitive and updates `user_version` in the same transaction. The commit is singular; every exception rolls back both DDL and version metadata.
- No remote signer or network operation is invoked during apply. Snapshot conflict is fail-closed.

Fault-injection coverage includes successful seeding from historical event IDs, a concurrent source change rejected before DDL, and an exception after DDL proving that allocator creation and schema-version advancement both roll back.

This is intentionally the first supported coordinator slice, not a claim that v1→v7 is now one atomic transaction. Coordinating v1→v6 still requires deriving and preparing the concrete v3 legacy-anchor, v4 chain-head, v5 key-identity, and v6 event-identity inputs from one consistent source snapshot, then applying all adjacent primitives under one final transaction. Existing per-version migration wrappers remain separate transactions until that unified path is implemented and tested.

#### 18.30 v6→v7 negative-path coverage and validation boundary

Additional coordinator tests cover a genuinely empty event history (allocator seed zero), a rejecting local verifier, and event-history truncation. The rejecting verifier confirms that failed manifest verification leaves `user_version` at 6, creates no allocator table, and closes the transaction by rollback. The snapshot-derived allocator seed also requires the SQLite AUTOINCREMENT sequence to equal the maximum visible event ID; a sequence left above the visible maximum is treated as evidence of event-history truncation and rejected.

Validation boundary: the coordinator authenticates the complete logical snapshot and migration plan and validates event-ID shape/uniqueness for allocator seeding. It does not, by itself, replace the full historical v6 semantic verification performed by the store's `_prepare_v7_allocator` path (record authenticators, legacy anchors, event-chain heads, and event-ID heads using their historical key resolvers). Do not treat this coordinator as a production migration entry point until that semantic validation is brought into the prepared workflow using pre-resolved local verifiers, without remote operations inside the write transaction.

The existing store-owned v6→v7 migration preflight now enforces the same AUTOINCREMENT invariant after verifying record authenticators, legacy anchors, event-chain heads, and event-ID heads. A dedicated regression test advances `sqlite_sequence` without adding a visible event and confirms migration fails closed before creating the v7 allocator.
#### 18.31 Atomic v1→v2 coordinator slice

`apply_recovery_migration_v1_to_v2` is the first-schema-transition coordinator. It accepts only a prepared v1→v2 plan and a complete snapshot-bound migration bundle, requires an idle SQLite connection, acquires `BEGIN IMMEDIATE`, rechecks the logical snapshot, performs local bundle verification, applies `_apply_recovery_schema_v2`, and commits once. The v2 DDL adds event-integrity metadata with historical rows defaulting to `legacy_unverified`; it does not authenticate or rewrite legacy event payloads.

Regression coverage includes successful metadata installation, snapshot conflict with no partial DDL, and injected apply failure with DDL and `user_version` rollback. This is an adjacent-transition primitive, not yet the unified v1→v7 coordinator. In particular, v3–v6 typed historical artifacts still require their own snapshot-derived preparation and semantic verification before they can safely share one transaction.
#### 18.32 Typed v2→v3 legacy-anchor preparation and atomic apply

`prepare_recovery_migration_v2_to_v3` derives the complete record/event inventory from one immutable schema-v2 snapshot. Before any write transaction, it verifies each legacy parent-record authenticator with an explicitly identified local legacy verifier, validates record/database index binding, checks contiguous per-record event versions and event ownership, computes the legacy-prefix digest, and signs each anchor. It then signs a manifest binding the exact anchor inventory, migration identity, database identity, and snapshot digest.

`apply_recovery_migration_v2_to_v3` requires an idle connection, acquires `BEGIN IMMEDIATE`, rechecks the full logical snapshot, verifies the generic complete migration bundle plus typed anchor signatures and inventory locally, and applies the v3 anchor table/data and schema version in one commit. Snapshot conflict or apply failure rolls back the entire DDL/data change.

Historical events remain `legacy_unverified`: the migration authenticates the record and signs a digest of the ordered historical event prefix; it does not claim those old events were individually authenticated when originally written. The explicit legacy record key ID is required because v2 rows do not carry the later per-record key identity field. This is an adjacent v2→v3 coordinator, not yet a unified v1→v7 migration.
#### 18.33 Typed v3→v4 event-chain-head preparation and atomic apply

`prepare_recovery_migration_v3_to_v4` derives the exact chain-head inventory from a schema-v3 snapshot. It verifies every legacy-anchor signature using explicitly supplied key-ID-bound local verifiers, checks the record/anchor inventory and anchored event prefix, and validates any authenticated creation-event digest chain and signatures. It then signs one chain-head baseline per record and a manifest binding the complete inventory to the snapshot and migration identity. All signing occurs before SQLite write-transaction acquisition.

`apply_recovery_migration_v3_to_v4` acquires `BEGIN IMMEDIATE`, checks the logical snapshot has not changed, locally verifies the complete migration bundle and typed head inventory, and applies the chain-head table and schema version in one commit. Snapshot conflicts and injected apply failures leave schema version 3 and no partial chain-head table.

For a legacy-unverified prefix, the baseline uses the migration-time legacy-prefix digest; this does not retroactively authenticate individual historical events. Where the anchored prefix is already authenticated, every event digest and event authenticator is verified and the chain head uses the final authenticated event digest. This remains an adjacent v3→v4 migration primitive, not the unified v1→v7 coordinator.
#### 18.34 Typed v4→v5 record-key identity preparation and atomic apply

`prepare_recovery_migration_v4_to_v5` consumes a schema-v4 logical snapshot and an explicit, exact-key-ID verifier inventory. It validates the legacy anchor signature, parent record authenticator, record/index consistency, the anchored event prefix, every authenticated post-anchor event, and the signed event-chain head. Each historical key ID is resolved independently; missing keys, mismatched verifier identities, invalid signatures, and unsupported event states fail closed. The prepared artifact binds the sorted record→key-ID inventory and verifier key-ID inventory to the migration snapshot and plan.

`apply_recovery_migration_v4_to_v5` acquires `BEGIN IMMEDIATE`, rechecks the logical snapshot, locally verifies the prepared migration and typed inventory, writes the record `key_id` values, and advances the schema version in one transaction. The migration does not call a remote KMS while holding the SQLite write lock.

**Schema-v3 key identity constraint:** the current v3 legacy-anchor table has a single `key_id`, while v5 derives the parent record key identity from that anchor. Until the schema stores distinct `record_key_id` and `anchor_signing_key_id` fields, v2→v3 preparation now requires `signing_key_id == legacy_record_key_id`. This deliberately rejects a migration that would otherwise create a database whose parent record authenticator cannot be verified from persisted key metadata. Supporting distinct keys requires a separately versioned schema change; it must not be inferred from a signer or silently substituted.

The v4→v5 workflow is an adjacent migration primitive. It does not constitute a unified v1→v7 transaction coordinator.
#### 18.35 Typed v5→v6 event identity-head preparation and atomic apply

`prepare_recovery_migration_v5_to_v6` accepts only a schema-v5 logical snapshot and an explicit, exact-key-ID verifier inventory. It revalidates every parent record, v3 legacy anchor, v4 authenticated event-chain head, and every authenticated event signature before deriving event identity material. The identity digest binds each ordered event's ID, record version, type, payload JSON, creation time, and event digest; the resulting per-record head additionally binds event count, last event ID, record identity, protocol version, and signing key ID.

The complete typed head inventory and verifier key-ID inventory are included in a signed manifest bound to the database identity, migration ID, and source snapshot digest. `verify_prepared_recovery_migration_v5_to_v6` independently reconstructs the expected event identity material and rejects missing, extra, reordered, or altered heads. `apply_recovery_migration_v5_to_v6` owns one `BEGIN IMMEDIATE` transaction, checks the logical snapshot CAS, verifies the prepared artifacts locally, creates the v6 identity-head table, writes every head, and updates `user_version` to 6 in the same commit.

Signing is performed during preparation, outside the SQLite write transaction. The apply phase performs local verification only. The identity head detects event-ID mapping changes relative to its authenticated digest; it does not independently prevent full-database rollback without an external trusted anchor.

This is an adjacent v5→v6 migration primitive, not a unified v1→v7 migration coordinator.

**历史边界：** v5 的源事件链认证信封不包含 `event_id`。因此 v5→v6 只能认证并固定签名迁移快照中观察到的 event-ID 映射，不能证明该映射在快照生成前从未被修改。v6 身份头保护的是迁移时点之后的映射完整性，不会追溯性地赋予历史 event ID 原有的密码学真实性。

#### 18.36 Prepared adjacent migration sequence and one-transaction coordinator

`prepare_recovery_migration_sequence` binds already prepared adjacent migration artifacts into a signed ordered manifest. Supported steps are v1→v2, typed v2→v3, typed v3→v4, typed v4→v5, typed v5→v6, and v6→v7. The sequence manifest binds the database identity, ordered source/target versions, per-stage migration IDs, snapshot digests, and the stage bundle/typed-manifest authenticator fingerprints.

`verify_prepared_recovery_migration_sequence` verifies the sequence signature and every stage artifact using caller-supplied, pre-resolved local verifiers. The v2→v3 stage additionally requires its exact legacy-record verifier. No network signer or remote key resolver is called during apply.

`apply_recovery_migration_sequence` owns one `BEGIN IMMEDIATE` transaction. It compares the initial snapshot, verifies all prepared stages locally, checks each subsequent stage snapshot against the live transaction after the previous schema primitive, applies transaction-neutral schema/data primitives in order, and commits once. Any stage failure rolls back all earlier DDL and data changes in that sequence.

The sequence coordinator consumes prepared artifacts and intermediate snapshots; it does not itself simulate or prepare those intermediate schema states. Preparation must therefore construct and sign each stage against the exact expected post-state of the preceding stage. This is intentional: the apply coordinator refuses to infer or manufacture migration artifacts while holding the database write lock.

The coordinator provides atomicity for the schema/data changes within one SQLite database transaction. It does not provide atomicity with external KMS systems, other databases, or external side effects. All remote signing must finish before apply begins.
#### 18.37 Full v1→v7 sequence preparation from a live SQLite connection

`prepare_full_recovery_migration_sequence` accepts an idle source connection, database identity, active signing key, and the exact local historical verifier inventory. It creates a private in-memory SQLite backup and advances only that shadow database through the adjacent schema primitives. For each version, it captures the exact intermediate logical snapshot, prepares the typed or generic stage artifact, signs outside any SQLite transaction, then applies the transaction-neutral primitive to the shadow copy before preparing the next stage.

The supported source range is schema v1 through v6; the target is schema v7. The returned `PreparedRecoveryMigrationSequence` contains the ordered v1→v2, v2→v3, v3→v4, v4→v5, v5→v6, and v6→v7 stages that apply to the source version onward. The source connection is not modified during preparation. The existing sequence apply function later rechecks the initial snapshot and every intermediate snapshot under one `BEGIN IMMEDIATE`, then commits all steps once.

Historical verifier inventory must be complete and key-ID exact. Because schema v3 has a single key identity for both legacy record verification and anchor authentication, `legacy_record_key_id` must equal the signing key ID for this protocol version. No implicit key substitution or historical key fallback is performed.

The shadow database is a logical preparation aid, not a durable backup or a second source of truth. The source database is protected by the initial snapshot compare-and-swap at apply time. The coordinator still does not detect whole-database rollback without an external trusted anchor, and the sequence does not provide atomicity with remote KMS, another database, or external side effects.

**Apply-time verifier trust boundary：** The sequence apply API resolves historical verifier key IDs from the caller-supplied local verifier inventory. Typed stage objects may retain verifier references from preparation for portability and diagnostics, but those embedded objects are not authoritative during sequence verification. The verifier key-ID inventory must exactly match each signed stage inventory; missing historical keys fail closed. This prevents a substituted verifier object inside a prepared artifact from silently becoming the trust root at apply time.

#### 18.38 Current implementation status and superseded historical statements

Sections 18.1–18.35 record the staged design and implementation history. Any earlier statement that transaction-neutral v2→v7 primitives, typed historical migration preparation, or a one-transaction adjacent migration coordinator are still missing is superseded by sections 18.26–18.37 and the current code at this revision.

**Important remaining integration boundary:** `prepare_full_recovery_migration_sequence` and `apply_recovery_migration_sequence` are explicit APIs, but `SQLitePreparedCallRecoveryStore._initialize()` has not been switched to call them. Store startup still follows its existing per-version migration wrappers; therefore automatic startup upgrade is not yet guaranteed to be all-or-nothing across multiple schema versions. Do not describe startup migration as unified-transaction atomic or enable the new coordinator as an implicit production startup path until Store integration, compatibility review, and a complete source-version/legacy-history acceptance matrix are finished.

Remote KMS signing is outside SQLite transactions in the prepared sequence workflow. The apply path uses caller-resolved local verifiers only. The existing synchronous local-protector runtime path remains a separate contract; a network-backed protector must not be supplied as the local protector. The dedicated remote-signer runtime path is the supported route for remote signing and local verification.

## 19. Startup migration integration gate and compatibility contract

The full v1→v7 preparation and one-transaction apply APIs are implemented, but they are not wired into `SQLitePreparedCallRecoveryStore._initialize()`. This is intentional until startup can supply an explicit and complete migration trust context.

### 19.1 Why automatic substitution is currently unsafe

The existing Store constructor accepts a database path, a protector, an optional historical key resolver, and optional remote signer/local verifier configuration. The full migration preparation workflow additionally requires:

- A stable caller-assigned `database_id` bound to the intended database identity.
- A complete, sorted, exact-key-ID inventory of local historical verifiers.
- An explicit migration signing key and remote signer.
- The exact legacy record key identity needed by the v2→v3 migration.

These inputs are not currently represented as one explicit startup migration contract. In particular, the legacy `key_resolver` interface must not be assumed to be local-only merely because it can resolve a key, and it must not be silently substituted for the explicit local verifier inventory.

There is also a protocol compatibility restriction: schema v3 persists one key ID for both the legacy record authentication identity and the newly created legacy anchor. The current v2→v3 preparation contract therefore requires the migration signing key ID to equal the legacy record key ID. A database whose historical records use another key ID must fail closed under this protocol; startup must not silently re-sign or relabel its history.

### 19.2 Required integration shape

Do not make ordinary Store construction implicitly invoke remote signing or choose a migration identity. The preferred integration is an explicit migration entry point that runs before normal Store startup:

1. Open the SQLite database using a dedicated migration connection.
2. Require an operator/host-supplied stable database identity and explicit migration policy.
3. Read the schema version and enumerate every historical key ID required by the source schema.
4. Resolve and validate the complete local verifier inventory outside all SQLite write transactions. Reject missing, duplicate, mismatched, or non-local verifiers.
5. Validate the legacy key-ID compatibility rule before asking the signer to prepare any artifacts.
6. Call `prepare_full_recovery_migration_sequence` while the source connection is idle. The preparation function uses a private in-memory backup and must not mutate the source.
7. Call `apply_recovery_migration_sequence` with the caller-supplied local verifier inventory. It owns one `BEGIN IMMEDIATE`, verifies the initial and intermediate snapshots, and commits once.
8. Close the migration connection. Only after successful migration and schema validation may the ordinary Store be opened.
9. If any prerequisite is unavailable, preserve the original database and fail closed. Do not fall back to the per-version startup wrappers after a failed unified migration attempt.

The migration entry point must be explicitly invoked by the host. A migration signing outage, missing historical verifier, snapshot conflict, or unsupported legacy key identity must not be hidden by an automatic local-protector fallback.

### 19.3 Required acceptance matrix before Store startup integration

- v1, v2, v3, v4, v5, and v6 source databases each migrate to v7 through the explicit entry point.
- Empty and populated databases are covered for each supported source version.
- Legacy-unverified event history remains explicitly unverified.
- Historical records with matching and non-matching legacy/migration key IDs are tested; unsupported combinations fail without source mutation.
- Missing, duplicate, wrong-ID, and remote-only historical verifiers fail before write-transaction acquisition.
- Migration signing failure leaves the original logical snapshot unchanged.
- A source mutation between preparation and apply is rejected by snapshot CAS.
- A late-stage apply failure rolls back every preceding schema/data change and preserves the original user_version.
- Two independent processes attempting migration cannot partially interleave; one succeeds or the other observes a conflict and safely re-prepares.
- Reopening after successful migration validates v7 and does not repeat the migration.
- A failed explicit migration never falls through to the legacy per-version migration wrappers in the same startup attempt.

### 19.4 Release boundary

Until the above contract and acceptance matrix are implemented, `_initialize()` remains on its existing per-version migration path. The unified sequence API is available for explicit, controlled migration workflows and its atomicity claims apply only when that API is invoked successfully. This does not establish all-or-nothing multi-version automatic startup migration.

This integration gate is separate from the runtime KMS Gate 1 refactor. Passing migration tests does not prove that all normal `create()`, `transition()`, read, or legacy migration paths are safe for a network-backed protector or verifier.
