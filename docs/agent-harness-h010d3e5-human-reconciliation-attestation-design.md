# H010-D3-E5: Human Reconciliation Attestation and Evidence-Bound State Transition

## Status

Design proposal for the missing human/business reconciliation boundary. This document is not an implementation claim. Until the API, verifier integration, persistence, migration, and tests described here exist, `UNKNOWN -> RECONCILED` remains an unsafe direct store operation and must not be exposed to untrusted callers.

## 1. Problem statement

The current recovery store allows:

```python
store.transition(
    record_id,
    expected_version=unknown.version,
    new_state=PreparedCallState.RECONCILED,
    reason_code="external_state_verified",
)
```

The transition is protected by record authentication, event authentication, a per-record event chain, event-ID integrity, and SQLite transaction/CAS controls. Those mechanisms establish that the stored assertion was not silently modified under the configured key boundary. They do not establish:
- which authenticated person or service made the business determination;
- whether that principal was authorized to reconcile this task, tenant, tool, resource, and risk class;
- which external evidence was reviewed;
- whether the evidence was bound to this exact recovery record and request;
- what outcome was determined (effect occurred, no effect, or partial effect).

H004 execution approval is not reconciliation authorization. An H004 `CONSUMED` status proves the approval lifecycle reached consumption; it does not prove the external business outcome.

## 2. Security invariants

1. Generic `transition()` must reject `new_state=RECONCILED` unconditionally.
2. Only a dedicated `reconcile_unknown()` operation may perform `UNKNOWN -> RECONCILED`.
3. The operation requires a host-injected trusted attestation verifier. No permissive/default verifier and no test-only production fallback.
4. Attestation is signed by an authenticated identity/authority outside the recovery store. A caller-supplied actor string is not authentication.
5. Authorization is scoped to the recovery record's tenant/scope, actor, task/run, tool/version, action, resource, risk class, and expected record version.
6. Evidence references are immutable, resolvable, and digest-bound. A free-text reason or URL alone is not evidence.
7. Evidence must establish a determinate external outcome. Inconclusive or contradictory evidence leaves the record `UNKNOWN`.
8. The recovery-state update and the complete attestation audit event commit atomically with the existing record-version CAS and event-chain update.
9. Reconciliation never invokes the adapter and never changes the meaning of H004 approval consumption.
10. A reconciled record remains a distinct terminal recovery classification. It must not be projected as H002 SUCCEEDED/FAILED unless a separate, evidence-backed business outcome mapping is explicitly implemented.

## 3. Typed attestation contract

Introduce an immutable `ReconciliationAttestation` with at least:

| Field | Purpose |
|---|---|
| `attestation_id` | Globally unique, immutable attestation identifier |
| `record_id` | Exact D3 recovery record |
| `expected_record_version` | CAS version reviewed by the reconciler |
| `run_id`, `task_id`, `plan_id`, `plan_version`, `step_id` | Exact execution binding |
| `tenant_scope` | Tenant/security boundary |
| `actor_ref` | Original execution actor |
| `tool_name`, `tool_version`, `action`, `resource_ref` | Exact external operation |
| `argument_digest`, `tool_spec_digest`, `approval_ref` | Bind the attestation to the approved operation |
| `reconciler_principal_ref` | Authenticated human/service principal |
| `authorization_grant_ref` | External grant/policy decision authorizing this reconciliation |
| `evidence_refs` | Bounded, non-empty immutable evidence identifiers |
| `evidence_manifest_digest` | SHA-256 of a canonical ordered evidence manifest |
| `disposition` | `effect_confirmed`, `no_effect_confirmed`, or `partial_effect_confirmed` |
| `finding_code` | Bounded controlled vocabulary; not free-form-only justification |
| `issued_at`, `expires_at` | Time-bounded signed assertion |
| `issuer_key_id`, `signature` | Verifiable signature metadata |

The canonical signed payload must include every binding field above except the signature itself. Validate strict types, timestamp ordering, bounded string lengths, maximum evidence count, digest format, and canonical serialization. Do not place raw customer data, credentials, payment details, or unrestricted evidence content in the recovery database.

The evidence manifest should identify each evidence item by stable reference, source system, source record/version, observed timestamp, content digest, and evidence role. The verifier must reject duplicate IDs, mutable/unversioned references, unsupported source types, expired evidence, and a manifest digest mismatch.

## 4. Trusted verifier boundary

Define a narrow host interface, conceptually:

```python
class ReconciliationAttestationVerifier(Protocol):
    def verify(
        self,
        attestation: ReconciliationAttestation,
        record: PreparedCallRecoveryRecord,
        *,
        now: datetime,
    ) -> bool: ...
```

The returned verified object must be created only after all checks succeed:
- signature and issuer key identity;
- principal authentication and active status;
- authorization grant, policy version, scope, and allowed reconciliation disposition;
- exact record/request/approval binding;
- evidence reference resolution, integrity, source authority, freshness, and manifest digest;
- attestation expiry and replay prevention.

The verifier implementation belongs to the host's identity, authorization, and evidence-source integrations. The repository may define protocols and deterministic test doubles, but must not claim that a local stub authenticates real people or independently proves third-party business facts.

## 5. Store API and atomic audit event

Add a dedicated store method:

```python
reconcile_unknown(
    record_id,
    *,
    expected_version,
    attestation,
) -> PreparedCallRecoveryRecord
```

The store must:
1. load and authenticate the current record and full audit chain;
2. verify current state is UNKNOWN and version matches;
3. call the configured trusted verifier against the loaded record;
4. reject an attestation ID already used for this record or globally;
5. persist the RECONCILED record and append a `record.reconciled` event containing the canonical attestation claims, evidence references/manifest digest, issuer/key identity, and signature (or an immutable signature reference plus digest);
6. authenticate the record, event, chain head, and event-ID head;
7. commit all local writes in one SQLite transaction with CAS protection.

For the remote-signing path, the complete attestation event envelope must be included in the prepared authentication bundle and revalidated after the snapshot/CAS recheck. Do not implement a local-only shortcut that bypasses remote signing or event-chain integrity.

Prefer storing the attestation in the append-only authenticated event rather than expanding the recovery-record payload schema, unless a concrete query/index requirement justifies a schema migration. If any indexed attestation fields are added, increment the record schema and provide authenticated migration/rollback tests.

## 6. Replay, concurrency, and failure behavior

- Reused `attestation_id`: reject; no state/event mutation.
- Wrong `expected_record_version`: version conflict; no state/event mutation.
- Record not UNKNOWN: transition error; no state/event mutation.
- Invalid signature, unauthorized principal, scope mismatch, evidence missing/changed/stale, unsupported disposition, or expired assertion: reject; preserve UNKNOWN.
- Evidence source unavailable: fail closed; preserve UNKNOWN and surface a retryable verification error without changing the record.
- Concurrent attestations: one CAS winner only; the losing caller reloads state and returns a conflict, never overwrites the winning attestation.
- SQLite commit failure: rollback both record and event; no partial RECONCILED state.
- Remote signer timeout/unknown signing outcome: no adapter call; preserve current authenticated state and require explicit read-back/retry semantics. Never fabricate an event.
- No reconciliation path may call `ToolGateway.invoke_prepared()`.

## 7. Required acceptance tests

1. Generic `transition(UNKNOWN -> RECONCILED)` is rejected for local and remote-signing store modes.
2. Valid signed, authorized, evidence-bound attestation succeeds and produces a complete `record.reconciled` event.
3. Wrong signature, unknown issuer key, revoked principal, insufficient grant, wrong tenant/scope, wrong record/version, wrong approval, and wrong resource all fail closed.
4. Missing, mutable, duplicated, stale, contradictory, or digest-mismatched evidence fails closed.
5. `inconclusive` is not an accepted disposition and leaves state UNKNOWN.
6. Replayed attestation ID is rejected across connections/processes.
7. Two concurrent valid attestations produce one winner and one conflict; one event only.
8. Fault injection at each write/signature boundary proves record and event are atomic.
9. Tampering with attestation event payload, signature, evidence manifest, event order, or chain head is detected.
10. Reconciliation does not mutate H004 status, invoke adapters, replay calls, or automatically mark H002 success/failure.
11. The same acceptance matrix runs for local HMAC and remote prepared-authentication paths.
12. Migration tests preserve all historical records/events and their verifiability if schema/index changes are introduced.

## 8. Rollout and compatibility

- Land the protocol, design, and tests before enabling any production caller.
- Existing direct `UNKNOWN -> RECONCILED` test fixtures must migrate to explicit verified attestations; they must not be grandfathered as valid business reconciliations.
- Existing persisted RECONCILED records without attestation events are legacy/unattested. They must be surfaced as `RECONCILED_UNATTESTED` or conflict during audit; do not silently synthesize missing evidence.
- Keep PR #172 Draft. Do not enable production reconciliation until a real host verifier and evidence connector are configured and operationally tested.

## 9. Current implementation status

Implementation status is partial; do not treat this capability as production-ready.

Implemented on the AIOS integration branch:
- immutable `ReconciliationAttestation` and bounded `ReconciliationDisposition` value types with deterministic canonical signed claims and strict shape validation;
- host-injected `ReconciliationAttestationVerifier` protocol; absence of a verifier fails closed;
- dedicated `SQLitePreparedCallRecoveryStore.reconcile_unknown()` for the local-protector path, with record/version/request/approval binding, issue/expiry checks, strict verifier result (`is True`), store-wide attestation-ID replay scan, and one SQLite transaction for the record update plus authenticated `record.reconciled` event, event-chain head, and event-ID head;
- generic `transition(..., new_state=RECONCILED)` rejects before reserving an event ID;
- legacy direct-transition test fixtures were migrated to explicit test-only verifier/attestation fixtures.

Not implemented / not accepted for production:
- remote-signer reconciliation: it currently fails closed; the attestation envelope has not been added to the remote prepared-authentication bundle and snapshot/CAS flow;
- production issuer-key authentication, reconciler identity and authorization-grant resolution, evidence retrieval/immutability/source authentication, and evidence truth evaluation. These remain host-owned trust services; the repository protocol alone does not supply them;
- complete acceptance matrix for remote signing, multi-process replay races across different recovery records, exhaustive concurrent-attestation races, and fault injection at every signature/commit boundary;
- reconciliation-to-H002 policy mapping or any automatic adapter/checkpoint side effect. `RECONCILED` remains a terminal H010 record state and must not be interpreted as H002 success.

The exact PR head `c2d585ff0939ece6acd2c60a68d4be1bc92dd95c` passed KEE CI run `52962941584`: **977 passed in 13.80s; 0 failed**. This is repository test evidence for the implemented local path and fail-closed boundaries only. It does not validate production trust services or the remote-signer path.

Keep PR #172 Draft. Do not enable production reconciliation until the remote path and host trust services pass their dedicated acceptance matrix.

## 10. Historical attestation verification (follow-up requirement)

The initial `verify(attestation, record, now=...)` contract is an admission-time check. It answers whether the attestation may be accepted **now**. It must not be reused as a historical audit API by passing `issued_at` as `now`; doing so is safe only if every host adapter explicitly implements temporal lookups, and the current protocol does not express that requirement.

A historical verification operation must be separate and fail closed. Its contract must distinguish these times:

- **Assertion time (`issued_at`)**: when the issuer signed the attestation.
- **Evidence observation time(s)**: when each immutable source version was observed; these belong in the evidence manifest.
- **Verification time (`verified_at`)**: when an auditor is performing the historical check now. This is not a substitute for assertion time.

The historical verifier must resolve, as of `issued_at` (or the exact signed authorization/evidence timestamps where the policy requires them):

1. The issuer key version and its validity/revocation history. A key revoked today may still have been valid at issuance; a key compromised before issuance must not be accepted merely because it is available now.
2. The reconciler principal's authenticated identity and the authorization grant/policy version active at issuance, including scope and permitted disposition.
3. The exact immutable evidence versions and content digests reviewed by the reconciler. Current mutable source state must not overwrite the historical evidence snapshot.
4. The attestation's binding to the pre-transition UNKNOWN record version and the authenticated `record.reconciled` event that committed it.

Do not synthesize a historical `PreparedCallRecoveryRecord` by copying the current RECONCILED row and decrementing its version. That can fabricate historical fields such as `updated_at` or `reason_code`. Pass the authenticated current record and the verified audit event separately, and have the historical verifier explicitly validate the attestation's `expected_record_version` against the event's recorded transition anchor.

Suggested separate host boundary:

```python
class HistoricalReconciliationAttestationVerifier(Protocol):
    def verify_historical(
        self,
        attestation: ReconciliationAttestation,
        current_record: PreparedCallRecoveryRecord,
        audit_event: Mapping[str, Any],
        *,
        verified_at: datetime,
    ) -> bool: ...
```

The repository now also provides `TemporalReconciliationTrustRegistry` and `TemporalReconciliationAttestationVerifier`. The registry contract separates three lookups:
- issuer key-version and signature validity at `issued_at`, including revocation/compromise history;
- reconciler identity and grant/policy validity at `issued_at`;
- immutable evidence-version and manifest verification at the signed observation time (currently the attestation's `issued_at`).

The composite verifier independently checks record/event bindings, requires the authenticated reconciliation event time to fall within the attestation validity interval, requires the audit check time not to precede the event, normalizes all lookup times to UTC, and accepts only literal `True` from each lookup. A failed lookup short-circuits subsequent lookups; exceptions fail closed.

The host implementation must back these three lookups with temporal key, identity, authorization, and evidence registries. Missing history, unavailable registries, ambiguous timestamps, unverifiable event ancestry, or any non-boolean/truthy result fails closed. The composite class is orchestration only; it does not itself provide KMS/HSM, identity, policy, or immutable evidence storage. The audit event itself must first pass the store's authenticated event-chain and payload-integrity checks. The method must not mutate recovery state, repair H002 checkpoints, consume or revoke H004 approval, or invoke an adapter.

Acceptance tests must cover: key valid at issuance but revoked later; key revoked/compromised before issuance; authorization grant valid at issuance but expired/revoked later; grant not yet valid at issuance; evidence source changed after reconciliation while the retained immutable version remains verifiable; missing historical key/grant/evidence history; event payload tampering; wrong record/version/event binding; verifier exception; and non-literal-True verifier results.

The repository now implements the separate `HistoricalReconciliationAttestationVerifier` protocol and the read-only `SQLitePreparedCallRecoveryStore.verify_historical_reconciliation()` operation. The store authenticates the event chain before selecting the unique attestation event, reconstructs and digest-checks the attestation, binds it to the current RECONCILED record and transition version, normalizes `verified_at` to UTC, and accepts only literal `True` from the host verifier. Its contract tests cover rejection, exceptions, malformed timestamps, event selection, and read-only behavior.

This is **store-level historical verification orchestration**, not a deployed temporal trust service. The repository does not yet provide production key-revocation/compromise history, identity/grant policy history, or immutable evidence-version registries. A host must implement those lookups and the acceptance matrix above. `from_event_payload()` remains reconstruction and digest-integrity validation only; it does not authenticate the issuer or establish historical authorization/evidence truth.


## 11. Immutable temporal trust value contracts

The repository now defines three immutable (frozen=True) metadata contracts. They are deterministic value objects, not persistence adapters or production trust services:

- IssuerKeyVersion: key ID/version, algorithm label, key-material SHA-256 digest, validity interval, revocation time, and compromise time. Key material and signature operations remain inside the host KMS/HSM. Historical validation is evaluated at issued_at: a key revoked or marked compromised after issuance can remain historically valid for an earlier signature; a revocation/compromise effective at or before issuance rejects it. The validity interval is start-inclusive and end-exclusive.
- AuthorizationGrantVersion: principal, grant, version, tenant scope, policy version, immutable allowed-action tuple, validity interval, and revocation time. A grant revoked after issuance can still have been valid at issuance; a grant revoked at or before issuance is not valid for that assertion. The host must additionally enforce resource constraints and disposition/risk policy before returning success from the registry.
- EvidenceManifestVersion: immutable manifest reference/version and ordered immutable evidence entries. Each entry carries an immutable evidence reference, content SHA-256 digest, and timezone-aware observation timestamp. The manifest digest is SHA-256 over the canonical ordered entry list. The class verifies the digest and rejects duplicate evidence references; evidence bytes and source authenticity remain the responsibility of the host evidence store.

All temporal fields require timezone-aware datetimes (or aware ISO-8601 strings for evidence observations); naive timestamps fail closed. These contracts do not implement key lookup, cryptographic signature verification, grant resolution, evidence retrieval, revocation feeds, durable version storage, or retention. A host registry must resolve exact versions and verify their immutable content before the composite historical verifier may return literal True.

Acceptance tests now cover: later versus pre-issuance key revocation/compromise, grant revocation timing, validity boundaries, naive timestamp rejection, frozen value objects, evidence manifest digest mismatch, and duplicate evidence references. These tests validate local contract behavior only; they do not demonstrate integration with a real KMS/HSM, identity provider, policy engine, or evidence repository.


## 12. Exact temporal version resolvers

Three in-memory, immutable-catalog resolvers now provide deterministic lookup over caller-supplied tuples:

- TemporalIssuerKeyResolver selects exactly one IssuerKeyVersion for an issuer key ID at issued_at. Missing or overlapping active versions fail closed. It returns metadata only; a host KMS/HSM still verifies the signature and confirms the resolved key-material digest against its protected key material.
- TemporalAuthorizationResolver selects exactly one AuthorizationGrantVersion matching principal, grant, tenant, action, and issued_at. Missing, revoked, insufficient, or overlapping grants fail closed. Resource-level authorization and policy evaluation remain host responsibilities; this resolver only enforces the fields represented by the contract.
- TemporalEvidenceResolver selects exactly one EvidenceManifestVersion matching the attested manifest digest, exact evidence-reference set, and observed_at cutoff. Missing, mismatched, future-observed, or ambiguous manifests fail closed. The host evidence store must still retrieve immutable bytes and independently verify each content digest and source provenance.

The resolvers accept immutable tuples and do not persist, synchronize, or discover historical records. They are deterministic lookup primitives, not a production temporal database or complete TemporalReconciliationTrustRegistry implementation. A production adapter must bind these resolvers to authenticated, append-only version storage and implement cryptographic verification, policy/resource evaluation, evidence-byte retrieval, provenance checks, and operational key/revocation controls.

Tests cover key rotation boundaries and overlapping versions, principal/tenant/action binding, revocation timing, evidence digest/reference/time matching, and rejection of mutable catalog inputs.


## 13. Resolved temporal trust host adapter

ResolvedTemporalReconciliationTrustAdapter now composes the three in-memory temporal resolvers with mandatory host callbacks and implements the TemporalReconciliationTrustRegistry protocol. For issuer verification it resolves the exact issuer key version at issued_at and delegates cryptographic signature verification to the host callback. For authorization it resolves the exact principal/grant/tenant/action version at issued_at and delegates resource-level policy evaluation to the host callback. For evidence it resolves the exact manifest digest/reference set at observed_at and delegates evidence-byte digest and provenance checks to the host callback. Each callback must return the literal boolean True; False, truthy non-booleans, missing versions, and temporal ambiguity fail closed.

The adapter is an integration seam, not a production security service. The host callbacks must be backed by real KMS/HSM cryptography, authenticated historical policy/identity data, and immutable evidence bytes with provenance. The in-memory catalogs supplied to the resolvers are not durable or tamper-resistant. The composite verifier remains responsible for event/record binding and event-versus-attestation time constraints. Tests verify callback wiring, strict return semantics, and missing historical key rejection; they do not claim real cryptographic or external-store integration.


The evidence resolver also validates its public input boundary independently of attestation construction: evidence references must be a non-empty immutable tuple of non-blank strings with no duplicates. This prevents set-based comparison from silently collapsing duplicate or malformed caller input.


## 14. Durable temporal trust-history persistence design

### 14.1 Required time semantics

A production history store must distinguish two independent clocks:

- **Valid time**: when a key, grant, revocation, compromise declaration, or evidence observation is effective in the represented world.
- **Transaction/recorded time**: when the trust service learned and durably recorded that fact.

Historical verification asks what was valid at attestation issuance/observation time, using the history known under an explicitly selected recorded-time snapshot. It must not silently rewrite the past when a late revocation or compromise report arrives. A later-recorded event may have an earlier effective time; the store must retain both timestamps and the source/provenance of the late report.

### 14.2 Logical append-only records

The persistence boundary should expose immutable records equivalent to:

- `issuer_key_version`: issuer/key ID, version, algorithm, protected-key reference, key-material digest, valid-from, valid-until, recorded-at, source/provenance reference.
- `issuer_key_status_event`: issuer/key ID and version, status (`revoked` or `compromised`), effective-at, recorded-at, reason code, authority/source reference, immutable event ID.
- `authorization_grant_version`: principal, grant, tenant, policy version, allowed-action set, validity interval, recorded-at, source/provenance reference.
- `authorization_grant_status_event`: grant/version, status (`revoked` or `suspended`), effective-at, recorded-at, reason code, authority/source reference, immutable event ID.
- `evidence_manifest_version`: manifest reference/version, canonical manifest digest, ordered immutable object references and content digests, per-entry observed-at, recorded-at, provenance reference.
- `trust_history_checkpoint`: monotonic sequence, previous checkpoint digest, current checkpoint digest, signer/key reference, recorded-at.

These are logical contracts, not a committed database migration. Secret key material must never be stored in these tables; persist only a protected KMS/HSM key reference and a digest used for consistency checks.

### 14.3 Integrity and concurrency requirements

- Version identities are unique; a version row is never updated in place. Corrections create a superseding version or a new status event with provenance.
- Revocation/compromise are append-only status events, not destructive edits to the original key/grant version.
- A trust-history read is pinned to one consistent recorded-time snapshot/checkpoint. The resolver must not combine a key version from one snapshot, a grant from another, and evidence from a third.
- Enforce non-overlapping active validity intervals for the same issuer key identity and for the same principal/grant/tenant identity where the domain requires a single answer. If multiple versions are valid at the requested valid-time and recorded-time snapshot, fail closed as ambiguous.
- Use a transactionally allocated monotonic sequence or equivalent commit-ordered checkpoint. Do not assume wall-clock timestamps provide a total order.
- Writers use optimistic concurrency on the expected checkpoint/version and atomically append the new record plus checkpoint. A conflict aborts the whole transaction and requires a fresh read/retry.
- Readers verify checkpoint signatures/hash links and row-level provenance before returning resolver inputs. A database administrator's ability to rewrite rows must be mitigated by externally anchored checkpoints or independently protected signatures; an in-database hash chain alone is not tamper-proof against an actor who can rewrite the entire database.
- Retention, backup, restore, and replica lag are security properties. A restored or lagging replica must expose its checkpoint/watermark; verification must fail closed if the requested history is not complete through that watermark.

### 14.4 Resolution contract

The production resolver should accept `valid_at` and `known_at` (or a signed checkpoint ID) separately. It returns exactly one authenticated version plus the checkpoint/provenance evidence used to select it. Zero matches, multiple matches, incomplete history, checkpoint mismatch, missing provenance, or stale replica state fail closed. The existing in-memory resolvers are not this service and remain test/reference primitives.

### 14.5 Implementation boundary and acceptance tests

Do not implement a generic SQLite/PostgreSQL trust database until the deployment host, trust authority, KMS/HSM, identity/policy source, evidence object store, and checkpoint-signing authority are selected. The current repository does not establish those production dependencies. The next implementation should be a host-specific adapter over those authoritative systems, not a second competing source of truth.

Required acceptance tests include: late-recorded revocation with earlier effective time; verification under two distinct recorded-time snapshots; same valid-time with different known-at snapshots; overlapping key/grant intervals; checkpoint rollback and fork detection; concurrent writers racing on the same expected checkpoint; incomplete/lagging replica; backup restore with missing tail; evidence object replacement under the same mutable URL; and external checkpoint anchor unavailable. All security-sensitive ambiguity or incomplete-history cases must fail closed.


## 15. Repository persistence reuse assessment and adapter boundary

A repository audit confirms that this codebase already has durable SQLite patterns that should be reused as implementation references, but they do not constitute a durable temporal trust-history service:

- `SQLitePreparedCallRecoveryStore` already uses transactional state/version compare-and-set, append-only recovery events, per-record authenticated event chains, authenticated chain heads, event-ID high-water integrity, and schema migration helpers. These protect the recovery record's own history.
- `SQLiteCheckpointStore` already uses canonical JSON payloads, SHA-256 payload integrity, transactional checkpoint/event writes, a unique `(run_id, checkpoint_version)` constraint, append-only event triggers, WAL, and FULL synchronous mode for file-backed databases.
- The existing recovery chain is scoped to one recovery record. It is not a global, cross-domain trust-history sequence and cannot by itself provide a consistent snapshot spanning issuer keys, authorization grants, and evidence manifests.
- A row digest or a database-local authenticated chain detects certain modifications only while the verification key and trusted head remain trustworthy. It does not prevent a privileged database operator from restoring an older whole-database snapshot or rewriting all local rows and heads. External signed checkpoints are still required for rollback/fork detection.

### 15.1 Recommended first production persistence slice

Implement a separate `TemporalTrustHistoryStore` protocol and a SQLite reference adapter only after the host authority and external checkpoint signer are selected. The protocol should expose append operations for immutable key versions, key status events, grant versions, grant status events, and evidence manifest versions, plus a read operation pinned to a single `known_at` sequence/checkpoint. Do not add trust-history columns to `prepared_call_recovery`; do not make the recovery store the source of truth for identity, policy, KMS metadata, or evidence bytes.

For the first adapter, a single database transaction may append the three trust domains and advance one global trust-history checkpoint. The read path must select all three domains under one checkpoint snapshot. If the authoritative systems remain external, the adapter should instead persist signed immutable snapshots/references and source cursors; it must not invent authority over upstream records.

### 15.2 Suggested logical tables and constraints

Use dedicated tables with unique immutable identities and append-only triggers: `trust_history_commits`, `trust_issuer_key_versions`, `trust_issuer_key_status_events`, `trust_authorization_grant_versions`, `trust_authorization_grant_status_events`, and `trust_evidence_manifest_versions`. Every row carries a commit sequence and recorded timestamp; effective/valid timestamps remain separate. Canonical payload bytes and digests are stored alongside structured index columns. Add uniqueness constraints for `(issuer_ref, key_id, version)`, `(principal_ref, grant_ref, version)`, and `(manifest_ref, version)`, plus uniqueness for immutable event IDs. Reject updates/deletes at the database layer. A global commit row binds the ordered row digests for that transaction and references the previous commit digest.

The checkpoint signer must sign a canonical commit/checkpoint envelope outside any SQLite write transaction. The local transaction then rechecks the expected prior sequence/digest, verifies the prepared signature locally, inserts all immutable rows and the signed checkpoint, and commits atomically. A compare-and-set conflict discards the prepared envelope and requires a fresh snapshot/signature. This follows the repository's existing remote-signing rule: no network KMS call while holding a write transaction.

### 15.3 Scope and non-goals

The SQLite adapter is a single-writer reference implementation, not a distributed consensus service or a substitute for upstream KMS, identity/policy, or evidence systems. Production deployment must define one authoritative writer, replication consistency, external checkpoint anchoring, backup/restore verification, and retention/legal-hold behavior. A missing signer, unavailable anchor, incomplete sequence, fork, rollback, or source cursor gap makes the requested snapshot unverifiable and must fail closed. The existing per-record recovery chain remains independently verified; do not merge its sequence with the trust-history sequence.

Before coding migrations, add contract tests for atomic multi-domain append, immutable rows, monotonic commit sequence, expected-head conflict, signature prepared outside the transaction, local signature verification, same-checkpoint cross-domain reads, late-recorded effective-time events, and restore/rollback detection through an external checkpoint fixture. The external fixture validates protocol wiring only; production acceptance requires the actual independently controlled checkpoint authority.


## 16. TemporalTrustHistoryStore protocol contract (implementation gate)

This section fixes the API semantics before any storage adapter is implemented. The protocol is a persistence boundary, not an authority: callers may append only source-authenticated immutable snapshots/events, and reads must return the exact checkpoint used. The in-memory resolvers in `recovery.py` remain compatibility/test primitives; they are not silently promoted to this protocol.

### 16.1 Time and snapshot semantics

Every read has two independent dimensions:

- `valid_at`: the business/security instant being evaluated (for example, the attestation `issued_at`).
- `known_at`: the recorded-history cutoff, represented by an authenticated checkpoint reference/sequence, not by an untrusted wall-clock timestamp alone.

A status event has `effective_at` and `recorded_sequence`. It affects a query only when `effective_at <= valid_at` and its containing commit is included in the selected `known_at` checkpoint. Thus a revocation entered late with an effective time before issuance is absent from an earlier checkpoint but visible in a later checkpoint. The verifier must preserve which checkpoint it used; it must not silently rewrite a past verification result when queried under a different checkpoint.

All timestamps must be timezone-aware and normalized to UTC for canonical serialization. Sequence allocation is transactionally ordered. Wall-clock `recorded_at` is audit metadata, not the ordering primitive.

### 16.2 Public protocol shape

The first interface should be deliberately small:

```python
class TemporalTrustHistoryStore(Protocol):
    def current_checkpoint(self) -> TrustHistoryCheckpointRef: ...

    def append_batch(
        self,
        batch: TrustHistoryAppendBatch,
        *,
        expected_checkpoint: TrustHistoryCheckpointRef,
        prepared_checkpoint_signature: bytes,
    ) -> TrustHistoryCheckpointRef: ...

    def read_snapshot(
        self,
        *,
        valid_at: datetime,
        checkpoint: TrustHistoryCheckpointRef,
    ) -> TemporalTrustSnapshot: ...

    def verify_snapshot(self, snapshot: TemporalTrustSnapshot) -> bool: ...
```

`TrustHistoryCheckpointRef` is immutable and contains `sequence`, `checkpoint_id`, `checkpoint_digest`, `signer_key_ref`, and `signature`. `TrustHistoryAppendBatch` is immutable and contains a non-empty tuple of source-authenticated append items plus their source provenance/cursor references. Append items are typed variants for issuer-key version, issuer-key status event, authorization-grant version, authorization-grant status event, and evidence-manifest version. `TemporalTrustSnapshot` is immutable and contains the exact checkpoint reference, normalized `valid_at`, the resolved immutable version/status records for all three domains, and source provenance. It must not expose mutable mappings or mutable nested collections.

`known_at` is intentionally represented by the checkpoint parameter, not a second independent clock argument. A caller that needs a historical known-at view must supply the exact previously retained checkpoint reference. A store must never substitute its latest checkpoint when a requested checkpoint is unavailable.

### 16.3 Append transaction contract

`append_batch` is compare-and-set against the complete expected checkpoint tuple (sequence, ID, digest). The signature is prepared by the host checkpoint signer before entering the store's write transaction. Inside the transaction the adapter must:

1. re-read and compare the current checkpoint with `expected_checkpoint`;
2. validate the prepared signature locally against the configured pinned signer version;
3. validate source provenance, immutable identities, version uniqueness, and event references;
4. allocate exactly the next global commit sequence;
5. persist every item in the batch and the checkpoint row atomically;
6. return the committed checkpoint reference only after commit.

A changed head, duplicate immutable identity, invalid signature, missing source cursor, or any partial write aborts the whole batch. The adapter must not call a remote signer, KMS, identity provider, or evidence store while holding the write transaction. A caller must discard a prepared signature after a CAS conflict and prepare a new batch against a fresh checkpoint.

### 16.4 Snapshot resolution contract

`read_snapshot(valid_at, checkpoint)` must verify the checkpoint signature and predecessor link, prove that the complete commit sequence through the requested checkpoint is present, and resolve issuer key, authorization grant, and evidence manifest from the same checkpoint. For each domain, apply only records whose commit sequence is at or below the checkpoint and whose valid/effective interval contains `valid_at`. Return exactly one matching active version for each required identity; zero matches, overlap, contradictory status, broken provenance, unknown source cursor, or incomplete history raises a typed protection/integrity error. No partial snapshot is returned.

The evidence snapshot returns immutable manifest metadata only. The host evidence adapter must still retrieve immutable bytes by immutable object version and verify each content digest and provenance. Similarly, key metadata never contains private key material, and grant metadata does not replace resource-level policy evaluation.

### 16.5 Checkpoint and deployment boundary

A checkpoint digest commits to the previous checkpoint digest and the canonical ordered digests of every item in the batch. Its signature must be verifiable independently of the database. The host must periodically publish or retain the signed checkpoint in an independently controlled anchor. Without that external anchor, local hash links detect accidental/certain row tampering but cannot prove that an administrator did not replace the entire database with an older internally consistent copy.

The first SQLite adapter, if later approved, is a single-authoritative-writer reference implementation. It must reject multi-writer deployment assumptions and expose the externally anchored watermark during restore/replica promotion. This protocol does not claim consensus, distributed ordering, upstream identity truth, KMS key custody, or evidence object immutability.

### 16.6 Required protocol tests before adapter coding

- exact checkpoint CAS succeeds; stale sequence, same sequence with another digest, or another checkpoint ID conflicts;
- batch signature is verified locally and no remote signer is invoked inside the transaction;
- all five append-item variants commit atomically or none do;
- duplicate immutable version/event IDs and invalid source cursors fail closed;
- same checkpoint produces one coherent key/grant/evidence snapshot;
- late-recorded revocation differs correctly between earlier and later checkpoints while preserving its effective time;
- a requested historical checkpoint is never replaced by the latest checkpoint;
- missing sequence, forked predecessor, invalid signature, unavailable external anchor, rollback, and incomplete restore fail closed;
- evidence manifest metadata cannot be substituted for immutable object-byte verification;
- snapshot and all nested collections are immutable.

No database migration or production adapter is authorized by this protocol definition alone. Implementation remains gated on selecting the authoritative checkpoint signer/anchor and defining the host source-provenance contracts.


## 17. Existing value-object mapping audit and blocking contract gaps

A direct field-by-field audit of the current `recovery.py` types against sections 14–16 finds that the current in-memory value objects are useful verification inputs, but they are not yet a lossless persistence contract. Do not serialize them directly into the proposed trust-history tables without the following changes.

### 17.1 Issuer key history

Current `IssuerKeyVersion` identifies a key by `key_id` and `version`, and records algorithm, key-material digest, validity interval, and optional `revoked_at` / `compromised_at`. It has no explicit issuer/authority reference, immutable KMS/HSM key reference, source record identity, source provenance, or recorded-sequence metadata. More importantly, revocation and compromise timestamps are embedded in the version object, while the durable bitemporal design requires append-only status events. An immutable version object cannot express when the system first learned of a later-effective revocation. Keep the immutable key material/version attributes on the version row; represent revocation and compromise as separate append-only events with `effective_at`, source identity/provenance, and checkpoint commit sequence.

### 17.2 Authorization grant history

Current `AuthorizationGrantVersion` identifies principal, grant, version, tenant, policy version, actions, and validity interval, with optional `revoked_at`. It does not identify the issuing authority/source record or source cursor, and its embedded revocation timestamp has the same bitemporal defect. Persist grant attributes as immutable version rows and revocation/suspension as separately recorded status events. Resource-level authorization remains a host policy callback; the stored action tuple is only a coarse historical grant constraint, not a complete policy decision.

### 17.3 Evidence manifest history

Current `EvidenceManifestVersion` binds an ordered tuple of immutable evidence references, content digests, observation timestamps, and a canonical manifest digest. It does not carry source authority, source cursor, provenance reference, immutable object-store version locator distinct from the reference string, or a recorded checkpoint sequence. The storage contract must define `immutable_evidence_ref` as an immutable version-addressed object identity, not a mutable URL or alias. The host evidence verifier must retrieve exact bytes and validate digest and provenance. Preserve ordered-entry semantics: the manifest digest commits to order, while the resolver's reference-set comparison is only a membership check and must not be mistaken for proof that the requested ordering is equivalent.

### 17.4 Evidence observation-time semantics

The current verifier passes attestation `issued_at` as the evidence resolver's `observed_at` cutoff. This is coherent only if the contract explicitly defines it as: every evidence entry's source observation time must be no later than the attestation issuance time. It is not the store's `known_at` time and must not be used as a substitute for the selected trust-history checkpoint. Keep these independent: `evidence_observed_at <= attestation_issued_at` is an evidence temporal constraint; checkpoint `known_at` controls which manifest/status records were recorded and visible to the verifier. The production snapshot API must carry both dimensions.

### 17.5 Required append-item types before schema coding

Define immutable, typed source records for at least:

- `IssuerKeyVersionRecord`: issuer/authority ref, key ID/version, algorithm, protected KMS/HSM key ref, key-material digest, validity interval, source record ref, source cursor, source provenance digest.
- `IssuerKeyStatusEvent`: event ID, issuer/key/version binding, status (`revoked` or `compromised`), `effective_at`, source record ref/cursor/provenance.
- `AuthorizationGrantVersionRecord`: principal/grant/version, tenant, policy version, allowed actions, validity interval, authority/source refs, source cursor/provenance.
- `AuthorizationGrantStatusEvent`: event ID, principal/grant/version binding, status (`revoked` or `suspended`), `effective_at`, source record ref/cursor/provenance.
- `EvidenceManifestVersionRecord`: manifest ref/version/digest, ordered immutable object-version entries, source authority/ref/cursor/provenance.

The store assigns `recorded_sequence` only when the enclosing signed batch commits. Callers cannot choose or backdate it. `recorded_at` is generated by the store as audit metadata and is not a total-order primitive. Source cursors must be monotonic or otherwise explicitly versioned per authority; gaps must make the requested snapshot incomplete.

### 17.6 Implementation gate

Before writing a migration, add the new append-item contracts and their canonical serialization tests. Decide whether the current `IssuerKeyVersion`, `AuthorizationGrantVersion`, and `EvidenceManifestVersion` remain lightweight resolver projections or are replaced by richer persistence records. Do not silently change their constructors or semantics in a storage patch. Add tests proving late-recorded revocation is absent at an earlier checkpoint and present at a later checkpoint, despite the same earlier `effective_at`; prove that an evidence manifest's observation cutoff is independent of checkpoint visibility; and prove ordered manifest entries are bound by digest. Only after those contracts are reviewed should a SQLite adapter be implemented.


## 18. Typed temporal trust append-item contracts (code-level contract, not storage)

The five append-item variants identified in section 17 are now represented by frozen value objects in `aios_harness.recovery`:

- `IssuerKeyVersionRecord`: issuer, key/version identity, algorithm, protected KMS/HSM key reference, key-material digest, validity interval, source record/cursor, and source-provenance digest.
- `IssuerKeyStatusEvent`: immutable event identity, exact issuer/key/version binding, `revoked` or `compromised` status, effective time, and source provenance.
- `AuthorizationGrantVersionRecord`: principal/grant/version, tenant, policy version, allowed action tuple, validity interval, authority/source references, cursor, and provenance digest.
- `AuthorizationGrantStatusEvent`: immutable event identity, exact principal/grant/version binding, `revoked` or `suspended` status, effective time, and source provenance.
- `EvidenceManifestVersionRecord`: manifest identity/version, ordered `EvidenceObjectVersionEntry` values, authority/source references, cursor, provenance digest, and a digest over the canonical ordered immutable object-version references, content digests, and observation times.

Every record has domain-separated canonical JSON bytes and a SHA-256 `record_digest`. Datetimes are required to be timezone-aware and are normalized to UTC before serialization. Nested evidence entries and action collections are tuples; record objects are frozen. Evidence references must be immutable, version-addressed object identities, not mutable URLs or aliases. Manifest order is cryptographically bound.

The record DTOs deliberately do not include `recorded_sequence` or caller-supplied `recorded_at`. The future store allocates the global commit sequence atomically and generates audit-time metadata at commit. Source cursors are opaque source-version references at this contract layer; source-specific monotonicity and gap detection remain responsibilities of the authority adapter.

Focused tests cover all five record kinds, domain separation, digest reproducibility, UTC normalization, frozen objects, invalid version/status shapes, and ordered-manifest tampering. These are append-item data contracts only: no trust-history database schema, checkpoint signer, append transaction, bitemporal resolver, or SQLite adapter has been implemented. The earlier production authority/anchor gate remains in force.


## 19. Checkpoint, append-batch, snapshot, and store protocol value contracts

The code now exposes four additional immutable contracts:

- `TrustHistoryCheckpointRef`: positive global sequence, immutable checkpoint ID, SHA-256 checkpoint digest, signer key reference, and non-empty immutable signature bytes. This is a signed reference, not a signer implementation or proof of external anchoring.
- `TrustHistoryAppendBatch`: non-empty tuple of the five typed append-item variants plus unique opaque source cursor references. Callers cannot provide the global recorded sequence; the store allocates it during commit.
- `TemporalTrustSnapshot`: one checkpoint reference, timezone-aware `valid_at`, and typed immutable tuples for all five history collections. Status events effective after `valid_at` and evidence observed after `valid_at` are rejected.
- `TemporalTrustHistoryStore`: protocol methods `current_checkpoint`, `append_batch`, `read_snapshot`, and `verify_snapshot`. Append requires an expected checkpoint and externally prepared signature bytes; read is pinned to an exact checkpoint, which represents the `known_at` dimension.

The DTOs enforce local shape and temporal invariants only. They cannot establish that a checkpoint signature is valid, that a checkpoint is externally anchored, that a selected checkpoint contains a complete non-forked history, or that an append was atomically committed. Implementations must verify the prepared signature and provenance, compare the complete expected head under a transaction, allocate exactly one next sequence, and atomically persist the batch plus checkpoint. Snapshot verification must validate signature, predecessor linkage, completeness, and cross-domain consistency.

Focused tests cover immutable signature bytes, positive sequence, typed immutable batches, cursor uniqueness, checkpoint binding, and rejection of future-effective events/evidence. No concrete store, signer, external anchor, migration, or multi-writer guarantee is implemented in this increment.


## 20. Append-batch source-cursor and immutable-identity binding

A follow-up integrity review tightened `TrustHistoryAppendBatch`:

- Every appended record's exact `source_cursor` must appear in the batch's immutable `source_cursor_refs`; an unrelated cursor cannot be used to make a batch appear source-complete.
- The cursor list itself must be non-empty, contain non-empty strings, and contain no duplicates.
- A batch rejects duplicate immutable identities: issuer key version is keyed by issuer/key/version; key status event by event ID; grant version by principal/grant/version; grant status event by event ID; evidence manifest version by manifest/version.

These checks prevent obvious duplicate-within-batch and detached-cursor errors at the DTO boundary. They do not prove source cursor continuity, source authenticity, cross-batch uniqueness, replay protection, or transaction-level atomicity; the store and source adapters must enforce those against the pinned checkpoint and authoritative source state. Focused regression tests cover missing cursor coverage and duplicate item identity.
