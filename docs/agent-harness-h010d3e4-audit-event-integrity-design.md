# Recovery Audit Event Integrity Design

Status: implemented and CI-validated on the current PR head; engineering validation only, not a production-readiness claim.

Target: AIOS Agent Harness H010-D3 recovery store  
Branch: `feat/aios-agent-harness-h010d3e4-fault-matrix`  
PR: #170 (Open / Draft / unmerged)

## 1. Security objective

Authenticate recovery audit events from the applicable trust boundary, detect post-anchor event tampering and truncation, and prevent reads or state transitions from proceeding when the authenticated recovery record, event history, or chain head disagree.

The implementation uses the host-supplied `PreparedCallRecordProtector`. The host retains responsibility for key custody, key availability, and rotation. SQLite stores only key identifiers and authentication material, never the secret key.

## 2. Persisted integrity model

Schema version 4 uses three related persistence structures:

- `prepared_call_recovery`: authenticated recovery record and indexed version/state.
- `prepared_call_recovery_events`: ordered event rows, with authenticated metadata for events written under the current protocol.
- `prepared_call_recovery_legacy_anchors` and `prepared_call_recovery_event_chain_heads`: authenticated migration-prefix boundary and per-record current chain head.

The event envelope is canonicalized from a fixed field set: protocol version, record ID, record version, event type, timestamp, allowlisted payload, predecessor digest, and key ID. The event digest is SHA-256 over a domain-separated canonical envelope. The protector authenticates a separately domain-separated envelope-plus-digest value. The chain head is independently authenticated and binds record ID, last event ID, last record version, chain digest, protocol version, and key ID.

No raw tool arguments, credentials, secrets, or raw idempotency keys belong in event payloads, logs, or metric labels.

## 3. Legacy trust boundary

Events that predate authenticated event writing remain `legacy_unverified`. Migration does not retroactively establish their authenticity.

Schema v3 migration validates the available legacy prefix structurally, computes a deterministic digest over its ordered event metadata, and authenticates a migration anchor using the host protector. It rejects malformed or inconsistent history rather than silently repairing it. The migration and schema-version update run transactionally.

After migration, reads and transitions recompute the exact legacy-prefix digest and compare it with the authenticated anchor. This detects later modification, deletion, or reordering of that anchored prefix. It does not prove that the prefix was authentic before the anchor was created.

For a newly created record, the initial `record.created` event is authenticated and linked to a record-bound genesis digest. The initial chain head points to that event digest.

## 4. Verification behavior

Before returning a record, returning any page of its events, or applying a transition, the store verifies:

1. The recovery record authenticator and indexed record ID/version/state.
2. The migration anchor authenticator and exact ordered legacy-prefix digest.
3. The chain-head authenticator and key/protocol identity.
4. Every post-anchor event in ascending event order: event integrity status, record-version progression, predecessor digest, canonical envelope, event digest, and HMAC authenticator.
5. The final event ID, record version, and digest against the authenticated chain head.
6. The chain-head record version against the recovery-record database index.

Paginated `list_events()` requests verify the complete chain before returning the requested page. A missing parent record preserves the API's empty-event behavior; an existing but unauthenticated parent or invalid chain fails closed. No partial event page is returned after an integrity failure.

## 5. Write-path atomicity and concurrency

Both `create()` and `transition()` use a local SQLite transaction.

For `create()`, the record, authenticated creation event, legacy-prefix anchor, and initial chain head are persisted within the creation transaction.

For `transition()`, the store begins with `BEGIN IMMEDIATE`, verifies the current record and complete chain, checks the expected version and allowed state transition, updates the authenticated record, appends the signed event, advances the signed chain head, and commits once.

A protector error, integrity error, compare-and-swap conflict, or SQLite write failure rolls back the transaction. The cross-process same-record race test starts two independent spawned processes against one SQLite database with the same expected record version; it asserts exactly one transition commits, the loser receives `RecoveryVersionConflict`, and the reopened store verifies the resulting two-event chain.

This is local SQLite atomicity and concurrency control only; it does not create a distributed transaction across H002, H004, D3, or external adapters.

## 6. Current validation evidence

Current PR head: `e32820929692d1351ae477dcb394d9fda6f822da`  
GitHub Actions run: [52315921023](https://github.com/066052-ux/AIOS/actions/runs/52315921023)  
Result: **1161 passed in 53.37s**.

The run's recorded `head_sha` matches the PR head above. The GitHub Actions job checked out the PR merge ref `bca4540fa48017447c4830615090e9a4f5557e29`; this distinction is retained rather than describing the runner checkout as a direct checkout of the branch head.

Relevant tests cover authenticated creation and transition events, event payload/digest/authenticator/predecessor/key-ID tampering, internal event deletion/reordering, chain-head tampering, recovery-record/index tampering, migration-prefix validation, rollback when chain-head persistence fails, and a same-record cross-process event-chain compare-and-swap race. The broader suite also exercises recovery-store concurrency and process-interruption behavior.

## 7. Explicit limitations and non-goals

- Legacy events remain historically unverified; the migration anchor only protects the observed prefix from subsequent undetected alteration under the stated key trust boundary.
- HMAC is symmetric authentication, not non-repudiation.
- A compromised process with access to the protector key can create valid authenticators.
- Key rotation and historical key resolution are not implemented. Unknown or unavailable key IDs fail closed; there is no implicit old-key fallback.
- Whole-database rollback or replacement with an older complete snapshot cannot be detected without an external trusted checkpoint, monotonic counter, or equivalent anchor.
- Deleting the entire database is outside the local event-chain guarantee.
- SQLite transaction guarantees do not imply power-loss, storage-device, or hardware-failure guarantees beyond the tested process-interruption scenarios.
- The authenticated event chain does not provide exactly-once external side effects, cross-store atomicity, or production deployment assurance.

## 8. Acceptance statement

The supported claim is: **authenticated audit-event integrity from the migration boundary onward**, for records verified with the configured host protector and subject to the limitations above. Legacy history remains explicitly unverified. This PR is an engineering validation slice and remains Draft; it is not a production-readiness certification.
