# H010-D3-E4: Crash Consistency and Concurrency Acceptance

## Status

Acceptance contract for Draft PR #170. The branch now contains partial H002, H003, H004, D3, and H006 runtime hardening and executable failure-injection tests. This document does not claim that the full matrix is implemented or passed. Each row remains unaccepted until its deterministic test, durable-store assertions, capability/adapter spies, and exact-head CI evidence are recorded. Missing evidence is UNVERIFIED, not PASS.

## Objective

Establish evidence that approval-gated restart execution remains fail-closed across process interruption, independent runtime instances, and failures between writes to the independent H002 checkpoint, H004 approval, and D3 recovery stores.

The acceptance target is at-most-one adapter invocation per durable execution claim within the supported shared D3 store boundary. This is not an exactly-once external-effect guarantee.

## Invariants

1. No adapter invocation without a currently valid H004 approval and current host-policy authorization.
2. A D3 transition to EXECUTION_CLAIMED is the irreversible no-replay boundary.
3. Any interrupted or ambiguous execution after claim is UNKNOWN (or remains EXECUTION_CLAIMED until safely reconciled); it is never automatically replayed.
4. E2 reconciliation is state-only: it must not restore/invoke/discard H003 capabilities, consume H004 approvals, or invoke adapters.
5. E3 may restore a fresh process-local H003 capability only after authenticated binding validation and current authorization.
6. Every H002 checkpoint mutation uses version/CAS semantics and validates run, task, plan, step, actor, scope, tool, resource, policy, ToolSpec, and request-digest bindings.
7. Independent stores are not treated as one transaction. No cross-store atomicity or distributed transaction is claimed.
8. Recovery/audit data must not persist raw tool arguments, credentials, or idempotency secrets.

## Failure-injection matrix

Each row requires a deterministic injected failure, an assertion on all three durable stores, and a spy proving whether H003 restore/invoke/discard and adapter invocation occurred.

| Boundary | Injected failure / interruption | Required durable outcome | Adapter |
|---|---|---|---|
| Before D3 record creation | H003 prepare succeeds, D3 create fails | Prepared capability discarded; no approval/checkpoint implying durable work | 0 |
| After D3 PREPARED | H004 pending-approval creation fails | D3 safely ABORTED or explicitly reconcilable orphan; no execution claim | 0 |
| After H004 pending approval | D3 approval-reference bind fails | Orphan approval is explicitly detectable and safely rejectable/expirable; no execution | 0 |
| After D3 approval bind | H002 AWAITING_APPROVAL write fails | Durable record remains non-executable until caller repairs/reconciles; no adapter | 0 |
| Approval commit | H004 approval write fails | D3 must not become executable APPROVED | 0 |
| D3 approval synchronization | D3 write fails after H004 approval | H004 may be approved, but E2/E3 must not bypass D3 binding/synchronization | 0 |
| E2 read/reconcile | Any read, authentication, digest, or binding check fails | Fail closed; no mutation except explicitly specified safe reconciliation transition | 0 |
| E3 restore | Restore authorization or restore operation fails | No claim; any fresh handle is discarded when owned | 0 |
| Approval recheck | H004 is revoked/expired/rejected after initial inspection | No claim or adapter invocation; discard restored handle | 0 |
| D3 CAS claim | Claim write fails or loses a race | Losing worker discards handle; only successful claimant may proceed | At most 1 |
| H002 RUNNING write | Checkpoint write fails after claim | D3 UNKNOWN; no invocation; no automatic retry | 0 |
| H003 approval consumption | Approval consumption fails after claim | D3 UNKNOWN; no adapter invocation | 0 |
| Adapter invocation | Process terminates or adapter raises after invocation may have started | D3 UNKNOWN / unreconciled claim; no replay | At most 1 |
| Adapter definitive return | D3 terminal outcome persistence fails | Durable claim remains non-replayable; report uncertainty; do not invoke again | At most 1 |
| H006 evaluation | Evaluator fails after definitive adapter result | D3 terminal result remains authoritative; checkpoint repair is state-only and must not re-run adapter | At most 1 |
| H002 terminal finalize | Checkpoint CAS/write fails after D3 terminal result | E2 may repair eligible checkpoint state from authenticated terminal D3 result; no adapter | At most 1 |
| Audit write | Audit sink fails at any stage | Business safety state remains fail-closed; audit degradation is observable without leaking payloads | Unchanged |

For each boundary, test both ordinary exception injection and process termination/reopen where meaningful. A test that only raises an exception in the same process does not establish process-crash recovery.

## Independent-runtime concurrency matrix

Use two separately constructed runtime instances, separate process-local H003 capability registries, independent SQLite connections, and the same configured durable D3 store. Do not share a Python lock or runtime object between workers.

Required races:

- Two workers resume the same APPROVED recovery record simultaneously: exactly one D3 CAS claim succeeds; the other worker discards its fresh handle; no more than one adapter invocation occurs.
- Two workers race while H004 approval is revoked: no worker invokes after revocation is observed by the authoritative approval verifier.
- One worker claims while another runs E2 reconciliation: E2 must not mutate a claimed record into an executable state or enable replay.
- Duplicate caller submissions after SUCCEEDED, FAILED, UNKNOWN, or interrupted EXECUTION_CLAIMED: all are rejected without adapter invocation.
- Two unrelated recovery records: contention on one record must not corrupt or block the other beyond documented SQLite locking behavior.

Run each race repeatedly with controlled barriers and randomized scheduling. Assert final D3 state, H004 state, H002 checkpoint version/state, adapter call count, and prepared-handle cleanup.

## Process-restart matrix

For every durable write boundary above:

1. Start a fresh process/runtime with only deployment configuration and durable stores.
2. Re-submit the original typed request and trusted current fingerprints; do not persist or revive process-local prepared handles.
3. Run E2 reconciliation first where required.
4. Verify the exact recovery classification and allowed next operation.
5. Prove that no ambiguous claimed execution is replayed.

Include a child-process kill test after D3 claim but before H003 invocation, and another after adapter invocation begins but before terminal D3 persistence. The latter must remain non-replayable even though the external side effect may or may not have completed.

## Audit and observability acceptance

Record bounded, structured lifecycle events for prepare, approval binding/state change, claim, invocation start/result classification, UNKNOWN transition, reconciliation, and checkpoint repair.

Allowed fields: correlation ID, policy/schema version, bounded operation enum, state transition, timestamp, duration, attempt ordinal, outcome enum, and exception class. Do not use raw arguments, credentials, signatures, arbitrary exception messages, user content, or high-cardinality identifiers as metric labels.

Audit failure must be surfaced as degraded observability and must not silently change the execution outcome.

## Required test evidence

- Failure-injection coverage for every applicable row above.
- Independent-runtime and independent-connection concurrency tests.
- Child-process termination/reopen tests.
- H003 method spies proving E2 has zero restore/invoke/discard calls.
- Adapter spies proving no invocation on all rejected, revoked, malformed, or ambiguous paths.
- Tamper tests for HMAC, request/argument digest, ToolSpec fingerprint, policy version, approval binding, and checkpoint identity.
- Repeated-run evidence with exact test command, commit SHA, CI run URL, pass/fail counts, and elapsed time.
- A test inventory mapping every invariant and matrix row to test names.

## Exit criteria

H010-D3-E4 is not accepted until every required scenario has executable test evidence and CI passes on the exact PR head. Missing evidence is UNVERIFIED, not PASS.

No automatic retry after claim. No claim of exactly-once external effects. No cross-store atomicity claim. No production enablement based solely on unit tests or a single in-process concurrency test.

## CI trigger

The pull request target branch `feat/aios-agent-harness-h010d3e3-checkpoint-state-guard` is explicitly included in the base branch workflow's `pull_request.branches` filter. CI evidence must be recorded against the exact PR head commit; a push-triggered run on the base branch is not a substitute for PR validation.


## Current executable evidence inventory (2026-12-28)

Exact-head CI evidence:
- Commit: `f40e53e5cd783192a483f26492c895f0a83cefc2`
- Pull-request workflow run: [#1500](https://github.com/066052-ux/AIOS/actions/runs/52282292471)
- Result: 1092 passed in 35.83s.
- This establishes that the repository test suite passed on this exact head. It does not establish that every E4 acceptance row below is covered.

| Acceptance area | Executable test evidence currently present | Status |
|---|---|---|
| E2 state-only / no H003 access | `test_e2_state_only_reconciliation_never_touches_h003_capabilities` | Implemented; exact-head suite passed |
| Audit append failure rolls back transition | `test_recovery_audit_append_failure_rolls_back_state_transition` | Implemented; exact-head suite passed |
| H003 discard/invoke race | `test_h003_discard_and_invoke_race_consumes_capability_at_most_once` | Implemented; exact-head suite passed; in-process thread race only |
| Two independent Runtime instances / shared D3 claim | `test_e4_two_independent_runtime_instances_race_claim_once` | Implemented; exact-head suite passed; not a cross-process test |
| H002 RUNNING checkpoint failure after claim | `test_e4_running_checkpoint_persist_failure_after_claim_never_invokes_adapter` | Implemented; exact-head suite passed |
| Adapter return / D3 terminal persistence failure | `test_e4_terminal_recovery_persistence_failure_after_adapter_is_not_replayed` | Implemented; exact-head suite passed |
| Child process killed after claim, before adapter | `test_e4_spawned_process_killed_after_claim_before_adapter_is_not_replayed` | Implemented; exact-head suite passed |
| Child process killed after adapter return, before terminal persistence | `test_e4_spawned_process_killed_after_adapter_return_before_terminal_is_not_replayed` | Implemented; exact-head suite passed |
| H004 revoke after durable claim | `test_e4_h004_revoked_after_durable_claim_blocks_adapter_invocation` | Implemented; exact-head suite passed |
| H004 consumption storage failure after claim | `test_e4_h004_consumption_storage_failure_after_claim_never_invokes_adapter` | Implemented; exact-head suite passed |
| H002 terminal checkpoint repair from D3 | `test_e4_terminal_checkpoint_persist_failure_is_repaired_from_d3_without_replay` | Implemented; exact-head suite passed |
| H006 evaluation failure after terminal checkpoint | `test_e4_h006_evaluation_failure_after_terminal_checkpoint_does_not_replay` | Implemented; exact-head suite passed |
| H003 cleanup on prepare / restore failure paths | `test_e4_prepare_discards_h003_capability_when_tool_spec_binding_fails`; `test_e4_prepare_discards_h003_capability_when_d3_record_creation_fails`; `test_e4_restart_discards_restored_h003_capability_when_h004_read_fails`; `test_e4_restart_discards_h003_and_marks_claim_unknown_when_checkpoint_read_fails` | Implemented; exact-head suite passed |
| Snapshot witness retry after ledger commit / replay completion interruption | `test_retry_recovers_after_ledger_commit_before_replay_completion`; `test_interrupted_apply_resumes_from_idempotent_ledger_commits`; `test_completion_marker_failure_recovers_after_all_ledger_commits` | Implemented; exact-head suite passed |

The following acceptance areas remain UNVERIFIED until dedicated deterministic tests and exact-head evidence are added: each applicable pre-claim failure boundary (D3 create, H004 pending creation, approval-reference binding, H002 awaiting-approval write, H004 approval commit and D3 approval synchronization); H003 restore authorization/restore failure injection; H004 revoke/expiry races before claim under repeated independent workers; D3 claim write failure and losing-worker cleanup; unrelated-record contention; the full matrix of HMAC/request digest/ToolSpec/policy/approval/checkpoint tampering; process restart after every applicable durable write boundary; and audit sink failures at every lifecycle stage. Existing tests for request binding, ToolSpec/policy mismatch, authentication-key mismatch, CAS, and selected checkpoint failures are useful partial coverage but do not replace the full matrix.

Do not infer cross-process concurrency from the independent-Runtime in-process test. Do not infer exactly-once external effects from the at-most-once durable claim boundary.


## Latest exact-head evidence (2026-12-28)

- PR #170 head: `8acd37bd9c9b6115a03469b43be21728e5e61585`.
- Pull-request CI run: [#1508](https://github.com/066052-ux/AIOS/actions/runs/52283690836).
- Result: **1094 passed in 50.16s**.
- The exact-head suite includes `test_e4_approval_creation_failure_aborts_durable_record_and_discards_h003` and `test_e4_approval_binding_failure_aborts_durable_record_and_discards_h003`.
- Approval request creation failure is injected after durable D3 PREPARED creation; the test asserts D3 ABORTED with `prepare_approval_setup_failed`, no H004 approval event, H003 discard, unchanged pre-existing Runtime pending entries, and zero adapter calls.
- Approval-reference binding failure is injected after H004 pending request creation; the test asserts D3 ABORTED with `prepare_approval_binding_failed`, the H004 request remains PENDING (orphan is non-executable), H003 discard, unchanged pre-existing Runtime pending entries, and zero adapter calls.
- Both tests compare policy-call counts to the fixture baseline rather than assuming the fixture has made no prior policy calls.
- This CI result is exact for the PR code head above. This documentation update is a separate docs-only commit and must not be represented as having its own exact-head CI until a new run completes.

The approval-creation and approval-binding failure rows now have targeted executable evidence. The rest of the failure matrix remains partial; all items listed as UNVERIFIED above remain UNVERIFIED unless independently covered by a named test and exact-head CI.


## H002 approval-wait checkpoint failure evidence (2026-12-28)

- Tested code head: `5d9e016ed611ff5de5aa65b799899ad123aebaec`.
- Pull-request CI run: [#1510](https://github.com/066052-ux/AIOS/actions/runs/52284343277).
- Result: **1095 passed in 50.19s**.
- Test: `test_e4_h002_awaiting_approval_checkpoint_failure_keeps_d3_non_executable_and_discards_h003`.
- Injected H002 checkpoint save failure after H004 pending request creation and durable D3 approval-reference binding.
- Assertions: D3 remains AWAITING_APPROVAL (not APPROVED/claimable); H004 remains PENDING; H003 prepared capability is discarded; pre-existing Runtime pending entries remain unchanged; adapter calls remain zero.
- The test is an exception-injection test in one process; it does not establish crash/reopen behavior at this boundary.
- The docs-only update that records this evidence is not itself covered by this code-head CI. The PR's latest HEAD must be checked separately before treating the documentation revision as validated.


## D3 claim-write and H003 restore authorization evidence (2026-12-28)

- D3 claim-write failure test: `test_e4_d3_claim_write_failure_discards_restored_h003_without_invoking_adapter`.
- Tested code head: `6147cd27855602b15ea0576fe018f8400a8df339`.
- Pull-request CI run: [#1512](https://github.com/066052-ux/AIOS/actions/runs/52285047334).
- Result: **1096 passed in 35.95s**.
- Injected failure on the D3 transition to EXECUTION_CLAIMED after H003 restore. Assertions: H003 restored handle is discarded; D3 remains APPROVED; H004 remains APPROVED; H002 remains AWAITING_APPROVAL; adapter calls remain zero.
- This covers claim-write failure after restore; it does not establish cross-store atomicity.

## D3 claim-race loser capability cleanup and restore authorization failure (2026-12-28)

- An initial strengthened assertion at head `4d208f028ad3cb83a5199c788ca25a662b9eac62` failed in CI #1513 because it required both runtimes to restore before competing. That is not a valid invariant: the winner may durably claim before the loser reaches H003 restore.
- The test was corrected at code head `7d6a437fa060a8760763c7840187972147ac83a3` to accept both valid schedules: the loser observes the claim before restore, or restores first and then loses the D3 CAS. Any restored losing capability must be discarded; a runtime blocked before restore owns no handle to discard. Adapter invocation remains at most one.
- Pull-request CI run: [#1514](https://github.com/066052-ux/AIOS/actions/runs/52285541890).
- Result: **1096 passed in 49.87s**.
- Added `test_e4_restart_restore_authorization_failure_never_registers_h003` at code head `ac5c847f88e7b184a22822af0ee43fe906f5d1cb`.
- The test injects a durable H003 restore-authorization backend failure and asserts D3 remains APPROVED, H004 remains APPROVED, no new process-local prepared capability is registered, and adapter calls remain zero.
- Pull-request CI run: [#1515](https://github.com/066052-ux/AIOS/actions/runs/52285627145).
- Result: **1097 passed in 50.02s**.
- The concurrency test uses independent Runtime instances/connections in one process. It is not cross-process concurrent execution evidence.
- These runs validate their respective PR code heads. This documentation update is docs-only and is not itself covered by either exact-head code run.

The D3 claim-write failure, valid loser-cleanup scheduling, and H003 restore-authorization failure now have named executable tests and passing PR workflow evidence. H003 restore-operation failure after partial internal allocation, H004 revoke/expiry races before claim, unrelated-record contention, remaining durable-write crash/reopen boundaries, and the full tamper/audit failure matrix remain UNVERIFIED.


## H004 revoke-after-restore / before-D3-claim race (2026-12-28)

- Added `test_e4_h004_revoked_after_restore_before_d3_claim_discards_h003`.
- Tested code head: `47c2876696025f33ae3e33f5c5338670b5b8ab28`.
- Pull-request CI run: [#1517](https://github.com/066052-ux/AIOS/actions/runs/52285936103).
- Result: **success** (the PR workflow's pytest step completed successfully).
- The test revokes H004 after H003 restore returns but before `resume_approved` can claim D3. It asserts D3 remains APPROVED, H004 is REVOKED, the newly restored H003 handle is removed, H002 remains AWAITING_APPROVAL, and the adapter is never invoked.
- This tests a deterministic revoke-at-boundary interleaving. It does not prove every possible concurrent expiry/revocation schedule or cross-process race.

The documentation-only workflow run for `0ca1910` also completed successfully in CI #1516. It is separate from the code-head evidence above.


## Approved H004 expiry during restart reconciliation (2026-12-28)

- Added `ApprovalService.expire_if_due`: a version-checked H004 transition persists APPROVED → EXPIRED when `at >= expires_at`. If a concurrent revoke/consume wins the version race, the method returns the latest durable record rather than overwriting it.
- E2 reconciliation now checks approved-record expiry before classifying restart eligibility. An expired approval moves D3 APPROVED → EXPIRED and repairs H002 to EXPIRED/CANCELLED without touching H003 or invoking the adapter.
- Added `test_e2_approved_h004_expiry_is_persisted_before_restart_execution`, which pins the clock at the expiry boundary and verifies H004, D3 and H002 terminal states plus zero adapter calls.
- Code head: `fc91dd09f96890db7efe48f0732ebdc634036134`.
- Pull-request CI run: [#1520](https://github.com/066052-ux/AIOS/actions/runs/52286330023).
- Result: **success** (the exact-head PR workflow pytest step completed successfully).
- Supporting source-change CI: [#1519](https://github.com/066052-ux/AIOS/actions/runs/52286303732), head `9226f48`, also completed successfully; exact combined code-and-test head evidence is #1520 above.

This closes the tested expiry-at-reconciliation boundary. Expiry occurring strictly after E2 inspection but during H003 restore remains a separate interleaving to test; the adapter's H004 consume check remains the final authorization gate and must continue to fail closed.


## H004 expiry during H003 restore (2026-12-28)

- Added a post-restore H004 expiry recheck in `resume_approved`. If the approval expires after E2 inspection but before D3 claim, the freshly restored H003 capability is discarded, H004 expiry is persisted, E2 reconciliation moves D3 to EXPIRED and repairs H002; no D3 execution claim or adapter invocation occurs.
- Added `test_e4_h004_expired_during_restore_discards_h003_before_d3_claim` with a deterministic clock boundary: the first expiry check is pinned to approval time, and the post-restore check is pinned to `expires_at`.
- The first exact-head run [#1524](https://github.com/066052-ux/AIOS/actions/runs/52286686181) failed: 1099 passed, 1 failed. The failure exposed a missing legal D3 transition APPROVED → EXPIRED; it was not an assertion or timing flake.
- Added APPROVED → EXPIRED to the D3 transition allowlist.
- Fixed exact-head run [#1525](https://github.com/066052-ux/AIOS/actions/runs/52286916164), code head `45e474c780ba5bd17d0d27b7b2d2890eb8065064`: **1100 passed in 38.21s**.
- This validates the tested post-restore/pre-claim expiry interleaving. It does not establish exactly-once external side effects; D3 remains a no-replay claim boundary, and H004 consumption remains the final authorization gate.


## Independent D3 recovery-record concurrent transitions (2026-12-28)

- Added `test_recovery_store_independent_records_transition_concurrently_without_cross_conflict`.
- Two separate SQLite store connections synchronize at a barrier and transition two distinct PREPARED records concurrently.
- Both transitions must commit, each record version increments from its own baseline, and each record receives exactly one additional audit event. No cross-record CAS conflict is accepted.
- Test evidence: exact PR head `c12594241026bbe5aa30c552fb8a3257e384e0e2`, CI [#1531](https://github.com/066052-ux/AIOS/actions/runs/52288183027): **1101 passed in 47.32s**.
- The test demonstrates safe concurrent transitions across distinct records using two connections in one process. It does not establish parallel write execution inside SQLite (SQLite serializes writers), nor does it establish cross-process behavior for this distinct-record scenario.
- Two earlier iterations exposed fixture issues (request-binding digest, then incorrect initial version/state expectations); those were corrected. The final exact-head run passed.


## Protector and SQLite transaction-start fault injection (2026-12-28)

- Added `test_recovery_protector_failure_rolls_back_state_and_audit`: injected protector failure during a state transition; after restoring the verifier, the durable record and audit event stream remain unchanged. The exact-head CI for code commit `c20af76cc8f573caca3e13cc7faa04321739399a`, CI [#1534](https://github.com/066052-ux/AIOS/actions/runs/52288771334), passed **1102 tests in 31.42s**.
- Fault injection exposed a transaction-start edge: `BEGIN IMMEDIATE` may fail before a transaction exists, so unconditional `ROLLBACK` can mask the original SQLite lock error.
- Updated create/transition exception paths to rollback only when `Connection.in_transaction` is true.
- Added `test_recovery_begin_immediate_lock_failure_preserves_original_store_error`: a second SQLite connection holds a write lock; the transition surfaces `RecoveryStoreError` with the original `sqlite3.OperationalError: database is locked` as its cause, and the record plus audit events remain unchanged.
- Exact code HEAD `e1b6b566e3f08af3cd7d37aa8e03a2098aa41632`, CI [#1536](https://github.com/066052-ux/AIOS/actions/runs/52288998478): **1103 passed in 47.63s**.
- Scope: verifies transaction-start lock handling and in-process SQLite connection contention. It does not claim cross-process lock behavior or concurrent parallel SQLite writes.


- Added `test_recovery_create_begin_lock_failure_preserves_original_store_error` to cover the corresponding record-creation transaction boundary. With a second connection holding `BEGIN IMMEDIATE`, create surfaces `RecoveryStoreError` with the original SQLite lock error as its cause; no recovery row or audit event is inserted. Exact code HEAD `885117a19854ff3662888fe475e1a85b9d296da1`, CI [#1538](https://github.com/066052-ux/AIOS/actions/runs/52289462077): **1104 passed in 36.54s**.

## Recovery integrity and audit tamper boundary (2026-12-28)

- Added `test_recovery_get_rejects_tampered_authenticated_payload` and `test_recovery_transition_rejects_tampered_authenticator_without_writes` to verify that authenticated recovery payload or authenticator tampering fails closed and does not append an audit event.
- Added parameterized `test_recovery_get_rejects_database_index_tampering` for direct modification of the SQLite `record_version` and `state` index columns. The authenticated payload remains unchanged; `_load_row` must reject the mismatch rather than trust the mutable index.
- Added `test_recovery_uncommitted_wal_transaction_rolls_back_after_process_termination`. A spawned writer is terminated with an uncommitted WAL transaction; reopening verifies that the previously committed recovery record and event list remain unchanged. This is process-termination evidence, not power-loss or hardware-failure evidence.
- Code commit `4551fd24faa766673e4e9d3e43ccec38b85435f9` passed PR CI [#1547](https://github.com/066052-ux/AIOS/actions/runs/52291468014): **1110 passed in 50.30s**.
- Added the database-index tamper test in commit `dd948d84e566082a95236cb868a877979cb8ecc5`. Its exact-head PR CI is [#1548](https://github.com/066052-ux/AIOS/actions/runs/52291805099); it was in progress when this entry was written. Do not count the new parameterized cases as passed until that exact-head run completes successfully.

### Explicit audit-event limitation

The recovery record is authenticated with HMAC-SHA256, but the `prepared_call_recovery_events` rows are not individually authenticated or hash-chained. SQLite triggers reject ordinary UPDATE/DELETE statements through the initialized schema, and record transitions append their event in the same local transaction; these controls do **not** prove cryptographic tamper evidence against an actor able to modify the database file, drop triggers, or rewrite the event table. `list_events` currently parses event JSON but does not verify an event authenticator.

Therefore:
- Recovery-record integrity: authenticated and covered by payload/authenticator/index tamper tests.
- Audit-event immutability: guarded by SQLite triggers for ordinary SQL operations; not cryptographically authenticated.
- Audit-event tamper detection against direct database-file modification: **UNVERIFIED / NOT IMPLEMENTED**.

A future audit-integrity change requires an explicit schema migration and a separately designed event authentication format (including canonical serialization, per-record ordering/chain rules, key rotation/versioning, and fail-closed verification). Do not silently imply that the recovery-record HMAC protects the audit table.

## Audit-event canonicalization and schema migration groundwork (2026-12-28)

- Fixed the canonical-envelope test fixture to use a deterministic timezone-aware timestamp. The previous test compared independently generated current timestamps and failed nondeterministically.
- Exact PR head `f03bce66790a19b27f1f51a60d5e760858a07ace`, CI [#1553](https://github.com/066052-ux/AIOS/actions/runs/52293602086): **1119 passed in 51.55s**.
- Added schema version 2 migration for `prepared_call_recovery_events`. New nullable metadata columns are `protocol_version`, `key_id`, `previous_digest`, `event_digest`, and `authenticator`; `integrity_status` defaults to `legacy_unverified`.
- Migration runs under `BEGIN IMMEDIATE`, checks the current table columns after acquiring the write lock, adds only missing columns, and updates `PRAGMA user_version` in the same transaction. This makes concurrent migration inspection serialized and makes an interrupted migration safely retryable.
- Added tests for a version-1 database with an existing event, preservation of its original fields, explicit unverified status, schema version, reopen/idempotence, and fresh version-2 databases.
- **Scope boundary:** this is schema scaffolding only. Existing and newly appended events remain `legacy_unverified` until the later write-path integration is implemented. No migration anchor, authenticated chain head, event verification, or tamper detection is claimed by this change. The current event write path still does not populate authentication metadata.
- The migration test run for the latest code head must complete before this stage is considered validated.


## Mainline integration evidence update (2026-12-30)

This entry supersedes earlier implementation-status statements above only for the integrated recovery-store implementation at mainline integration PR #172 HEAD `3d9fa20308f55423d086cc0b1405b5eb8f9f77eb`. Historical entries above are retained as dated snapshots; they must not be read as the current implementation status.

- The integrated `src/aios_harness/recovery.py` now persists authenticated recovery events and verifies the authenticated event chain and its identity heads. Relevant executable tests include `test_recovery_transition_persists_authenticated_event_and_advances_chain_head`, `test_recovery_authenticated_transition_event_tampering_fails_closed`, `test_recovery_authenticated_chain_internal_history_tampering_fails_closed`, `test_recovery_creation_event_is_authenticated_and_tampering_fails_closed`, and `test_recovery_transition_rejects_tampered_event_chain_without_writes`.
- Cross-process same-record concurrency is now directly exercised by `test_recovery_authenticated_event_chain_same_record_cross_process_race`. It starts two spawned worker processes against the same SQLite database and record; exactly one version-checked transition commits, the other receives `RecoveryVersionConflict`, and a reopened store verifies the final record and event sequence.
- Cross-process event-ID allocation is separately exercised by `test_recovery_event_id_reservations_are_unique_across_processes`. This is SQLite-backed process-level evidence for the recovery store, not proof of parallel SQLite writes.
- Exact integrated HEAD `3d9fa20308f55423d086cc0b1405b5eb8f9f77eb` completed GitHub Actions run [52714385511](https://github.com/066052-ux/AIOS/actions/runs/52714385511) with conclusion **success**, including dependency installation and `pytest -q`.
- Scope boundary: these results validate the authenticated recovery-store event chain and the specific cross-process cases named above. They do not establish that the separate H010-D3 orchestration acceptance matrix is complete, that all H004/H002/H003 cross-store crash boundaries are covered, that H007 external audit-sink failures are covered, or that external side effects are exactly-once. The earlier H010-D3 UNVERIFIED rows remain UNVERIFIED until their own named tests and exact-head evidence exist.
- Terminology boundary: the authenticated `prepared_call_recovery_events` chain is not interchangeable with a separately delivered H007 audit sink. Claims about one must not be generalized to the other.


## H007 external audit delivery boundary (2026-12-30)

The current H007 implementation provides **in-process audit review and operational telemetry primitives**, not a durable external audit-delivery subsystem:

- `AuditReviewer` evaluates approval-event sequences for structural/state anomalies. It consumes an event sequence supplied by the caller; it does not persist or transport that sequence.
- `OperationalTelemetry` delegates metrics to a `MetricRecorder`. The provided `InMemoryMetricRecorder` is explicitly process-local and bounded; it is not a durable audit log or external sink.
- `ApprovalStore.list_events()` exposes approval events from the configured approval store. This is a source of approval history, not a delivery queue and not an authenticated H007 sink acknowledgement.

Accordingly, the existing H007 unit and integration tests establish review/telemetry behavior and a governed in-process flow only. They do **not** establish durable audit delivery, cross-process delivery ownership, retry safety, retention of undelivered records, or recovery after a crash between sink acceptance and local acknowledgement.

### Required H007 delivery acceptance before claiming completion

| Scenario | Required invariant | Current status |
|---|---|---|
| Durable enqueue | Audit envelope survives process restart; event identity is stable and unique | UNVERIFIED / no outbox implementation |
| Duplicate enqueue | Same event identity cannot create multiple logical outbox records | UNVERIFIED |
| Concurrent workers | Lease/claim is atomic across independent processes | UNVERIFIED |
| Sink timeout or rejection | Delivery remains pending with bounded retry metadata; no sensitive payload in logs | UNVERIFIED |
| Crash before send | Lease expiry permits safe redelivery | UNVERIFIED |
| Crash after sink accepts but before local acknowledgement | Delivery is at-least-once; sink must deduplicate by stable event ID | UNVERIFIED |
| Acknowledge ownership | A stale or non-owner worker cannot acknowledge another worker's claim | UNVERIFIED |
| Dead-letter / operator replay | Exhausted delivery is visible and replay is explicit, audited, and idempotency-preserving | UNVERIFIED |
| Payload minimization | Allowlisted metadata only; no raw tool arguments, credentials, secrets, or raw idempotency keys | UNVERIFIED |
| Retention / legal hold | Expiry assessment does not silently delete undelivered or held events | UNVERIFIED |

**Semantic boundary:** a future outbox can provide durable at-least-once delivery attempts. It cannot independently guarantee exactly-once effects at an arbitrary external sink. The receiver must support idempotent ingestion keyed by the stable event ID, and the unavoidable send/ack crash window must remain explicit.

Do not label H007 external audit delivery complete until the outbox, worker ownership, retry/dead-letter path, process-restart tests, and exact-head CI evidence exist. This section is a gap specification, not an implementation claim.

### H007 durable outbox implementation slice (2026-12-30)

A first standalone implementation slice now exists in `src/aios_harness/audit_outbox.py`:

- SQLite durable enqueue with stable event-ID deduplication and conflict detection.
- Atomic `BEGIN IMMEDIATE` worker claims, lease expiry/reclaim, and lease-token fencing for acknowledge/fail.
- Bounded error-code storage, retry scheduling, dead-letter transition, and explicit dead-letter replay.
- Metadata is restricted to four allowlisted fields (`component`, `outcome`, `reason_code`, `action`); values must be lowercase controlled codes, and `outcome` uses a fixed enum. Arbitrary scope references and free-form metadata are rejected. This is still not a general PII/secret detector; producers must use non-sensitive internal codes.
- `AuditSink` protocol and bounded `AuditDispatcher.dispatch_once()` are implemented. The dispatcher performs one claim/deliver/ack attempt, applies capped exponential retry scheduling, and stores a fixed error code rather than exception text. `AuditWorker` adds a cooperative polling loop with stop-signal support, bounded batch mode, and delivery/retry/dead-letter/lease-loss counters. `AuditWorkerSupervisor` adds an opt-in bounded in-process thread pool (1–32 workers), cooperative stop, restart after completed shutdown, aggregate worker status, and bounded join timeout reporting. It supports a configurable per-slot restart budget (0–10) with capped exponential backoff; restart attempts and failures are counted without exposing exception text. It does not restart indefinitely or supervise OS processes; those remain deployment responsibilities. The caller still owns thread/process supervision and a concrete production sink adapter. H007 also exposes an aggregate-only queue health snapshot (total/due pending backlog, delivering count, expired leases, dead letters, oldest pending age, and earliest lease remaining time) without event IDs or payloads; production alert thresholds and telemetry export remain deployment responsibilities.
- Lease expiry is enforced on acknowledgement and failure transitions; an expired owner cannot mutate a delivery even before another worker reclaims it.

Focused tests cover reopen durability, duplicate/conflicting enqueue, metadata shape rejection, lease expiry and stale-worker fencing, retry/dead-letter/replay, independent-process claim contention, sink failure redaction, real spawned-process termination after sink acceptance followed by same-event-ID redelivery, cooperative worker stop, bounded batch execution, and lease loss after a slow sink call. Exact-head CI passed on `bb03ab6bbbfacf90c839e9082e2735e23433ef5e`: 806 passed in 8.50s (run 52725645503).

The delivery guarantee remains at-least-once attempts only. A real spawned-process test proves that a crash after sink acceptance and before local acknowledgement leaves the lease recoverable and causes the same stable event ID to be redelivered. Receiver-side idempotency keyed by event ID is mandatory. No exactly-once external effect is claimed.


- Supervisor lifecycle validation added in code HEAD `ddcfc6543efe72bc21f086fac9eca5a219a7733b`: `test_supervisor_starts_and_stops_a_bounded_worker_pool`, `test_supervisor_can_restart_after_graceful_stop`, `test_supervisor_reports_worker_factory_failure_without_exception_text`, `test_supervisor_stop_timeout_reports_inflight_worker_then_completes`, and `test_supervisor_rejects_excessive_worker_count`. Exact-head PR CI [run 52727409112](https://github.com/066052-ux/AIOS/actions/runs/52727409112) succeeded: **814 passed in 10.32s**. An earlier health-fixture ordering error failed one test; the fixture was corrected and the exact-head run above is green.

- Bounded worker restart/backoff code HEAD `ffc8245c19c5432a326e6bba5c838a446be5b55d`: [run 52728227472](https://github.com/066052-ux/AIOS/actions/runs/52728227472) succeeded; **817 passed in 9.79s**. The first run exposed a missing test-only `time` import (2 test failures); the import was added and this exact-head rerun passed.


## H007 aggregate health alert policy (2026-12-30)

- Added a pure alert evaluator over the existing aggregate-only `AuditOutboxHealth` snapshot. It performs no I/O and emits only bounded alert codes, severity, observed value, threshold, and unit.
- Default policy: pending due backlog above 100 events and oldest pending age above 300 seconds emit WARNING; any expired lease or dead-letter event emits CRITICAL. Deployment may override each threshold, including zero.
- Boundary semantics are strict greater-than: a metric exactly equal to its threshold does not alert. Zero thresholds therefore alert on any positive observation.
- The evaluator does not send notifications, export metrics, inspect event payloads, or provide alert deduplication/hysteresis. Those remain deployment-owned.
- Tests cover threshold boundaries, deterministic alert ordering/codes, severity, invalid threshold rejection, and aggregate-only output.
- This is an alert-policy primitive, not production alerting acceptance.


## H007 receiver-side idempotency contract (2026-12-30)

The sender outbox provides durable at-least-once delivery attempts. It cannot guarantee exactly-once external effects because the receiver may commit an effect while the sender crashes before recording local acknowledgement.

A receiver that requires duplicate suppression must:

1. Treat the stable `event_id` as an idempotency key, scoped to the receiver's tenant and operation namespace.
2. Atomically persist the idempotency receipt and the receiver-side effect, or persist an equivalent transactional command that is itself processed idempotently.
3. Return the prior result for a duplicate key with the same canonical event content; reject reuse of a key with different content.
4. Retain receipts for at least the maximum sender retry, dead-letter replay, backup-restore, and disaster-recovery horizon. Expiring a receipt while the sender can still replay reopens duplicate-effect risk.
5. Never interpret sender acknowledgement as proof of exactly-once behavior outside the receiver's own transaction boundary.

A focused test now models a receiver using SQLite to atomically insert a receipt and effect. It commits, simulates sender termination before acknowledgement, then accepts the redelivery with the same event ID while keeping the effect count at one. This validates the receiver contract under the modeled transaction boundary; it does not prove that arbitrary HTTP APIs, message brokers, or third-party side effects provide atomic idempotency.

**Guarantee boundary:** sender = at-least-once attempts; receiver = duplicate suppression only when it implements the contract above; end-to-end exactly-once external effects remain unclaimed.


### Receiver idempotency conflict handling

The receiver contract is content-bound, not key-only. A receiver should store a cryptographic digest of canonical event content alongside the idempotency key. A duplicate key with the same digest returns the previously committed result; a duplicate key with a different digest is a conflict and must not mutate the original receipt or repeat the effect. The executable SQLite receiver fixture now tests both crash-redelivery suppression and same-key/different-content rejection. This remains a contract fixture, not a production receiver adapter.

## H007 retention and legal-hold policy requirements (2026-12-30)

No automatic outbox purge is enabled. Retention is a separate policy and must not be implemented as an unconditional age-based DELETE.

Required controls before enabling deletion:

1. **Retention scope:** define the record class, tenant/namespace, jurisdiction, and approved retention duration. Do not infer a legal duration from a generic default.
2. **Legal hold precedence:** a hold always overrides normal expiry. Holds must be independently durable, auditable, scoped to exact record classes/tenants, and releasable only by an authorized workflow.
3. **Fail-closed lookup:** if hold state is unavailable, inconsistent, or cannot be authenticated, the candidate is not deletable.
4. **Time semantics:** persist UTC timestamps; calculate expiry using a trusted clock and a documented boundary (expiry is eligible only when `now >= retain_until`).
5. **Deletion safety:** never purge pending, delivering, or dead-letter records. Delivered records are candidates only after retention expiry and a positive no-hold decision.
6. **Replay horizon:** retention must exceed the maximum supported retry, operator replay, backup restore, and disaster-recovery horizon; otherwise a previously delivered event may become replayable after its receiver idempotency receipt expires.
7. **Operational controls:** require dry-run candidate reports, bounded deletion batches, immutable audit records for policy changes and deletion counts, and a tested restore procedure.
8. **Data minimization:** retain only allowlisted metadata; never add raw payloads or credentials to make retention easier.

Acceptance tests must cover exact expiry boundaries, active/released holds, unknown hold state, nonterminal statuses, concurrent hold creation versus purge, replay after restore, and bounded batch behavior. Until those tests and an explicit jurisdiction-specific policy exist, the safe behavior is **retain; do not delete**.


## H010-D3-E4 evidence refresh (2026-12-31)

The current integration branch contains additional E2/E3/E4 recovery tests beyond the historical inventory above. The latest exact PR-head repository CI evidence available at this refresh is:

- PR #172 head: `59f8787d27f989e3e09384f48a43ed79eb2fe4f8`.
- KEE CI: [run 52898115486](https://github.com/066052-ux/AIOS/actions/runs/52898115486).
- Result: **890 passed in 9.72s; 0 failed**.
- This is full-suite CI evidence for that exact PR head; it does not convert uncovered acceptance rows into PASS.

### Additional executable E4 coverage present on the current integration branch

- `test_e4_two_independent_runtime_instances_race_claim_once`: independent Runtime instances contend for the shared durable claim; this is not, by itself, a cross-process proof.
- `test_e4_spawned_processes_race_d3_claim_at_most_once`: spawned processes contend for the same D3 claim.
- `test_e4_d3_claim_write_failure_discards_restored_h003_without_invoking_adapter`: claim persistence failure must discard the restored capability and prevent adapter invocation.
- `test_e4_running_checkpoint_persist_failure_after_claim_never_invokes_adapter`: a failed RUNNING checkpoint after claim must not invoke the adapter.
- `test_e4_terminal_recovery_persistence_failure_after_adapter_is_not_replayed`: terminal persistence failure after adapter return is treated as uncertain, not replayed.
- `test_e4_spawned_process_killed_after_claim_before_adapter_is_not_replayed` and `test_e4_spawned_process_killed_after_adapter_return_before_terminal_is_not_replayed`: selected process-kill boundaries are covered.
- `test_e4_h004_revoked_after_durable_claim_blocks_adapter_invocation`, `test_e4_h004_expired_during_restore_discards_h003_before_d3_claim`, and `test_e4_h004_consumption_storage_failure_after_claim_never_invokes_adapter`: selected approval revocation/expiry/consumption boundaries are covered.
- `test_e4_terminal_checkpoint_persist_failure_is_repaired_from_d3_without_replay` and `test_e4_h006_evaluation_failure_after_terminal_checkpoint_does_not_replay`: selected post-execution recovery boundaries are covered.
- `test_e4_restart_discards_h003_capability_when_h004_read_fails`, `test_e4_restart_restore_authorization_failure_never_registers_h003`, and `test_e4_restart_discards_h003_and_marks_claim_unknown_when_checkpoint_read_fails`: selected restore and cleanup failures are covered.
- Recovery key rotation and historical-key verification are covered by `test_recovery_store_verifies_mixed_historical_and_active_key_versions`, `test_recovery_v4_migration_preserves_old_key_when_active_key_rotates`, and `test_recovery_store_unknown_historical_key_fails_closed`.

### Status discipline

The above tests cover specific named boundaries only. The following remain **UNVERIFIED** until dedicated deterministic tests and exact-head CI evidence are recorded: exhaustive failure injection at every pre-claim write boundary; repeated multi-process H004 revoke/expiry races at each restore/claim interleaving; full tampering matrix across HMAC, argument/request digest, ToolSpec fingerprint, policy version, approval binding and checkpoint identity; every durable-write crash boundary; cross-database atomicity between H004, D3 and H002; production audit-sink failure integration; and operational recovery procedures.

The guarantee remains **at-most-once adapter invocation after a durable D3 claim**, with ambiguous outcomes requiring reconciliation. This is not exactly-once external effect: an adapter or downstream provider may commit an effect before the process loses its response. Production enablement still requires host authorization, secret/key management, durable database operations, monitoring, recovery runbooks, and deployment-specific acceptance.
