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
