# H010-D3: Durable Prepared-Call Recovery Design

## Status

Design-only milestone. This document does not claim that restart recovery is implemented. H010-D2 remains process-local for prepared adapter capabilities and must continue to fail closed after restart.

## Findings from the H010-D2 implementation review

The current D2 path is safe against blind replay, but it has lifecycle and crash-window limitations that must be addressed before durable continuation is enabled:

1. `ToolGateway.prepare()` allocates an in-memory prepared handle. If the runtime later rejects a ToolSpec/PlanStep side-effect mismatch, approval creation fails, or checkpoint persistence fails, the handle can remain allocated.
2. A rejected run removes the runtime's pending entry but does not currently release the corresponding gateway prepared handle.
3. Approval is transitioned to APPROVED before the RUNNING checkpoint is saved. If that checkpoint save fails, the approval is no longer pending, the adapter has not run, and the current runtime cannot safely repeat the approval path.
4. RUNNING is persisted before adapter invocation. A crash after that write—whether before the adapter starts, during the call, or after the remote effect but before result persistence—cannot be distinguished from the checkpoint alone.
5. The current approval record stores an argument digest, not raw arguments. This is the correct default for sensitive data, but means a new process cannot reconstruct the original adapter request without a trusted re-submission or a separately protected payload store.

These are not reasons to replay. They define the recovery contract D3 must implement.

## Goals

- Recover the status of a pending or interrupted tool run after process restart without blindly invoking an adapter again.
- Preserve the original approval binding: task, plan/version, step, actor, scope, tool/version/action, resource, argument digest, permission decision reference and approval reference.
- Keep raw tool arguments and credentials out of ordinary checkpoint and approval records.
- Make concurrent resume/approve attempts race-safe through compare-and-set (CAS) transitions.
- Ensure that an execution claim is durable before the adapter can be invoked.
- Convert ambiguous crash windows to UNKNOWN / RECONCILE, never automatic replay.
- Release process-local prepared handles on rejection and all pre-execution failure paths.

## Non-goals

- Exactly-once external side effects.
- Automatic replay of an adapter call after a process crash.
- Persisting raw arguments, credentials, access tokens or arbitrary adapter objects in plaintext.
- Reconstructing an adapter from a changed tool version or an untrusted serialized Python object.
- Distributed scheduling, daemon operation, cross-host coordination or automatic approval.
- Treating a local SQLite transaction as atomic with a remote API side effect.

## Durable recovery record

Introduce a typed, versioned `PreparedCallRecoveryRecord` stored independently from the ordinary execution checkpoint. The record should contain only the minimum binding and lifecycle metadata:

- record schema version and record ID;
- run/task/plan ID and plan version/step ID;
- actor and scope;
- tool name, exact tool version, action and resource reference;
- canonical argument digest (never the raw argument object);
- side-effect class and permission decision reference;
- the complete permission-decision binding needed to validate the original decision;
- approval reference and the observed approval-record version/status;
- policy/evaluator version identifier;
- lifecycle state, monotonic record version, timestamps and sanitized reason code;
- optional adapter idempotency reference only when the adapter contract explicitly supports it.

The record must not contain raw arguments, secrets, credentials, arbitrary Python objects, pickles or executable serialization.

### Record integrity and key handling

The recovery record must be authenticated with a host-provided key through a narrow `PreparedCallRecordProtector` interface. The interface must provide authenticated integrity (and encryption if any future extension stores sensitive payloads). Keys must be supplied outside the database by the host's secret-management boundary; they must not be written into the SQLite database or repository.

There is no insecure default protector. If a protector is not configured, durable continuation is disabled and the runtime keeps the D2 fail-closed behavior. A plain SHA-256 checksum is not an authenticity mechanism against a party able to rewrite the database.

## Restart re-binding protocol

Because raw arguments are deliberately not persisted, a caller must re-submit the original typed `ToolRequest` after restart. Re-binding is allowed only when all of the following hold:

1. The caller is authenticated and authorized to resume the same task/run and scope.
2. The recovery record's authenticator verifies.
3. The re-submitted request's canonical argument digest exactly matches the stored digest.
4. Every identity field matches exactly: task, plan/version, step, actor, scope, tool/version, action and resource.
5. The exact registered ToolSpec version is present and its schema still validates the re-submitted arguments.
6. The stored permission decision binding matches the original permission request and the stored approval record.
7. The policy/evaluator version is still accepted by an explicit compatibility policy. A changed or unknown policy version fails closed and requires a fresh authorization/approval flow.
8. The approval has not expired, been revoked, rejected or consumed.

The permission evaluator must not silently create a new decision and substitute it for the old decision: that would break the approval's decision-reference binding. D3 must restore only the authenticated original decision binding, and only after all checks above pass. If the exact decision cannot be authenticated or reconstructed, recovery is refused.

## Lifecycle state machine

The durable prepared-call record uses a dedicated state machine, separate from the coarse run/step state:

| State | Meaning | Allowed next states |
|---|---|---|
| PREPARED | ToolSpec, request digest and original decision are bound | AWAITING_APPROVAL, ABORTED |
| AWAITING_APPROVAL | H004 approval request exists and is pending | APPROVED, REJECTED, EXPIRED, REVOKED |
| APPROVED | H004 approval is approved but no execution claim exists | EXECUTION_CLAIMED, ABORTED |
| EXECUTION_CLAIMED | Single-use durable claim committed before adapter invocation | SUCCEEDED, FAILED, UNKNOWN |
| SUCCEEDED | Adapter returned a normalized success and result was durably stored | terminal |
| FAILED | Adapter returned a known failure and result was durably stored | terminal |
| UNKNOWN | Invocation or outcome cannot be proven; manual reconciliation required | RECONCILED only |
| REJECTED / EXPIRED / REVOKED / ABORTED | No adapter invocation is permitted | terminal |

All transitions must use expected-version CAS and append an audit event in the same local transaction. Terminal records cannot be reopened.

## Execution and crash protocol

1. Verify and re-bind the request as described above.
2. CAS APPROVED to EXECUTION_CLAIMED and commit the claim durably. Only the process that wins this transition may proceed.
3. Verify and atomically consume the matching H004 approval. If consumption fails, do not call the adapter; close the record as a known blocked/failed state where possible.
4. Invoke the exact registered adapter once with the re-submitted arguments and the authenticated original decision binding.
5. Persist the normalized adapter result and terminal state.
6. If the process restarts and finds EXECUTION_CLAIMED without a terminal result, transition to UNKNOWN / RECONCILE. Never invoke the adapter again from that record.

The claim is deliberately written before approval consumption and adapter invocation. A crash after the claim but before the call may produce a false-positive UNKNOWN even though no external effect occurred. This conservative loss of liveness is preferable to duplicate external effects.

A crash after approval consumption but before adapter invocation, during invocation, or after the remote effect but before result persistence is also UNKNOWN. A reconciliation procedure may query the external system using a provider operation reference or idempotency key when the adapter supports it. Reconciliation is a separate, auditable action; it is not an automatic retry.

## Approval and checkpoint consistency

The H004 approval store and the D3 recovery store may be separate local stores. Unless a future implementation deliberately provides one shared transaction boundary, D3 must not claim atomicity across them.

The recovery record is the runtime's authoritative execution-claim ledger. H004 remains authoritative for approval lifecycle and single-use consumption. Every restart must compare both records. Any mismatch, missing record, stale version, consumed approval without a terminal runtime result, or runtime claim without a matching approval is fail-closed and requires reconciliation.

The ordinary H008 checkpoint remains a projection of run/step progress. It must not be used as the sole source for deciding whether an adapter may be replayed.

## Gateway lifecycle API

D3 implementation should add narrowly scoped H003 operations:

- `discard_prepared(prepared_call_ref)`: idempotently release a process-local handle only if it has not been consumed; it must never invoke an adapter.
- a validated restore/rebind operation that accepts a typed request, authenticated original decision binding and exact registry version; it must re-run schema and digest validation but must not invent or replace the original approval decision.
- a bounded prepared-handle registry with explicit cleanup behavior.

The runtime must discard prepared handles when a call is rejected, when approval creation/checkpoint persistence fails, when a side-effect or identity mismatch is found after preparation, and when an approved call cannot proceed before adapter invocation. Once a handle is consumed, discard is a no-op and cannot reverse execution.

## Required test matrix for the implementation PR

- restart rebind with exact matching request and registered tool version;
- changed arguments, resource, actor, scope, plan version or tool version rejected;
- missing/invalid protector, altered recovery record and unknown policy version fail closed;
- expired, revoked, rejected, mismatched and consumed approvals never reach the adapter;
- two concurrent resume/approve attempts: exactly one execution claim succeeds;
- crash after claim but before approval consumption -> UNKNOWN, no adapter call on restart;
- crash after approval consumption but before adapter call -> UNKNOWN, no replay;
- crash during adapter call and after remote success but before result persistence -> UNKNOWN, no replay;
- known adapter failure persists FAILED, not UNKNOWN;
- gateway handle cleanup on reject, prepare failure and checkpoint failure;
- CAS conflicts and duplicate terminal transitions;
- adapter idempotency/reconciliation only when explicitly supported by the adapter contract.

## Delivery sequence

- D3-A (this PR): architecture and recovery contract only.
- D3-B: authenticated recovery-record schema/store and CAS lifecycle.
- D3-C: H003 discard and validated restore/rebind API.
- D3-D: H010 runtime restart inspection, claim-before-call protocol and reconciliation outputs.
- D3-E: crash-window, concurrency, tamper, expiry and no-replay test suite.

Each implementation slice must remain a separate Draft PR, preserve the current H010-D2 behavior by default, and pass CI before the next slice begins.
