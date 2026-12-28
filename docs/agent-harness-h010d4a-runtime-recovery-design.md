# H010-D4-A: Durable Tool Runtime Integration Design

## Objective

Connect the H010-D3-D durable prepared-call recovery coordinator to the H010-D2 approval-gated tool runtime and H002 checkpoint lifecycle. The goal is restart-safe continuation of a single approved tool step without storing raw arguments or replaying uncertain side effects.

This is a design slice only. It does not change runtime behavior.

## Existing components

- H002 owns run/step state and checkpoint versions.
- H003 owns the in-process prepared-call capability, tool schema, adapter binding, permission verification, and single-use adapter invocation.
- H004 owns approval creation, approval/rejection/revocation/expiry, and single-use consumption.
- H008 persists H002 checkpoints locally in SQLite.
- H010-D3-B persists authenticated recovery metadata and request digests.
- H010-D3-C restores H003 prepared handles only after authenticated recovery authorization.
- H010-D3-D coordinates H003, H004, and the D3-B store using a CAS execution claim.

## Proposed public runtime surface

Extend `ApprovalGatedToolRuntime` with an optional `PreparedCallRecoveryCoordinator` dependency.

- When omitted, retain the current H010-D2 process-local behavior unchanged.
- When supplied, prepare and approve operations create and bind a durable recovery record.
- Add `resume_approved(request)` to continue a previously approved run after restart. The caller must re-submit the original typed `ToolRunRequest`, including tool arguments and any idempotency key. These values are checked against authenticated digests; they are not loaded from the recovery database.
- Add `approve_recovered(request, approval_ref, approver_ref)` for a pending approval after restart. H004 remains the authority for the approval decision.

The deterministic recovery record identifier is `recovery:<run_id>`; H002 checkpoint and D3-B record identity must agree with the caller's task, plan, version, step, actor, and scope.

## Durable prepare sequence

1. Validate the existing H010-D2 task/plan/step/capability and budget constraints.
2. H003 prepares the tool call and evaluates permission exactly once.
3. D3-D creates a D3-B PREPARED record containing only identity, decision binding, ToolSpec fingerprint, and digests.
4. H004 creates the approval from the exact H003 PermissionRequest and PermissionDecision.
5. D3-D binds that H004 approval reference, transitioning the recovery record to AWAITING_APPROVAL.
6. H002 persists the AWAITING_APPROVAL checkpoint before the approval reference is returned to the caller.

No adapter is invoked in this sequence. Any failure must fail closed, discard process-local prepared handles, and mark an unexecutable recovery record ABORTED when its state permits. An orphan H004 approval, if a cross-store failure prevents cleanup, remains non-executable because the authenticated recovery record is not in an executable state; it must be surfaced for administrative cleanup rather than silently ignored.

## Approval and execution sequence

1. H004 approves the exact pending approval.
2. H002 writes the RUNNING checkpoint before any adapter call.
3. D3-D synchronizes H004 state, reconstructs the original permission decision from the authenticated record, and restores an H003 prepared handle without re-running permission evaluation.
4. D3-D performs the SQLite CAS transition APPROVED -> EXECUTION_CLAIMED.
5. H003 verifies and consumes the original single-use H004 approval, consumes the prepared capability, and invokes the adapter.
6. D3-D persists SUCCEEDED / FAILED / UNKNOWN.
7. H002 writes the matching terminal checkpoint; H006 evaluates the result and recovery recommendation.

The runtime must not call H003 directly after D3-D has claimed execution.

## Restart decision table

| Durable D3-B state | H004 state | Runtime behavior |
|---|---|---|
| AWAITING_APPROVAL | PENDING | Restore only the approval-wait state; no adapter call |
| AWAITING_APPROVAL | APPROVED | Synchronize to APPROVED, then permit the normal resume path |
| APPROVED | APPROVED | Write/confirm H002 RUNNING checkpoint, then CAS-claim and execute |
| EXECUTION_CLAIMED | CONSUMED or uncertain | Transition to UNKNOWN; reconcile, never replay |
| UNKNOWN | any | Return reconciliation-required result; never replay |
| SUCCEEDED / FAILED | CONSUMED or terminal | Reconcile H002 checkpoint from durable outcome; never invoke adapter |
| REJECTED / REVOKED / EXPIRED / ABORTED | corresponding closed state | Mark/carry forward cancellation or failure; never invoke adapter |

A missing, corrupt, unauthenticated, stale, mismatched, or unsupported record fails closed.

## Checkpoint consistency and crash windows

- H002 RUNNING must be durable before D3-D's execution claim.
- A crash after H002 RUNNING but before EXECUTION_CLAIMED is safe to resume only while the D3-B record remains APPROVED.
- A crash after EXECUTION_CLAIMED is uncertain even if the adapter may not yet have started. The runtime must mark UNKNOWN and reconcile.
- If D3-D persists a terminal state but H002 terminal checkpoint save fails, the next runtime may reconstruct the H002 terminal state from the authenticated D3-B terminal record and matching H004 state. It must not invoke the adapter.
- If the H002 checkpoint is missing or identity-mismatched, do not invent a new run or attach a recovery record to another task.

## Required tests before implementation acceptance

1. Existing H010-D2 tests remain unchanged and pass when recovery coordinator is omitted.
2. Durable prepare persists PREPARED -> AWAITING_APPROVAL and H002 approval-wait checkpoint without adapter invocation.
3. Same-process approval uses D3-D and does not invoke the old in-memory handle.
4. Restart with H004 PENDING restores only the approval-wait state.
5. Restart with H004 APPROVED and D3-B APPROVED resumes one execution.
6. Restart with EXECUTION_CLAIMED transitions to UNKNOWN and never invokes the adapter.
7. Restart with terminal D3-B state repairs only the H002 checkpoint and never invokes the adapter.
8. Altered task/plan/step/actor/scope/arguments/idempotency key/ToolSpec fails closed.
9. Cross-store write failures leave no executable prepared capability and surface orphan approval cleanup when needed.
10. H006 output evaluation and recovery recommendations remain bound to the final H002 checkpoint.

## Non-goals

- Multi-step tool plans or generic scheduler integration.
- Automatic approval or approval bypass.
- Automatic retries of side-effecting calls.
- Persisting raw arguments, credentials, tokens, or adapter instances.
- Exactly-once external side effects.
- Cross-host distributed locking or multi-primary SQLite.
- Automatic reconciliation of third-party systems.
