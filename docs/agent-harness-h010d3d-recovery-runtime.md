# H010-D3-D: Durable Prepared-Call Recovery Runtime

## Scope

This slice connects the H010-D3-B authenticated SQLite recovery record, the H003 prepared-call restore boundary, and the H004 approval lifecycle. It provides a durable coordinator primitive for a single approval-gated side effect. It does not claim generic multi-step runtime resume.

## Implemented

- `PreparedToolCall` exposes only the canonical ToolSpec fingerprint and idempotency-key digest needed to create a recovery record; it does not expose or persist the raw idempotency key.
- `PreparedCallRecoveryCoordinator.create_record()` persists the original permission decision and complete task/plan/step/actor/scope/tool/resource/argument binding.
- `bind_approval()` links the durable record to the original H004 approval reference only after verifying the pending approval's request digest, decision reference, and requester.
- `synchronize_approval()` reconciles an H004 approval transition that committed before a process crash.
- `SQLitePreparedCallRestoreAuthorizer` authenticates the D3-B record through the store, checks every request/decision/ToolSpec/idempotency binding, and requires the H004 record to have the status corresponding to the durable state.
- `restore()` rebuilds a process-local H003 prepared handle without re-running the permission evaluator.
- `execute_approved()` performs a durable CAS transition to `EXECUTION_CLAIMED` before calling H003. The original H004 approval is consumed by the existing single-use verifier.
- Adapter results transition the durable record to SUCCEEDED, FAILED, or UNKNOWN. Exceptions and PARTIAL/UNKNOWN outcomes never trigger automatic replay.
- `mark_interrupted_claim_unknown()` closes a crash-left execution claim as UNKNOWN without invoking an adapter.

## Failure and recovery semantics

- The recovery store must use a host-managed HMAC key; the H004 approval service must use a durable `SQLiteApprovalStore` for restart continuity.
- The coordinator constructor enforces exact object identity: the ToolGateway approval verifier must be the same `ApprovalService`, and its restore authorizer must be the exact `SQLitePreparedCallRestoreAuthorizer` instance supplied to the coordinator; that authorizer must reference the same recovery store and approval service.
- Restoration requires the caller to re-supply the original request arguments and idempotency key. Their digests must match the authenticated record. Raw arguments and raw keys are not persisted by this recovery layer.
- A pending H004 approval may be restored for continued approval, but it cannot execute until both H004 and D3-B state are APPROVED.
- CAS ensures only one process can transition APPROVED to EXECUTION_CLAIMED. If a process dies after the claim, the next process marks the record UNKNOWN and reconciles external state; it never replays the call.
- If the adapter returns but persisting its terminal result fails, the durable state remains EXECUTION_CLAIMED and must be reconciled. No exactly-once external side-effect guarantee is claimed.
- This coordinator is a durable tool-call recovery primitive, not a scheduler, daemon, distributed orchestrator, or automatic approval mechanism.

## Tests

Focused tests cover restart restoration with SQLite H004 approval, pending approval restoration, changed argument rejection, changed ToolSpec schema rejection, interrupted-claim handling, no permission reevaluation, single-use approval consumption, and UNKNOWN non-replay.
