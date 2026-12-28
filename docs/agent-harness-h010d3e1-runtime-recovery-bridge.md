# H010-D3-E1: D2 Runtime Durable-Recovery Bridge

## Status

Implementation slice: opt-in, same-process integration only. Restart continuation is not enabled by E1.

## Changes

- `ApprovalGatedToolRuntime` accepts an optional `recovery_coordinator` and explicit `recovery_policy_version`.
- With no coordinator configured, the existing H010-D2 behavior remains unchanged.
- With a coordinator configured, `prepare()`:
  1. obtains the authoritative H003 prepared call and permission decision;
  2. creates an authenticated D3-B recovery record;
  3. creates the H004 pending approval;
  4. binds the exact H004 approval reference to the recovery record;
  5. persists the H002 AWAITING_APPROVAL checkpoint;
  6. returns the opaque recovery record reference alongside the approval reference.
- `approve()` first commits H004 approval, synchronizes the durable recovery state, persists the H002 RUNNING checkpoint, then delegates execution to D3-D. D3-D restores a fresh H003 process-local prepared capability, claims the recovery record with CAS, and consumes the original single-use approval before adapter invocation.
- `reject()` commits H004 rejection and synchronizes the D3-B recovery record before persisting the H002 cancellation checkpoint.
- The original in-memory prepared handle is discarded before D3-D restores its own capability, preventing two live handles for the same logical action.

## Failure behavior and limits

- The H002 checkpoint, H004 approval store, and D3-B recovery store remain independent databases; no cross-store transaction is claimed.
- A failure between durable writes can leave records requiring D3-E2 reconciliation. E1 does not automatically repair those cross-store windows.
- If D3-D reports an uncertain adapter outcome, H002 is marked UNKNOWN and the existing evaluator/recovery planner is invoked. No automatic retry is performed.
- If a recovery exception occurs before D3-D can establish an execution outcome, the exception propagates and the checkpoint remains at its last durable state; the caller must not blindly repeat approval or execution.
- E1 still requires an in-process `_PendingTool` entry to receive approve/reject. Restart continuation is intentionally deferred to E2.
- A successful D3-D terminal record followed by an H002 final-checkpoint write failure leaves a recoverable cross-store mismatch; E2 will reconcile the checkpoint from the authenticated recovery record without invoking the adapter.
- No distributed transaction, scheduler, daemon, automatic approval, automatic side-effect retry, or exactly-once external effect claim.

## Tests

The E1 integration tests verify:
- durable recovery record and H004 approval are bound before prepare returns;
- successful approval uses the D3-D recovery coordinator and invokes the adapter once;
- H004 consumption and D3-B terminal state are persisted;
- rejection is reflected in H004, D3-B, and H002 without adapter invocation;
- permission evaluation is not repeated during restoration.

## Next

- E2: restart-time, read-only recovery and reconciliation of pending/terminal records.
- E3: approved execution continuation after restart, only after the complete claim/approval/crash-window contract is verified.
- E4: failure injection and concurrency acceptance suite.
