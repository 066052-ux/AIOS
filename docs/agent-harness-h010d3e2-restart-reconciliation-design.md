# H010-D3-E2: Restart-Time Read-Only Recovery and Reconciliation

## Status

E2 implementation slice. The current implementation is deliberately narrower than the complete recovery design: it performs read-only inspection plus a limited set of authenticated D3 state transitions and H002 checkpoint repairs. It does not resume execution.

## Implemented contract

`RestartRecoveryReconciler.reconcile(recovery_record_id, ToolRequest, tool_spec_digest, policy_version)`:

1. Loads and authenticates the D3 recovery record before trusting its fields.
2. Recomputes the canonical argument and idempotency-key digests and verifies task, plan/version, step, actor, scope, tool/version, action, resource, ToolSpec fingerprint, policy version, decision and approval binding.
3. Loads H002 checkpoint and verifies run/task/plan/version/step identity.
4. Reads H004 approval status and verifies its complete permission-request binding.
5. Applies only the explicitly listed safe transitions and repairs below. Unlisted or mismatched combinations fail closed.

## Implemented state handling

| D3 state | H004 state | H002 state | Current E2 behavior |
|---|---|---|---|
| PREPARED without approval reference | missing | not read | Report ORPHAN_PREPARED; no execution |
| PREPARED with approval reference | missing or mismatched | any | CONFLICT; no execution |
| AWAITING_APPROVAL | PENDING | AWAITING_APPROVAL | WAITING; no mutation |
| AWAITING_APPROVAL | APPROVED | AWAITING_APPROVAL or READY | Synchronize D3 to APPROVED; return APPROVED_WAITING_EXECUTION |
| AWAITING_APPROVAL | REJECTED / REVOKED / EXPIRED | AWAITING_APPROVAL | Synchronize D3 and repair H002 cancellation/expiry state with checkpoint CAS |
| APPROVED | APPROVED | AWAITING_APPROVAL or READY | APPROVED_WAITING_EXECUTION; no execution |
| EXECUTION_CLAIMED | matching, missing, or absent H004 record | valid checkpoint | Transition D3 to UNKNOWN; repair H002 to FAILED/UNKNOWN only when both run and step are RUNNING |
| UNKNOWN | any | valid checkpoint | UNKNOWN_RECONCILE; explicit business reconciliation required |
| RECONCILED | CONSUMED | valid checkpoint | Report terminal RECONCILED; do not invent a checkpoint outcome |
| SUCCEEDED / FAILED | CONSUMED | RUNNING run and step | Repair H002 terminal state from authenticated D3 record using CAS |
| REJECTED / REVOKED / EXPIRED | matching H004 terminal state | AWAITING_APPROVAL run and step | Repair H002 cancellation/expiry state using CAS |
| ABORTED | missing approval allowed | matching waiting checkpoint | Repair H002 cancellation state |
| Any state | checkpoint missing | missing | Return CONFLICT; do not reconstruct or create a checkpoint |
| Any state | binding mismatch or unlisted combination | any | Fail closed; no execution |

A checkpoint repair is state-only. E2 does not invent tool output references, usage accounting, or evidence of external business completion.

## Safety boundary

- E2 does not call H003 `restore_prepared`, `invoke_prepared`, or `discard_prepared`.
- E2 does not invoke an adapter, consume an H004 approval, or rerun the permission evaluator.
- Current ToolSpec fingerprint and policy version come from trusted host configuration.
- An `EXECUTION_CLAIMED` record observed after restart is never replayed. It becomes UNKNOWN because the external effect may or may not have occurred.
- D3 recovery, H004 approval, and H002 checkpoint stores are independent. There is no cross-store transaction or exactly-once external-side-effect guarantee.
- HMAC authenticates recovery records; it does not encrypt them.

## Tests currently present

The E2 test suite exercises:

- pending approval and approved-but-not-executable recovery;
- rejected, revoked and expired approval synchronization;
- interrupted claim with missing or matching H004 approval;
- terminal success and failure checkpoint repair;
- terminal RECONCILED handling;
- orphan PREPARED and approval-less ABORTED handling;
- missing checkpoint fail-closed behavior;
- request, ToolSpec and policy mismatch;
- wrong HMAC key;
- SQLite checkpoint store reopen;
- concurrent recovery-record CAS from independent SQLite connections and OS processes;
- concurrent full-Reconciler execution from two OS processes converging on one UNKNOWN outcome;
- injected UNKNOWN and terminal checkpoint-store write failures followed by safe state-only repair;
- real process termination after durable UNKNOWN and SUCCEEDED commits, followed by reopen-and-repair without adapter replay;
- no adapter invocation across the exercised E2 paths, including the restart-repair paths.

The failure-injection test verifies that a failed H002 write does not roll back the authenticated D3 terminal record and that a later E2 pass can repair the checkpoint without replaying the adapter.

## Explicitly deferred

The following are not claimed as implemented or fully tested:

- recovery of PREPARED records that already have a durable approval reference but whose D3/H004/checkpoint writes stopped at intermediate boundaries;
- reconstruction of a missing H002 checkpoint;
- exhaustive CAS race coverage for every H002/H004/D3 transition (targeted D3 CAS and full-Reconciler process races are covered, but not every cross-store interleaving);
- failure injection at every read/write boundary across all three independent stores;
- a dedicated spy proving every H003 restore/invoke/discard method is untouched (current tests assert no adapter calls and the E2 implementation has no H003 dependency);
- restart continuation into approved execution (future E3 scope).

## Non-goals

No scheduler, daemon, distributed transaction, cross-host coordination, automatic approval, automatic side-effect retry, automatic external business reconciliation, or exactly-once external effects.

E2 remains a non-executing restart inspection/reconciliation layer. E3 must independently define authorization, fresh capability restoration, claim semantics, approval consumption, crash windows, and explicit UNKNOWN handling before any restart continuation is enabled.
