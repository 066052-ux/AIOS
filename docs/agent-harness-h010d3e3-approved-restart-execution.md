# H010-D3-E3: Approved Restart Execution Implementation

## Status

Initial implementation slice. The full E3 failure matrix is not yet complete.

## Runtime entry point

`ApprovalGatedToolRuntime.resume_approved()` accepts a host-authenticated `ToolRunRequest`, durable recovery record ID, trusted current ToolSpec digest, trusted policy version, and an independent host current-policy authorization callback.

## Implemented sequence

1. Reject recovery records not bound to the submitted run or not in AWAITING_APPROVAL / APPROVED. A caller observing EXECUTION_CLAIMED is rejected without invoking E2 reconciliation.
2. Require the independent host policy callback to return exactly true.
3. Use E2's read-only reconciliation logic to validate request, authenticated D3 metadata, H004 approval binding, H002 checkpoint, ToolSpec digest, and policy version.
4. Restore a fresh process-local H003 prepared handle through the D3 coordinator.
5. Re-read H004 and require APPROVED.
6. CAS D3 APPROVED to EXECUTION_CLAIMED before approval consumption or adapter invocation.
7. Persist H002 RUNNING before entering H003. If checkpoint persistence fails after claim, transition D3 to UNKNOWN and do not invoke.
8. H003 `invoke_prepared` consumes the matching H004 single-use approval through its existing verifier, then invokes the adapter.
9. Persist D3 SUCCEEDED / FAILED / UNKNOWN from the actual adapter outcome, then use the existing H006 evaluator and H002 checkpoint finalization path.
10. Exceptions and UNKNOWN/PARTIAL outcomes never trigger automatic replay.

## Safety behavior

- A losing D3 CAS claimant discards its fresh H003 handle.
- A caller observing an already claimed or terminal record is rejected before restore.\n- After durable claim, the checkpoint run and target step must both bind to the submitted run; only AWAITING_APPROVAL / READY step states are executable. Binding mismatch or any other step state is moved to UNKNOWN without invoking H003.
- Current host policy is checked independently of historical approval.
- H003 rechecks and consumes the approval immediately before adapter invocation.
- If H002 finalization fails after a definitive D3 terminal result, later E2 state-only reconciliation can repair the checkpoint.
- No cross-store transaction, distributed lock, scheduler, background worker, or exactly-once external-effect guarantee is introduced.

## Deferred acceptance work

This initial slice does not yet include exhaustive fault injection at every storage boundary, a two-independent-runtime concurrent-claim stress test, or dedicated restart audit/metrics events. A focused guard/test now rejects terminal or otherwise non-executable checkpoint step states after claim, marks the recovery record UNKNOWN, and proves the adapter is not invoked. These remain required before broad operational enablement.
