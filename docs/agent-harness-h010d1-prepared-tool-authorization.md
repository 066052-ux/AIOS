# H010-D1 — Prepared Tool Authorization Boundary

## Delivered contract

H003 now separates permission preparation from adapter execution:

1. `ToolGateway.prepare(ToolRequest)` resolves the registered ToolSpec, snapshots JSON arguments, validates the schema, computes the digest from that snapshot, and evaluates permission exactly once.
2. It returns an opaque `PreparedToolCall` handle with the authoritative `PermissionRequest` and `PermissionDecision`. No adapter is invoked in this phase.
3. `ApprovalService.create_request()` can consume that exact request/decision pair when the effect is `REQUIRE_APPROVAL`.
4. After approval, `ToolGateway.invoke_prepared(ref, approval_ref=...)` verifies the approval against the exact stored request and decision, then consumes the prepared handle once and invokes the original registered adapter with the original argument snapshot.

## Security properties

- Permission is evaluated once per preparation; execution does not silently re-evaluate and mint a different decision reference.
- The opaque handle is the authority. Callers cannot replace arguments, adapter, ToolSpec, PermissionRequest, or PermissionDecision by editing the returned summary.
- Nested caller argument mutation after preparation cannot alter the authorized payload; digest and adapter payload are derived from the same canonical JSON snapshot.
- DENY and invalid permission decisions fail closed before a prepared handle is issued.
- Consequential effects still require an explicit `REQUIRE_APPROVAL` decision.
- Missing, invalid, expired, revoked, consumed, or mismatched approvals block the adapter through the existing ApprovalService verifier.
- Prepared handles are single-use. UNKNOWN/PARTIAL adapter outcomes retain existing non-retryable normalization.
- Existing `ToolGateway.invoke()` remains as a backward-compatible prepare-and-execute convenience path.

## Deliberate limits

- Prepared-call registry is process-local and in-memory. Restart recovery and persistence of prepared decisions are not implemented.
- This stage does not orchestrate approvals, change H010-C's read-only runtime, or enable tools from model output.
- It does not claim exactly-once external effects. A process crash around adapter execution can leave external outcome uncertain.
- H010-D2 will add the runtime's pending-approval state transition and single-step tool orchestration; H010-D3 will add full ApprovalService roundtrip and crash/uncertainty integration coverage.
