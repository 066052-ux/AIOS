# H010-D — Approval-Gated Tool Orchestration Design

## Status

Design slice for the H010 runtime. This document is intentionally separate from the H010-C read-only implementation. It does not enable tool execution or change runtime policy.

## Objective

Introduce a single-step, approval-gated tool execution path that composes the existing H003 ToolGateway and H004 ApprovalService without bypassing either component. The runtime must never call a registered adapter directly.

## Existing verified contracts

- `ToolRequest` binds task, plan/version, step, actor, scope, tool/version/action, resource, argument payload, idempotency key, and optional approval reference.
- `PermissionRequest.request_digest` binds those values plus side-effect classification and the argument digest.
- `PermissionDecision` binds the request digest, plan/version, actor, scope, tool, action, and resource.
- `ToolGateway.invoke()` validates the tool schema, evaluates permission, requires approval for consequential actions, verifies approval through its injected verifier, and only then invokes the adapter.
- `ApprovalService.create_request()` accepts a permission request and a matching REQUIRE_APPROVAL decision. `approve()` enforces actor authorization and prevents self-approval by default. Verification consumes an approved record once.
- H003 normalizes adapter timeouts and uncertain side-effecting exceptions to UNKNOWN; PARTIAL/UNKNOWN are not retryable.

## Required orchestration contract

A runtime tool step must carry an explicit `ToolRequest`. It is not safe to infer arguments from plan prose, model output, or `PlanStep.input_refs`. Before any gateway call, H010 must verify:

1. Task, plan ID/version, step ID, actor, and scope match the active run.
2. The PlanStep has a `required_capability` matching the ToolRequest tool/action.
3. The plan's declared required capabilities include the same tool/action.
4. ToolRequest resource and arguments are explicit, typed, schema-validated by H003, and not reconstructed from untrusted model text.
5. The request side-effect class is taken from the registered ToolSpec inside H003, never trusted from caller input.

## Approval lifecycle and decision continuity

H010-D must not create an approval from a model claim or from a fabricated PermissionDecision. The approval request must be based on the exact PermissionRequest and REQUIRE_APPROVAL PermissionDecision produced by the authoritative permission evaluation.

The current H003 `invoke()` combines permission evaluation, approval verification, and adapter invocation in one operation. H010 needs an explicit prepare/authorize boundary so that a pending approval can be created before adapter execution without evaluating policy twice or silently changing the decision binding.

The implementation must therefore introduce a narrow H003 preparation contract (or equivalent) that:
- validates the registered tool and arguments;
- computes the canonical PermissionRequest and obtains exactly one PermissionDecision;
- returns a typed prepared-call object bound to that decision;
- allows H004 to create an approval only for REQUIRE_APPROVAL;
- revalidates the prepared binding at execution time;
- verifies and consumes the exact approval before invoking the adapter;
- rejects stale, altered, expired, revoked, consumed, or mismatched approvals.

If the prepared decision cannot be safely persisted/reconstructed across process restart, H010-D must explicitly limit the approval round-trip to an in-process prepared call and defer durable resume. It must not assume that a PermissionDecision can be regenerated with the same decision reference.

## Runtime behavior

- Missing permission, denied permission, missing approval, invalid approval, or verifier failure: stop before adapter invocation.
- Consequential actions: explicit approval is mandatory.
- Reversible actions: follow the authoritative permission decision; do not assume all reversible actions are automatically approved.
- Read-only actions: may execute only when the permission decision is ALLOW.
- Approval creation and approval grant are separate actions. The requester cannot approve its own consequential action unless an explicit deployment policy enables that behavior.
- Approval is single-use. A consumed approval cannot be replayed.
- Tool adapter success is not equivalent to task success; H006 evaluates the resulting checkpoint and tool observation.
- UNKNOWN/PARTIAL outcomes are persisted and sent to reconciliation/human review. No automatic retry.
- The runtime returns a pending-approval result without invoking the adapter when approval is required but not yet granted.
- The initial implementation remains sequential and single-step. No scheduler, background approval polling, distributed coordination, or multi-step plan execution.

## Persistence and crash semantics

The first implementation must not claim exactly-once external effects. If the process crashes after approval consumption or during adapter execution but before a durable result checkpoint, the tool outcome is UNKNOWN and requires reconciliation. A consumed approval is not automatically reissued. An idempotency key is forwarded only when the registered adapter explicitly supports it; this does not by itself prove exactly-once execution.

## Required tests

1. Identity mismatch fails before permission evaluation.
2. Tool/action capability mismatch fails before gateway invocation.
3. Schema-invalid arguments never reach the adapter.
4. DENY never reaches the adapter.
5. REQUIRE_APPROVAL without an approval never reaches the adapter.
6. Pending approval is created only from the authoritative matching request/decision.
7. Self-approval is rejected under the default policy.
8. Wrong actor, plan version, scope, resource, tool/action, or argument digest cannot consume approval.
9. Expired, revoked, rejected, or already-consumed approvals never reach the adapter.
10. Approval is consumed at most once.
11. Adapter timeout/exception for side-effecting actions yields UNKNOWN and is never retried.
12. UNKNOWN/PARTIAL results trigger reconciliation advice and never produce a successful run.
13. Crash windows do not result in blind replay.
14. Telemetry and audit records exclude raw tool arguments and secrets.

## Staging

- H010-D1: implemented in the follow-on PR with H003 PreparedToolCall, prepare()/invoke_prepared(), gateway-issued call binding, and focused approval round-trip/tamper tests; CI validation pending.
- H010-D2: H010 runtime single-step tool orchestration and pending-approval result.
- H010-D3: approval round-trip, evaluator observations, checkpoint persistence, and uncertainty tests.

Each slice is an independent Draft PR. H010-C remains read-only until D1–D3 pass. No PR is merged and the default branch is not modified.
