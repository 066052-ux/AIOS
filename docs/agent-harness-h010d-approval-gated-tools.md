# H010-D — Approval-Gated Tool Orchestration Design

## Status

Implementation staging document for the H010 runtime. H010-D1 now adds a gateway-issued prepared-call boundary and focused contract tests. The H010 runtime itself remains read-only: this PR does not route TaskEnvelope plans into tool execution.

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

H003 now exposes `ToolGateway.prepare()` and `ToolGateway.invoke_prepared()`. The former validates arguments and evaluates permission exactly once without calling the adapter; the latter accepts only the exact in-memory object issued by that gateway, revalidates its binding, verifies/consumes the same approval decision, and then crosses the adapter boundary.

The H010-D1 implementation provides the narrow H003 preparation contract:
- validates the registered tool and arguments;
- computes the canonical PermissionRequest and obtains exactly one PermissionDecision;
- returns a typed prepared-call object bound to that decision;
- allows H004 `ApprovalService.create_request()` to create an approval from the prepared call's exact `permission_request` and `decision` only for REQUIRE_APPROVAL;
- revalidates the prepared binding at execution time;
- verifies and consumes the exact approval before invoking the adapter;
- rejects stale, altered, expired, revoked, consumed, or mismatched approvals;
- expires prepared permission decisions after a bounded 300-second default TTL;
- bounds pending in-memory prepared calls (default maximum 256) and supports explicit discard.

Prepared calls are process-local capabilities held by the issuing ToolGateway instance. They cannot be serialized, restored, or used by another gateway after restart. Durable approval resume is deferred; no decision reference is regenerated.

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

- H010-D1: implemented in this PR: `PreparedToolCall`, `prepare()`, `invoke_prepared()`, explicit discard, bounded TTL/capacity, public exports, and focused tests. The runtime remains read-only.
- H010-D2: H010 runtime single-step tool orchestration and pending-approval result.
- H010-D3: approval round-trip, evaluator observations, checkpoint persistence, and uncertainty tests.

Each slice is an independent Draft PR. H010-C remains read-only until D1–D3 pass. No PR is merged and the default branch is not modified.
