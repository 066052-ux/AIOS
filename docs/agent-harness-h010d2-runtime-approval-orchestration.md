# H010-D2: Runtime Approval and Tool Execution Orchestration

## Scope

H010-D2 adds a deliberately narrow, single-step approval-gated tool path. It composes the existing H003 `ToolGateway`, H004 `ApprovalService`, H006 evaluator/recovery planner, and H008 checkpoint store. It does not replace those modules or enable model-generated tool calls.

## Execution contract

1. A trusted caller supplies a typed `ToolRunRequest` containing the TaskEnvelope, Plan, step ID, and explicit ToolRequest.
2. Runtime checks task/plan/step/actor/scope identity, requires an EXECUTION task, and requires the Plan and PlanStep capability to exactly match the tool/action.
3. H003 resolves the registered ToolSpec, snapshots and validates arguments, evaluates permission once, and returns an opaque PreparedToolCall without invoking the adapter.
4. The registered ToolSpec side-effect class must match the PlanStep. Every side-effecting call in this slice must produce REQUIRE_APPROVAL.
5. H004 creates the approval request bound to the authoritative PermissionRequest and PermissionDecision.
6. Runtime writes an AWAITING_APPROVAL run/step checkpoint through the injected CheckpointStore before returning the approval reference. Durability depends on the configured store implementation. No adapter call occurs while approval is pending.
7. An authorized, non-self approver explicitly approves or rejects through H004. On approval, runtime persists RUNNING before calling `invoke_prepared`.
8. H003 verifies and consumes the single-use approval against the same request/decision, then invokes the original prepared adapter snapshot.
9. Runtime persists the normalized outcome, evaluates it with H006, and asks RecoveryPlanner for the next safe action.

## Safety properties

- Tool arguments are supplied explicitly by a trusted caller; model output and plan prose are not converted into tool arguments.
- PermissionDecision is created only by H003's configured PermissionEvaluator.
- The ApprovalService supplied to runtime must be the same verifier instance configured on ToolGateway.
- Approval binds the task, plan/version, step, actor, scope, tool/action, resource and argument digest.
- Missing, rejected, unauthorized, mismatched, expired, revoked, or consumed approvals cannot reach the adapter.
- The checkpoint is saved in RUNNING state before the adapter is invoked. If the post-call checkpoint save fails, the persisted RUNNING state is not automatically replayed.
- UNKNOWN/PARTIAL outcomes become UNKNOWN step states and require side-effect reconciliation. No automatic retry is offered.
- Rejection cancels the run and step without invoking the adapter.

## Deliberate limitations

- Exactly one side-effecting tool step per run.
- Only `TaskClass.EXECUTION` is accepted.
- All side-effecting calls require approval, including reversible calls, in this initial slice.
- PreparedToolCall handles and their adapter snapshots are process-local. The approval record and checkpoint may be durable, but they do not reconstruct the in-memory prepared capability after process restart. A restarted runtime refuses continuation and requires reconciliation.
- This slice does not claim exactly-once external side effects, crash-safe replay, multi-step execution, provider/model-driven tool invocation, scheduler/daemon operation, distributed coordination, or automatic approval.
- The caller must configure a file-backed H008 SQLiteCheckpointStore and SQLiteApprovalStore when durable local records are required. The runtime does not silently create or select database paths.

## Validation targets

- Pending approval persists and does not call the adapter.
- Authorized approval executes the exact prepared request once.
- Rejection and unauthorized approval never call the adapter.
- Permission and capability identity mismatches fail closed.
- UNKNOWN/PARTIAL side-effect outcomes request reconciliation and are not retryable.
- A fresh runtime cannot reconstruct a prior process's prepared handle.
