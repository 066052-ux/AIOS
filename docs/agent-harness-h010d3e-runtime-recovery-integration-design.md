# H010-D3-E: Runtime and Checkpoint Recovery Integration Design

## Status

Design slice only. This document defines the integration contract between the H010-D2 approval-gated tool runtime, H010-D3-D prepared-call recovery coordinator, H002 execution checkpoints, H003 ToolGateway, and H004 ApprovalService.

It does not claim that the integration is implemented. The next implementation slice must satisfy the acceptance matrix below before the runtime advertises restart recovery.

## 1. Problem and boundary

H010-D2 currently owns a process-local pending-tool map and writes H002 checkpoints independently of H004 approval transitions. H010-D3-D owns authenticated prepared-call recovery records and can restore H003 prepared handles, but it is not yet the runtime's continuation path.

The H002 checkpoint store, H004 approval store, and D3-B recovery store may be separate SQLite databases. Their commits cannot be treated as one atomic transaction. The integration therefore uses an explicit recoverable state machine and reconciliation; it must not claim cross-database atomicity or exactly-once external effects.

## 2. Required identity binding

Every recovery operation must preserve and verify the complete binding:

- task_id, run_id, plan_id, plan version, step_id;
- actor_ref and scope;
- tool_name, tool_version, action, resource_ref;
- canonical arguments digest and ToolSpec fingerprint;
- original PermissionDecision reference and request digest;
- H004 approval_ref and approval record binding;
- recovery record ID/version and policy version;
- H002 checkpoint run/plan identity and checkpoint version.

No identity or digest may be reconstructed from model output, plan prose, or caller-supplied approval metadata. The caller must re-submit the original typed ToolRequest; the coordinator recomputes and verifies its canonical digests.

## 3. Coordinated lifecycle

The runtime must use the following logical states. Concrete persisted state names may map to existing H002/H003/H004/H010 states, but transitions must be explicit and version-checked.

1. **PREPARED** — H003 has evaluated permission once and created a process-local prepared handle; D3-B recovery record is authenticated and durable.
2. **APPROVAL_PENDING** — H004 approval exists and its reference is bound to the recovery record; H002 checkpoint records AWAITING_APPROVAL.
3. **APPROVED** — H004 approval is APPROVED and the recovery record has durably synchronized that approval state. Approval alone is not execution authority until all bindings are revalidated.
4. **EXECUTION_CLAIMED** — recovery store CAS succeeds before any adapter invocation. Only the winner may proceed.
5. **OUTCOME_RECORDED** — adapter outcome and recovery state are durable. H002 checkpoint may lag and must be reconciled without invoking the adapter again.
6. **UNKNOWN / RECONCILE** — any ambiguous boundary, missing evidence, integrity failure, interrupted claim, or cross-store write failure after a possible side effect. This state is non-replayable.
7. **RECONCILED** — an authorized reconciliation decision records evidence of the external outcome. Reconciliation never reopens the original prepared call or approval.

## 4. Write ordering and failure semantics

Because the stores are independent, operations must be ordered to ensure that a missing later write never authorizes a replay.

### Prepare and approval creation

- Create the H003 prepared handle and authenticated recovery record.
- Create H004 approval using the exact original PermissionRequest and PermissionDecision.
- Bind approval_ref into the recovery record.
- Persist H002 AWAITING_APPROVAL checkpoint.
- Only then return the approval reference to the caller.

If any step fails, do not invoke the adapter. Preserve enough identifiers to reconcile partial records; discard the in-memory handle when safe. Do not delete immutable audit history to simulate rollback. A retry must first inspect existing records by stable run/step identity and must not create a second independent approval for the same logical call.

### Approval decision

- H004 approve/reject/revoke remains authoritative for approval state.
- Synchronize the H004 state into the authenticated recovery record with a versioned transition.
- Persist the corresponding H002 state transition only after reading the latest checkpoint and checking its expected version.
- If synchronization or checkpoint persistence fails, do not execute. Recovery must re-read H004 and recovery state and continue only if they agree on APPROVED and every binding remains valid.

### Execution

- Revalidate task/plan/step/request digests, ToolSpec fingerprint, policy version, approval record and expiry.
- Atomically claim the recovery record with compare-and-set from APPROVED to EXECUTION_CLAIMED.
- Persist the H002 RUNNING checkpoint before invoking the adapter. If this checkpoint write fails after the claim, transition to UNKNOWN (or retain the claim with an explicit reconciliation-required marker); never reset to APPROVED.
- Consume H004 approval through the existing single-use verifier immediately before adapter invocation.
- Invoke the adapter at most once from this runtime path.
- Persist the recovery outcome. Then persist H002 terminal/UNKNOWN checkpoint.
- If the adapter may have run and either outcome write fails, preserve EXECUTION_CLAIMED/UNKNOWN and require reconciliation. Never call the adapter again to "finish" persistence.

## 5. Crash-window matrix

| Crash or failure boundary | Durable evidence on restart | Required behavior |
|---|---|---|
| Before recovery record creation | No recovery record | No adapter call; caller may start a new logical run |
| Recovery record created, H004 approval absent | PREPARED record only | Do not execute; reconcile or expire/abort the orphan |
| H004 approval created, recovery binding absent | H004 pending record + PREPARED recovery record | Reconcile by exact request/decision binding; otherwise fail closed |
| Recovery approval binding saved, H002 checkpoint absent | Recovery + H004 approval records | Rebuild only a missing approval-wait checkpoint after identity validation; never execute |
| H004 approved, recovery still pending | H004 APPROVED + recovery APPROVAL_PENDING | Synchronize from authoritative H004 record; checkpoint remains non-executable until synchronized |
| Recovery APPROVED, H002 checkpoint stale | Recovery APPROVED + H004 APPROVED + stale checkpoint | CAS-update checkpoint; only then proceed to claim |
| Claim saved, H002 RUNNING write failed | EXECUTION_CLAIMED + stale checkpoint | Mark UNKNOWN/reconcile; never release claim |
| H004 approval consumed, adapter not yet entered | EXECUTION_CLAIMED + H004 CONSUMED | UNKNOWN/reconcile; no replay |
| Adapter entered, result not persisted | EXECUTION_CLAIMED + H004 CONSUMED | UNKNOWN/reconcile; no replay |
| Recovery outcome saved, H002 final checkpoint write failed | Recovery terminal outcome + stale RUNNING checkpoint | Reconcile checkpoint from recovery record; do not invoke adapter |
| Both outcome and checkpoint saved | Matching terminal records | Return stored result; no second invocation |
| Two runtimes race to claim | One CAS winner | Exactly one claim winner; loser must not invoke adapter |
| Approval revoked/expired/consumed before claim | H004 non-APPROVED | Fail closed; no adapter invocation |
| ToolSpec/policy/digest changed | Binding mismatch | Fail closed; require explicit new run, never reuse old approval |

## 6. Recovery algorithm

On restart, the runtime must not trust the in-memory H010-D2 pending map. It must:

1. Load the H002 checkpoint, authenticated recovery record, and H004 approval record independently.
2. Verify record authentication, versions, complete identity binding, request digest, ToolSpec fingerprint, policy version, approval_ref, and H004 request/decision binding.
3. Classify the tuple of states using a closed transition table; unknown or contradictory combinations fail closed.
4. For PREPARED/APPROVAL_PENDING, restore a prepared handle only after authorization; do not execute while approval is pending.
5. For APPROVED, require H004 APPROVED and recovery APPROVED; repair a stale H002 checkpoint with CAS before claim.
6. For EXECUTION_CLAIMED, never restore an executable handle. Mark UNKNOWN/reconcile.
7. For durable terminal recovery outcomes, repair H002 checkpoint from the authenticated recovery outcome without adapter invocation.
8. For UNKNOWN, require an explicit reconciliation workflow. Never retry the original side effect.
9. For RECONCILED, expose the recorded reconciliation result as terminal and never reopen the original approval.

## 7. Concurrency and idempotency

- Recovery-store CAS is the single execution-claim arbiter.
- H004 single-use consumption is a second independent guard, not a substitute for the recovery claim.
- A duplicate approval callback must read current durable state and return the stored state; it must not call the adapter again.
- A duplicate run/step preparation must locate and reconcile the existing logical record rather than create a second prepared call.
- SQLite locks and CAS provide local database concurrency only. No cross-host or distributed guarantee is claimed.
- Adapter idempotency keys remain adapter-specific hints; they do not prove exactly-once behavior.

## 8. Observability and audit

Emit bounded, low-cardinality events for each lifecycle transition. Event metadata may include run/step IDs, opaque record/approval references, state names, versions, reason codes, and digests. Never log raw arguments, credentials, secrets, full model prompts, or raw idempotency keys.

Audit review must be able to correlate H002 checkpoint versions, H004 approval events, and D3-B recovery events without asserting that separate event streams form one atomic ledger.

## 9. Acceptance tests required before enabling restart recovery

1. Failure after recovery record creation but before H004 approval creation.
2. Failure after H004 approval creation but before recovery approval binding.
3. Failure after recovery approval binding but before H002 checkpoint save.
4. H004 approval succeeds while recovery synchronization fails.
5. H004 approval succeeds while H002 checkpoint save fails.
6. Recovery claim succeeds while H002 RUNNING checkpoint save fails.
7. H004 approval consumption succeeds but adapter invocation is interrupted.
8. Adapter returns success but recovery outcome persistence fails.
9. Recovery outcome persists but H002 final checkpoint persistence fails.
10. Two independent runtime instances race to claim the same approved recovery record.
11. Duplicate approve callbacks and duplicate run requests do not cause a second adapter invocation.
12. Approval expires, is revoked, rejected, or already consumed before execution.
13. ToolSpec version/fingerprint, policy version, actor, scope, resource, arguments, or plan version changes.
14. Tampered or unauthenticated recovery records fail closed.
15. UNKNOWN and RECONCILED records cannot be reopened or replayed.
16. Restart reconstruction never reruns the permission evaluator.
17. All failure-injection tests assert adapter invocation count and durable states across all three stores.

## 10. Non-goals

- No distributed transaction, multi-host coordination, scheduler, daemon, automatic approval, automatic side-effect retry, or exactly-once external effects.
- No automatic reconciliation against external business systems without a separately authorized adapter contract.
- No encryption claim from HMAC authentication; host-managed key custody remains outside the database.
- No enabling restart recovery until the full acceptance matrix passes on the integrated runtime path.

## 11. Implementation sequence

- **D3-E1:** Add a narrow coordinator interface for H010-D2 prepare/approve/reject and H002 checkpoint synchronization. Keep it opt-in; legacy D2 behavior remains unchanged.
- **D3-E2:** Add restart recovery/read-only reconciliation for pending and terminal records. Do not enable adapter execution after restart yet.
- **D3-E3:** Add approved execution continuation only after claim, approval consumption, and failure-window tests pass.
- **D3-E4:** Add comprehensive failure injection and concurrency tests; document exact recovery guarantees and limitations.

Each implementation slice must be a separate Draft PR based on the preceding slice. No PR is to be merged as part of this work.
