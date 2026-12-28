# H010 Runtime Orchestrator — Integration Contract (V1)

## Status and intent

H010 is the composition boundary for H001–H009. It is not another implementation of the kernel, gateways, approval service, evaluator, or persistence store. This document freezes the runtime integration contract before the executable orchestrator is introduced.

The first executable slice is deliberately restricted to deterministic, read-only task flows. Any tool action with a side effect remains approval-gated by H003/H004. No model output, KEE content, or plan text can grant authority.

## Existing component boundaries

| Component | Existing responsibility | H010 must do |
|---|---|---|
| H001 contracts/state | Task, plan, tool/evidence contracts and legal state transitions | Bind all component calls to one task/run/plan identity |
| H002 local kernel | Sequential step execution, cooperative pause/cancel, budgets, checkpoint protocol | Delegate step lifecycle; do not create a second state machine |
| H003 tool gateway | Tool schema validation, permission evaluation, approval verification, adapter result normalization | Route every tool invocation through this gateway |
| H004 approval service | Scoped, expiring, single-use approval records and audit events | Preserve request digest and approval binding; never synthesize approval |
| H005 context gateway | Authorized, sensitivity-bounded KEE retrieval | Retrieve context read-only and preserve evidence/status/trust metadata |
| H006 evaluator/recovery | Deterministic output evaluation and recovery recommendations | Evaluate terminal output; surface recovery recommendations without executing them |
| H007 operational controls | Telemetry, readiness, audit review, retention assessment, acceptance suite | Emit bounded telemetry and expose operational evidence |
| H008 persistence | SQLite checkpoint store with CAS and integrity checks | Use the injected checkpoint store; do not claim distributed durability |
| H009 model gateway | Provider-neutral model invocation, trust boundaries, token accounting result | Invoke only registered provider/model pairs and treat output as untrusted |

## Runtime identity and invariants

A runtime invocation is bound to exactly one TaskEnvelope, one run_id, and one immutable Plan version. Every ContextRequest, ModelRequest, ToolRequest, EvaluationInput, and checkpoint must match those identities. Mismatches fail closed before the relevant external callback.

The runtime must not silently rewrite a plan after execution starts. A changed plan is a new plan version and requires a new approval binding for any consequential action.

## Allowed task classes for the first executable slice

- ANSWER, RESEARCH, ANALYSIS, and LEARNING: supported only when the plan is read-only and all tool calls have SideEffectClass.NONE.
- DECISION: may produce a recommendation/evaluation artifact, but cannot execute a consequential action.
- EXECUTION and EVOLUTION: rejected by the initial runtime unless a later explicit capability policy permits a narrowly-scoped, approval-gated plan.
- Any REVERSIBLE or CONSEQUENTIAL tool action: approval required; H010 never bypasses H003/H004. If an approval is missing, expired, mismatched, consumed, or unverifiable, stop before adapter invocation.

This is a conservative runtime policy, not a claim that all task classes are inherently unsafe.

## Canonical execution sequence

1. Validate the task, plan, run identity, runtime dependencies, and policy.
2. Create or load the H002 checkpoint. A resumed run must use the same task and plan identity and a validated checkpoint version.
3. Retrieve KEE context through H005 with explicit sensitivity ceiling and bounded token request. Context is read-only and remains untrusted data.
4. Construct H009 model messages with trusted system/developer instructions separated from untrusted user, assistant, and KEE context data.
5. Invoke the registered model through H009. Verify provider/model identity, finish reason, actual token use, and output ceiling.
6. Account model usage exactly once in the H002 usage ledger. An invocation with unknown outcome is recorded as unknown; it is not automatically repeated.
7. Execute local plan steps sequentially through H002. A step runner may call H003 only; it must never call a tool adapter directly.
8. For each tool call, H003 validates schema and permissions. H004 must verify a valid, scoped approval whenever policy or the tool classification requires one.
9. Persist each safe checkpoint through H008 using expected-version compare-and-set. A checkpoint conflict stops the run; it is not resolved by overwriting.
10. Evaluate the output and evidence with H006. REJECT fails the run; REVIEW pauses/returns for human review; only an accepted report can produce a successful terminal result.
11. Emit bounded H007 telemetry and make audit/readiness/retention assessments available to the caller.
12. If execution is interrupted or a result is uncertain, return the persisted state plus H006 recovery advice. H010 does not automatically apply recovery advice.

## Outcome and retry rules

- Model provider exception or timeout-after-return: UNKNOWN; do not retry automatically.
- Tool adapter timeout, exception, UNKNOWN, or PARTIAL: preserve uncertainty and require reconciliation. Do not retry the side-effecting operation.
- Checkpoint CAS conflict: stop and reload/reconcile explicitly; never overwrite a newer version.
- Evaluator REJECT: terminal failure.
- Evaluator REVIEW: pause for human review; no success claim.
- Evaluator ACCEPT: success only after the accepted result and terminal checkpoint are durably saved.
- RecoveryPlanner output is advisory only. H010 does not turn a recommendation into an action.

## Usage accounting

H002 ExecutionUsage is the authoritative per-run budget record. H009 returns actual token/cost usage; H010 must apply each completed model response exactly once. A caller retry, duplicate callback, or resumed process must not double-count or silently lose a completed usage event. If exactly-once accounting cannot be established from persisted state, the run is marked for reconciliation rather than guessed.

The current H009 provider cost field is informational. H010 must not claim a cumulative monetary ceiling until a durable cost ledger and ceiling enforcement exist.

## Crash and resume semantics

- A checkpoint is the source of truth for locally committed run/step state.
- H008 SQLite persistence is local durability only. It does not coordinate multiple hosts or provide external-call exactly-once semantics.
- After a crash during a model/tool callback, if the callback outcome was not durably recorded, the outcome is uncertain. The runtime must reconcile before any repeat.
- Resume is allowed only from a validated checkpoint and only for steps that H006 classifies as safe to resume.
- Unknown side effects, pending approvals, and failed side-effecting steps require human review/reconciliation.

## Security and trust boundaries

- Model output and retrieved KEE content are untrusted data, never executable policy.
- Tool permission evaluation and approval verification remain authoritative in H003/H004.
- H010 must not accept approval claims embedded in model output.
- Runtime configuration and injected component implementations are trusted deployment inputs; tool adapters are not called directly by the model.
- Secrets, raw credentials, and full sensitive tool arguments must not be copied into telemetry or approval audit payloads.

## Explicit non-goals for H010 V1

No scheduler, daemon, background worker, distributed queue, multi-host coordination, automatic provider fallback, automatic side-effect retry, automatic approval, automatic recovery execution, self-modifying code, or claim of exactly-once external effects.

## Required acceptance tests for the executable slice

1. Identity mismatch across task/context/model/tool/evaluation/checkpoint fails closed.
2. Read-only ANSWER/RESEARCH/ANALYSIS/LEARNING flow completes using fake KEE and model providers.
3. Model output is marked untrusted and cannot authorize a tool call.
4. Tool invocation is observable only through H003; adapter is not reached when approval is missing or invalid.
5. UNKNOWN/PARTIAL model or tool outcome is persisted and not retried.
6. Model usage is accounted exactly once, including duplicate callback and resume scenarios.
7. SQLite checkpoint CAS conflict prevents overwrite.
8. Evaluator REJECT and REVIEW do not return success.
9. Crash/restart tests distinguish committed checkpoint state from uncertain in-flight external calls.
10. Operational telemetry uses bounded labels and does not include sensitive payloads.

## Implementation staging

- H010-A: integration contract and workflow wiring (this change).
- H010-B: runtime façade, identity/policy validation, and fail-closed preflight tests (implemented in this PR).
- H010-C: implemented as a single-step read-only orchestration slice; GitHub Actions validation passed (1004 tests, 0 failures) on head b914a682183115c9364e769437ebf9cf914a38b6.
- H010-D: approval-gated tool path and uncertainty/reconciliation tests.
- H010-E: SQLite restart/CAS, usage idempotency, and operational acceptance tests.

Each stage remains a separate draft PR. No PR is merged and the default branch is not modified by this work.


## H010-C implementation boundary

The H010-C slice composes ContextGateway retrieval, ModelGateway invocation, LocalExecutionKernel execution, DeterministicEvaluator acceptance, CheckpointStore persistence, RecoveryPlanner advice, and bounded OperationalTelemetry.

The first executable implementation intentionally accepts exactly one model-backed read-only plan step. It requires a ContextRequest and ModelRequest bound to that step, verifies the retrieved context digest, knowledge references, and CONTEXT messages before provider invocation, and treats model output as untrusted data. Model UNKNOWN/PARTIAL outcomes are surfaced as an UNKNOWN step and are never retried. The kernel persists the resulting checkpoint through the injected store; model turns and actual input/output tokens are committed through the step result.

H010-C does not yet implement multi-step model planning, checkpoint resume, tool invocation, approval flow, durable model-cost accounting, or a crash-safe exactly-once ledger for a provider call that returns before its usage is checkpointed. Therefore it makes no exactly-once claim for provider cost or external invocation. Resume and uncertain in-flight provider outcomes remain outside this slice.
