# H010-D3-E3: Approved Restart Execution Design

## Status

Design-only proposal. This document does not enable restart execution and does not change H010-D3-E2's read-only contract.

## Objective

Define a narrowly scoped, approval-gated continuation path for a tool call that was prepared before process restart and is still provably safe to execute after restart. E3 must restore a fresh in-process H003 prepared capability from authenticated D3 metadata; it must never persist or revive an old in-memory capability.

## Preconditions

Execution is eligible only when all checks pass:

1. The host authenticates the caller and binds the original actor, tenant/scope, task, run, plan, step, resource, action, tool version, and policy version.
2. The authenticated D3 recovery record is in an explicitly recoverable pre-claim state and its argument, idempotency-key, and ToolSpec digests match the caller's re-submitted request and trusted current tool definition.
3. H002 checkpoint identity and state match the recorded task/plan/step and indicate that this exact step is awaiting approved execution; missing or contradictory checkpoints fail closed.
4. H004 approval exists, is APPROVED (not pending, rejected, revoked, expired, or consumed), and its complete request digest and requester/approver binding match the recovery record.
5. The current host policy independently authorizes restart continuation. Approval alone is not a capability and does not override current policy.
6. The approval and recovery records are re-read immediately before claim; all state-version checks use CAS.

No caller-supplied field may override trusted actor identity, tool registration, ToolSpec fingerprint, policy version, or approval binding.

## Proposed execution protocol

1. **Inspect**: read D3, H004, and H002 independently; validate all identities, digests, versions, lifecycle states, and policy.
2. **Restore**: ask H003 to reconstruct a fresh, process-local prepared handle from the original request and authenticated permission decision. Do not rerun the permission evaluator or broaden the original decision. H003 must reject changed registration, schema, arguments, scope, or decision bindings.
3. **Revalidate**: re-read H004 and D3; require unchanged approved state/version and unchanged bindings.
4. **Claim**: atomically CAS the D3 record from APPROVED to EXECUTION_CLAIMED. A competing worker must lose the claim and discard its fresh handle. No execution before durable claim.
5. **Consume approval**: consume the matching H004 single-use approval through the existing verifier contract. If consumption outcome is uncertain, do not call the adapter; classify UNKNOWN/reconcile.
6. **Execute once in this process**: invoke the restored H003 handle. Do not automatically retry adapter calls.
7. **Persist outcome**: map definitive adapter outcomes to D3 terminal states and repair H002 state through versioned CAS. Persisted output/usage references must be sourced from actual execution results only.
8. **Reconcile failures**: any crash or uncertain outcome after claim is UNKNOWN. E3 must never restore and replay an EXECUTION_CLAIMED record. Human/business reconciliation is required before any further action.

## Crash and failure semantics

| Failure window | Required behavior |
|---|---|
| Before fresh H003 restore | Leave approved record eligible; no adapter call |
| Restore fails | No adapter call; fail closed; preserve auditable reason |
| Competing claim wins | Losing worker discards its handle; no adapter call |
| D3 claim persisted, before H004 consume | On restart, UNKNOWN; do not replay |
| H004 consume uncertain | UNKNOWN; do not call adapter |
| H004 consumed, before adapter call | UNKNOWN; do not replay automatically |
| Adapter returns UNKNOWN/PARTIAL or transport breaks | UNKNOWN; no automatic retry |
| Adapter definitive result, persistence fails | Preserve claim/uncertainty; reconcile without adapter replay |
| H002 checkpoint repair fails after D3 terminal state | Keep D3 terminal; later state-only reconciliation repairs H002 |

The protocol intentionally favors safety over automatic completion. It does not provide exactly-once external effects. A durable claim prevents competing local executions but cannot prove whether a remote side effect occurred when a process or network fails.

## Required implementation boundaries

- H003 owns fresh prepared-capability restoration and single-use invocation.
- H004 owns approval lifecycle and single-use consumption.
- D3-B recovery storage owns authenticated lifecycle metadata and CAS claim.
- H002 owns run/step checkpoint state and state-only repair.
- E3 coordinates these components but does not duplicate their policy, approval, or tool-validation logic.
- Cross-store writes are not atomic. Every intermediate state must be explicit, auditable, and reconcilable.
- Raw credentials and raw idempotency keys must not be written to recovery metadata. HMAC authenticates metadata but does not encrypt it.

## Required tests before enabling E3

- Approved restart succeeds only after full binding validation and fresh H003 restore.
- Pending/rejected/revoked/expired/consumed approval never reaches adapter.
- Changed actor, scope, request, args digest, idempotency digest, tool version, ToolSpec, policy, or checkpoint fails closed.
- Two independent workers race to claim; exactly one D3 CAS claim succeeds and the loser never invokes.
- Crash/fault injection at every boundary: restore, revalidation, claim, approval consume, adapter invocation, D3 terminal persistence, H002 repair.
- Claim/consume/adapter uncertainty never triggers automatic replay.
- Restored handle is process-local, single-use, discarded on every pre-execution failure, and never serialized.
- No claim of exactly-once external effects or cross-store atomicity.

## Explicit non-goals

No scheduler, daemon, background worker, distributed lock service, cross-host coordination, automatic approval, provider fallback, automatic side-effect retry, or exactly-once external side effects.

## Acceptance gate

E3 implementation must be a separate Draft PR based on this design. Do not begin implementation until the H003 restore and H004 consume contracts are re-read from the actual source, the failure matrix is converted into tests, and the host identity/policy inputs are explicit. E2 remains read-only throughout.
