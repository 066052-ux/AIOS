# H010-D3-E2: Restart-Time Read-Only Recovery and Reconciliation

## Status

Implementation contract for the E2 slice. E2 discovers and reconciles durable state after process restart. It MUST NOT invoke a tool adapter, restore an executable prepared capability, consume an approval, or claim a call for execution.

## 1. Scope

E1 connects the in-process H010-D2 flow to the D3-D recovery coordinator. E1 still depends on the process-local pending map. E2 introduces a read-only restart entry point that independently reads:

- H002 checkpoint state;
- H004 approval state;
- authenticated D3-B prepared-call recovery state.

The three stores are independent. E2 must not assume a cross-store transaction or infer a successful write from an exception boundary.

E2 may perform only narrowly defined durable state repairs that do not authorize execution:
- synchronize an H004 approval decision into an existing D3 recovery record when exact binding is proven;
- repair a stale H002 checkpoint from an authenticated D3 terminal outcome;
- mark an interrupted execution claim UNKNOWN, because a process restart cannot establish whether the adapter ran.

No adapter method may be reachable from the E2 API.

## 2. API contract

Introduce an explicit read-only recovery result, e.g. `RestartRecoveryResult`, containing:
- recovery record ID and observed record version/state;
- H002 checkpoint identity/version/state;
- H004 approval reference/status when present;
- reconciliation classification and stable reason code;
- whether a safe metadata/checkpoint repair was committed;
- whether explicit human/business reconciliation is required.

Introduce a coordinator entry point such as `inspect_and_reconcile(recovery_record_id, request_binding)`. Exact names may follow repository conventions, but the contract is mandatory.

The caller must provide the original typed request binding. E2 recomputes canonical digests and verifies task/run/plan/version/step/actor/scope/tool/version/action/resource, argument digest, ToolSpec fingerprint, policy version, permission-decision binding, approval reference, and H002 checkpoint identity. Never derive these from prose or model output.

E2 must use only read APIs and explicit state-transition/CAS methods for the limited repairs below. It must not call H003 `restore_prepared`, `invoke_prepared`, or any adapter.

## 3. Closed state-combination table

Any combination not listed below is UNKNOWN/CONFLICT and fails closed. Implement this as a closed classifier, not a permissive collection of conditionals.

| D3 recovery state | H004 approval state | H002 checkpoint state | E2 action |
|---|---|---|---|
| PREPARED, no approval_ref | missing | missing or pre-approval | Report ORPHAN_PREPARED; no execution; require expiry/abort policy outside E2 |
| PREPARED | missing | any | CONFLICT; preserve evidence; no execution |
| PREPARED | PENDING | missing | Verify exact binding, bind approval only if the durable record has a provably matching decision reference; otherwise CONFLICT |
| AWAITING_APPROVAL | PENDING | AWAITING_APPROVAL | WAITING; no write and no execution |
| AWAITING_APPROVAL | PENDING | missing | Repair only a missing approval-wait checkpoint after complete identity validation and CAS; no execution |
| AWAITING_APPROVAL | APPROVED | AWAITING_APPROVAL or READY | Synchronize authoritative H004 approval into D3 using versioned transition; remain non-executable in E2 |
| AWAITING_APPROVAL | REJECTED | AWAITING_APPROVAL | Synchronize rejection and cancel H002 checkpoint with CAS; no execution |
| APPROVED | APPROVED | AWAITING_APPROVAL or READY | APPROVED_WAITING_EXECUTION; may repair stale checkpoint metadata only; E2 does not claim or execute |
| APPROVED | PENDING | any | CONFLICT; never infer approval from D3 alone |
| APPROVED | REJECTED, EXPIRED, REVOKED, CONSUMED | any | CONFLICT/RECONCILE; no execution |
| EXECUTION_CLAIMED | CONSUMED or APPROVED or missing | any | Mark D3 UNKNOWN with CAS; repair H002 to UNKNOWN where safe; never replay |
| SUCCEEDED | CONSUMED or APPROVED (if adapter result proves terminal) | RUNNING or stale nonterminal | Repair H002 terminal checkpoint from authenticated D3 outcome; no adapter |
| FAILED | CONSUMED or APPROVED | RUNNING or stale nonterminal | Repair H002 failed checkpoint from authenticated D3 outcome; no adapter |
| UNKNOWN | any | any | RECONCILE_REQUIRED; no replay and no automatic state promotion |
| RECONCILED | any matching immutable approval history | stale or matching terminal | Repair/read H002 from recorded reconciliation outcome only; never reopen original approval |
| REJECTED, EXPIRED, REVOKED, ABORTED | matching terminal H004 state or no approval where valid | stale nonterminal | Repair H002 cancellation/terminal state only when exact evidence supports it |
| any state | missing approval_ref target | any | APPROVAL_MISSING; fail closed |
| any state | request/decision/actor/digest mismatch | any | BINDING_MISMATCH; fail closed |
| any unlisted combination | any | any | UNKNOWN_CONFLICT; fail closed |

Notes:
- H004 CONSUMED is expected only after a claim has been committed and the adapter invocation path may have started. It is not evidence of adapter success.
- H004 APPROVED with D3 AWAITING_APPROVAL is a recoverable synchronization lag, not execution authority.
- D3 APPROVED with H004 not APPROVED is never executable.
- An EXECUTION_CLAIMED record observed after restart is always non-replayable, even if H004 still appears APPROVED.
- A D3 terminal outcome is authoritative for checkpoint repair only after record authentication and complete binding verification.

## 4. Repair ordering and concurrency

1. Load checkpoint, approval, and recovery records independently.
2. Authenticate the recovery record before trusting any field.
3. Verify the full identity and digest binding across all available records.
4. Classify the tuple using the closed table.
5. Apply at most one safe repair at a time using the target store's expected version/CAS.
6. Re-read all affected records and return the observed post-repair state.
7. If a repair races or a store is unavailable, return a stable conflict/retry-later classification. Do not continue to a later repair based on stale reads.

A repair is idempotent: repeating E2 after a successful repair must return the same durable state without creating a second approval, consuming approval, or invoking a tool.

E2 must never change EXECUTION_CLAIMED back to APPROVED, never reopen terminal records, and never erase append-only audit history.

## 5. Security constraints

- Recovery record authentication must be verified before using its identity fields.
- H004 remains authoritative for approval status; D3 cannot manufacture an H004 approval.
- No permission evaluator rerun; the original decision is bound and checked, not recomputed.
- No model output or plan prose may supply recovery identity, approval status, arguments, or authorization.
- Do not log raw arguments, credentials, raw idempotency keys, or full prompts.
- Missing stores, malformed records, unknown enum values, mismatched versions, tampering, and ambiguous outcomes fail closed.
- No H003 prepared-handle restoration in E2. A future E3 execution path must independently restore a fresh capability after its own authorization and claim checks.

## 6. Required tests

1. Matching pending approval + AWAITING_APPROVAL checkpoint returns WAITING without mutation.
2. Missing checkpoint can be reconstructed only from matching authenticated pending records.
3. H004 APPROVED + D3 AWAITING_APPROVAL synchronizes D3, but does not execute.
4. D3 APPROVED + H004 PENDING/REJECTED/EXPIRED/REVOKED/CONSUMED fails closed.
5. D3 terminal success repairs stale H002 checkpoint without adapter invocation.
6. D3 terminal failure repairs stale H002 checkpoint without adapter invocation.
7. EXECUTION_CLAIMED after restart becomes UNKNOWN and cannot be reopened.
8. UNKNOWN remains non-replayable.
9. RECONCILED remains terminal and does not reopen the original approval.
10. Missing H004 record, missing recovery record, or unavailable checkpoint store yields a stable non-executable result.
11. Tampered recovery record and wrong authentication key fail closed.
12. Mismatch in every identity/digest dimension fails closed.
13. Concurrent E2 attempts use CAS and converge without duplicate transitions.
14. Repeated E2 calls are idempotent.
15. A spy ToolGateway proves restore_prepared/invoke_prepared/discard_prepared are never called.
16. A spy adapter proves adapter invocation count remains zero for all E2 paths.
17. No permission evaluator is invoked during restart inspection.
18. Failure injection at each store read/write boundary preserves a non-executable state.

## 7. Non-goals

- No approved execution continuation; that belongs to E3.
- No scheduler, daemon, distributed transaction, cross-host coordination, automatic approval, automatic side-effect retry, or exactly-once external effects.
- No automatic external business-system reconciliation.
- No encryption claim from HMAC authentication.

## 8. Exit criteria

E2 is complete only when the read-only API, closed state classifier, safe CAS repairs, identity/authentication checks, and all required no-adapter/no-approval-consumption tests are implemented and CI passes on the E2 head commit.
