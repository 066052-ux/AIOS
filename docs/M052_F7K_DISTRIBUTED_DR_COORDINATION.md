# M052 F7K — Distributed Disaster-Recovery Coordination

## Scope

F7K adds a fail-closed coordinator for a single explicitly scoped failover
decision across a source and target region. It is layered after F7J evidence
verification. It does not discover arbitrary regions, change membership, or
replace a production orchestration platform.

## Modes

- `simulation`: validates evidence and records a simulated drill. It never
  invokes the failover executor and returns `execution_performed=false`.
- `execute`: requires an injected approval verifier, at least two distinct
  approvers other than the operator, a state-digest recheck, and an injected
  failover executor. It returns completed only after independently reading
  the post-state and matching the executor receipt.

## Safety gates

1. Drill ID and tenant/stream scope are unique.
2. A transactional active-stream claim prevents concurrent failovers for the
   same tenant/stream in this local ledger.
3. Region evidence must exactly cover source and target and pass provider
   authentication plus trusted-time freshness checks (`observed_at_epoch`,
   `expires_at_epoch`, maximum age, and bounded clock skew). Source must be
   confirmed unavailable; target must be healthy.
4. Target writer ownership must explicitly identify only the source as the
   current writer. Any split-brain or ambiguous ownership is rejected.
5. Target replicas must be unique, match the approved state digest, and meet
   the configured quorum. Every submitted replica is verified; one invalid
   submitted replica fails closed.
6. Actual execution requires two or more distinct non-operator approvals.
7. Actual execution obtains a monotonic fencing token from an injected
   authority and verifies it both before and immediately before executor call.
8. Execute mode declares the exact inventory of write-capable targets. The
   executor must return one scope-bound receipt per target, with no missing,
   duplicate, or unexpected writer IDs. Each receipt binds tenant, stream,
   drill, target region, and fencing token.
9. An injected receipt verifier must authenticate the complete receipt set
   (for example, signatures against independently managed writer identities).
   Missing, mismatched, or unauthenticated receipts leave the drill `unknown`
   and retain the active stream claim.
10. The current state is re-read immediately before execution.
11. Executor calls receive a stable drill-scoped idempotency key.
12. Executor exceptions, malformed receipts, state-reader outages, and
   post-state mismatches do not trigger automatic retries.
13. RTO/RPO are measured from the executor receipt and compared independently
    with configured targets.


### Writer receipt verifier contract

The required_writer_targets inventory must be resolved from an authoritative,
versioned control-plane inventory; it must not be accepted as an ad hoc list
from the failover operator. The injected verifier must authenticate each
writer identity and signature, bind the receipt to tenant/stream/drill/region/
fencing token, enforce issuance and expiry policy, reject replayed receipt
nonces, and apply key rotation/revocation policy. It must also confirm that
the inventory version is current for the failover operation.

The coordinator's structural checks and a verifier callback returning True
do not independently establish those properties. The reference
implementation deliberately leaves signature formats, key custody, inventory
authority, revocation distribution, and replay storage to the deployment
adapter. If any of these checks cannot be completed, the operation remains
unknown and its active stream claim is retained.

## Persistence and audit

`SQLiteDrillLedger` is a reference implementation. It uses SQLite
`BEGIN IMMEDIATE` transactions, unique drill IDs, a unique active stream
claim, compare-and-set status transitions, and a SHA-256 hash-chained audit
table with update/delete triggers. Completed and simulated drills release
the active stream claim. Unknown outcomes remain claimed to prevent a second
failover from racing an unresolved operation.

The audit hash chain detects accidental tampering and broken linkage; it is
not WORM storage and does not protect against a privileged database operator.
SQLite is not a distributed consensus or multi-region coordination service.
Production must replace it with a linearizable durable ledger, independently
administered append-only/WORM audit, replicated fencing tokens, and tested
disaster-recovery procedures.

## Failure handling

- Validation rejection before execution: `failed`, claim released.
- Pre-execution state drift or post-execution state mismatch: `quarantined`.
- Provider outage or ambiguous executor outcome: `unknown`, claim retained.
- Unknown outcomes require external operator reconciliation; no automatic
  retry, compensation, or failback is implemented.
- This version does not implement a reconciliation transition or automatic
  failback. Manual intervention must occur through a separately audited
  operational process.

## Production boundary

The coordinator now invokes the freshness validator for both region
observations and requires an injected fencing-token issuer/verifier for
execution. Simulation validates freshness but does not allocate a token or
invoke the executor. The executor receives the token and returns a receipt for every configured
write-capable target. An injected verifier must authenticate those receipts
and the exact target inventory before the coordinator accepts completion.
The verifier and writer identities remain deployment trust contracts; the
reference implementation does not itself provision writer keys or guarantee
that every production write path is fenced.

This is a deterministic software coordination layer with injected provider
contracts. Callback success is a trust-provider assertion, not proof of
provider independence. No production IAM/RBAC, KMS/HSM, signed approval
authority, distributed consensus, cross-region fencing, WORM audit, or real
failover executor is deployed. CI does not constitute production security
certification.
