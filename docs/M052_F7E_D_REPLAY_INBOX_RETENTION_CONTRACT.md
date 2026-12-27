# M052 F7E-D — Replay Inbox and Pending Request Retention Contract

Status: design and acceptance contract for a future host-side maintenance implementation. This document does not claim that replay-inbox cleanup, pending-request cleanup, scheduling, metrics, or audit persistence currently exist.

## 1. Scope and current storage boundaries

The sync runtime uses three distinct durable stores/lifecycles:

1. `processed_sync_requests`: inbound request deduplication plus the exact cached signed response. Its explicit bounded cleanup API is `delete_processed_before`.
2. `received_sync_messages`: inbound response/request replay inbox with `processing`, `accepted`, and `rejected` states. This table currently has no retention cleanup API.
3. `pending_sync_requests`: outbound request correlation records. A pending row is removed when its response is completed; expired rows currently have no cleanup API.

These tables are not interchangeable. In particular, deleting a replay-inbox row removes the local evidence that a signed message was already processed, while deleting a pending row removes the correlation record needed to validate a response.

## 2. Replay inbox retention

Let:

- `A`: maximum accepted message age.
- `F`: maximum accepted future skew.
- `C`: bounded receiver clock error.
- `R`: maximum retry/recovery period.
- `M`: explicit safety margin.
- `H = max(A + F + C + M, R + M)`.

The host must retain terminal replay-inbox rows for at least `H` measured from local `received_at`, not sender-controlled `issued_at`. The host must use the actual validation settings and a bounded clock-error assumption. If those assumptions are absent or unbounded, no finite retention period can be claimed to preserve replay protection.

The current replay-store API defaults to `max_age_seconds=300` and `max_future_skew_seconds=30`; callers may override these values. These are message-freshness validation defaults, not a complete production retention policy. With defaults, the base freshness window contributes at least 330 seconds before adding bounded receiver clock error, retry/recovery period, and safety margin. Operators must derive `H` from the effective per-deployment settings rather than treating 330 seconds as a universal safe retention period.

### State-specific deletion rules

| Inbox status | Automatic deletion eligibility | Required behavior |
|---|---|---|
| `accepted` | Only when `received_at < cutoff` and cutoff enforces at least `H` | Deletion explicitly ends local replay/idempotency memory for that message ID |
| `rejected` | Only when `received_at < cutoff` and cutoff enforces at least `H` | Preserve rejection memory through the same replay horizon |
| `processing` | Never eligible for ordinary retention cleanup | Preserve crash-recovery state; alert and require explicit recovery or operator-authorized resolution |

A `processing` row may represent a crash between inbox reservation and ledger completion. It must not be treated as stale merely because its timestamp is old. Recovery must first determine whether the corresponding ledger operation committed; the existing ledger idempotency path is part of that recovery. Any manual terminalization must be separately authorized and auditable.

Cleanup must be explicit, bounded by a positive batch size, transactionally consistent for each batch, and repeatable. A batch must not delete more than its configured limit. The cutoff must be fixed across a drain cycle. No cleanup runs by default.

## 3. Pending outbound request retention

The pending request table stores the correlation tuple needed to validate a response: peer, cluster, scope, expiry, and requested ledger head.

A response may be accepted at the exact expiry instant because current validation rejects only when receiver time is strictly greater than `expires_at`. Therefore, an expired-pending cleanup predicate must preserve the equality boundary.

Define `G` as an explicit post-expiry operational grace period, at least as long as the host's supported retry/recovery window plus safety margin. A pending row is eligible for deletion only when all conditions hold:

1. `expires_at < cleanup_now - G` (strict inequality).
2. No `received_sync_messages` row with status `processing` references its `request_id`.
3. The host has no active recovery operation for that request.
4. The batch limit and transaction boundary are respected.

An accepted response removes its pending request in the same replay-store completion transaction. A processing response must keep its pending correlation row until recovery reaches a terminal state. Expired pending rows not meeting all deletion conditions remain stored and contribute to a visible backlog.

The host must not silently delete a pending request merely because its expiry timestamp has passed.

## 4. Cross-table consistency and ordering

- Inbox cleanup and pending cleanup must not create a state in which a recoverable `processing` response has lost its pending correlation.
- If both lifecycles share one SQLite database, the host should perform related state checks and deletes in one `BEGIN IMMEDIATE` transaction per bounded batch.
- If the tables live in different database files, the host cannot claim cross-file atomicity. It must use an explicit recoverable workflow and preserve the processing row until reconciliation is complete.
- Cleanup is local to the database deployment. SQLite writer serialization is not distributed leader election or cross-host coordination.
- No network filesystem or multi-host guarantee is implied.

## 5. Observability and privacy

Required host-level counters/gauges for a future implementation:

- inbox terminal rows deleted;
- pending rows deleted;
- processing inbox backlog;
- expired pending backlog;
- cleanup duration, result class and errors;
- cleanup batch count and rows per batch.

Metrics and ordinary logs must not include message IDs, request IDs, sender IDs, cluster IDs, scope IDs, signed payloads, signatures, or response JSON. Labels must be bounded enums rather than per-record identifiers.

## 6. Failure and recovery behavior

| Condition | Required behavior |
|---|---|
| Process crash before batch commit | Current batch rolls back; retry is safe |
| Earlier batches committed, later batch fails | Earlier commits remain; report the failed batch |
| Processing row exceeds recovery SLO | Alert; do not auto-delete |
| Pending row is expired but referenced by processing inbox row | Preserve pending row |
| Malformed timestamp or inconsistent state | Roll back current batch; surface operator-visible error |
| Disk full, I/O error or database corruption | Stop cleanup; do not recreate or delete the database automatically |
| Busy/locked SQLite error | Bounded retry with backoff; stop at retry budget |
| Backup restore | Verify inbox, pending correlations, and replay-history horizon before resuming traffic |

## 7. Acceptance matrix

| ID | Scenario | Expected result |
|---|---|---|
| INB-01 | Accepted row is newer than cutoff | Retained |
| INB-02 | Accepted row equals cutoff | Retained |
| INB-03 | Terminal row is older than cutoff but horizon is not satisfied | Retained |
| INB-04 | Terminal row is older than policy-safe cutoff | Eligible for bounded deletion |
| INB-05 | Rejected row is within replay horizon | Retained |
| INB-06 | Processing row is older than recovery SLO | Alerted and retained |
| INB-07 | Processing row references pending request | Pending row retained |
| INB-08 | Batch contains more terminal rows than limit | No more than limit deleted |
| PND-01 | Pending expiry equals `cleanup_now - G` | Retained |
| PND-02 | Pending expiry is strictly earlier than `cleanup_now - G` | Eligible if no processing reference |
| PND-03 | Expired pending row is referenced by processing inbox row | Retained |
| PND-04 | Completed response removes pending correlation | No pending row remains |
| PND-05 | Pending cleanup crashes before commit | Current batch rolls back |
| XDB-01 | Stores use separate database files | No cross-file atomicity claim |
| OBS-01 | Cleanup deletes terminal rows | Counters increase only after commit |
| OBS-02 | Processing backlog persists | Backlog metric and alert expose it |
| SEC-01 | Metrics/logs contain record identifiers or payload | Validation fails |

## 8. Explicit non-goals

This contract does not implement automatic scheduling, persisted policy configuration, metrics exporters, audit tables, distributed locks, cross-host coordination, automatic processing-row recovery, malformed-row repair, backup automation, or database vacuuming. Each requires a separate implementation and evidence-backed pull request.
