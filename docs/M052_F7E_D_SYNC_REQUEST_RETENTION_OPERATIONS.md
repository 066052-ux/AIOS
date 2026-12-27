# M052 F7E-D — Sync Request Retention Operations Contract

Status: design contract; host-side operational behavior is not implemented by this document.

## 1. Scope

This contract defines how an operator should configure, invoke, observe and recover explicit cleanup for `processed_sync_requests`.

The current `SQLiteSnapshotWitnessSyncRequestStore.delete_processed_before(received_before, batch_size=500)` is an explicit bounded primitive. It is not a scheduler, retention-policy engine, distributed lock service or cross-host coordination mechanism. No cleanup runs automatically.

Cleanup deletes the complete cached request row, including the original message ID, signed-content digest and exact response envelope. Consequently, replay and equivocation history is guaranteed only while that row is retained.

## 2. Retention horizon

The host MUST choose and document a retention horizon before enabling cleanup.

Let:

- `A`: maximum accepted message age (`max_age_seconds`).
- `F`: maximum accepted future skew (`max_future_skew_seconds`).
- `C`: maximum bounded receiver-clock error assumed by the deployment.
- `R`: operational retry/recovery period during which the exact cached response must remain available.
- `M`: additional safety margin for scheduling delay, queueing and operational uncertainty.

A conservative minimum is:

`H = max(A + F + C + M, R + M)`

The reason for including `F` is that a request may be accepted with an `issued_at` as far ahead as the configured future-skew allowance. Its freshness window can therefore extend beyond its first receive time by approximately `F + A`, before clock error and margin are considered.

This formula is valid only when receiver clock error is bounded and the host supplies a trustworthy, appropriately synchronized `now`. If clock rollback or clock error is unbounded, no finite retention period can guarantee replay-history preservation. The reference implementation does not provide a trusted time source.

The host MUST NOT select a horizon shorter than the computed minimum. If business retries require exact response replay for longer, `R` governs. A deployment may choose a longer horizon.

## 3. Cutoff semantics

The cleanup cutoff is an absolute UTC timestamp supplied by the host.

- A row is eligible only when `received_at_us < cutoff_us`.
- A row exactly equal to the cutoff is retained.
- The cutoff should be computed from the host's policy horizon, not from `issued_at`.
- The host MUST validate configuration and timezone conversion before calling cleanup.
- UTC timestamps must be normalized consistently; local wall-clock strings must not be passed as if they were UTC.

The cleanup method removes at most `batch_size` rows per transaction. The host may invoke it repeatedly to drain an eligible backlog. Each invocation is an independent transaction; a multi-batch drain is not one all-or-nothing transaction.

## 4. Scheduling and concurrency

Scheduling belongs to the embedding host, not this SQLite store.

Recommended host behavior:

1. Run cleanup from one designated maintenance worker per database file.
2. Use a configurable low-frequency cadence; choose cadence based on request volume and retention policy.
3. Compute one fixed cutoff for a drain cycle so the target does not move while batches are being processed.
4. Invoke bounded batches and optionally pause between batches to limit write-lock pressure.
5. Stop the cycle when a batch deletes fewer than `batch_size` rows, the time budget is exhausted, or an error occurs.
6. Record the outcome before the next scheduled attempt.

SQLite `BEGIN IMMEDIATE` serializes writers for the shared database file. This is local SQLite locking, not a distributed lease. Multiple workers may block one another; the library does not elect a leader or coordinate independent hosts. Do not place the same SQLite database on a network filesystem and assume cross-host correctness without a separately validated storage contract.

A host may retry transient lock/busy failures with bounded backoff and jitter. It MUST NOT retry malformed timestamp or schema errors indefinitely as if they were transient.

## 5. Observability contract

The host SHOULD emit the following low-cardinality metrics:

| Metric | Meaning |
|---|---|
| `sync_request_cleanup_runs_total` | Cleanup attempts, labeled only by bounded result class |
| `sync_request_cleanup_deleted_rows_total` | Number of rows deleted |
| `sync_request_cleanup_backfilled_rows_total` | Legacy NULL timestamp rows repaired, if measured by the host/store instrumentation |
| `sync_request_cleanup_duration_seconds` | Duration per invocation or drain cycle |
| `sync_request_cleanup_errors_total` | Failed attempts by bounded error class |
| `sync_request_cleanup_backlog_rows` | Estimated rows older than the selected cutoff |
| `sync_request_cleanup_null_timestamp_rows` | Rows awaiting legacy timestamp backfill |

Metric labels MUST NOT include message IDs, sender IDs, cluster IDs, scope IDs, signed payloads, response JSON, file paths or other unbounded/sensitive values.

Structured logs SHOULD include: run identifier, database deployment alias (not a raw path), cutoff, batch size, deleted count, elapsed time, result class and exception class. Do not log request bodies, signatures, keys, response envelopes or full message identifiers.

The current cleanup API returns the deleted count only. It does not currently emit these metrics, retain a cleanup audit table or estimate backlog automatically. Those capabilities require host instrumentation or a later separately reviewed implementation.

## 6. Failure and recovery

- **Transient lock/busy failure:** record the failure, wait with bounded backoff, then retry the same fixed cutoff.
- **Process termination before commit:** SQLite rolls back the in-flight batch; rerun the same cutoff. Previously committed batches remain committed.
- **Malformed legacy timestamp:** the current batch rolls back. Do not silently skip the row or advance a watermark past it. Alert an operator, inspect the affected record using restricted tooling, correct or quarantine it under an explicit data-repair procedure, then retry.
- **Disk full, I/O or database corruption:** stop cleanup and escalate to database recovery. Do not delete or recreate the database as an automatic fallback.
- **Large backlog:** drain with bounded batches and pauses; monitor writer contention and request latency. Do not increase batch size blindly.
- **Unexpected NULL timestamps:** repeated cleanup backfills at most one batch of legacy rows per invocation. Track the remaining NULL count and continue until zero.

A cleanup run is successful only when its transaction commits. A host MUST NOT report a batch as deleted before the method returns successfully.

## 7. Safety and lifecycle requirements

Before enabling a production schedule, the operator must:

- document `A`, `F`, `C`, `R`, `M` and the resulting `H`;
- verify the actual request-validation settings match the policy inputs;
- confirm the receiver clock synchronization and maximum error assumption;
- verify backup and restore procedures for the SQLite database;
- test cleanup against a copy of production-shaped data;
- verify alerting for repeated failures, backlog growth and NULL timestamp accumulation;
- document that deleting a row ends the idempotency and equivocation-history guarantee for that message ID.

Do not treat this local SQLite mechanism as cross-host replay protection, distributed consensus or a multi-region durability service.

## 8. Explicit non-goals

This contract does not add:

- an automatic background scheduler or cron job;
- a retention configuration API or persisted policy;
- cleanup audit tables or metrics exporters;
- distributed locks, leases or leader election;
- cross-host atomicity or shared replay state;
- automatic malformed-row repair or deletion;
- automatic database backup, compaction or vacuum.

These require separate implementation proposals, tests and deployment-specific review.
