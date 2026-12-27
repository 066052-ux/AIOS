# M052 F7E-D Retention Maintenance Runtime

## Scope

The host explicitly invokes `run_retention_maintenance` with a deployment-owned
`RetentionPolicy`, replay store, request store and one timezone-aware UTC
timestamp. The runtime calculates cutoffs once and reuses them for every batch.

## Execution contract

- Operations: terminal replay inbox, expired pending requests, processed inbound requests.
- Each store API call is one bounded transaction; `batch_size` limits deleted rows.
- `max_batches_per_operation` bounds work per invocation. A reached cap returns
  `completed_with_backlog`; the host can schedule a later invocation.
- A zero-row batch ends that operation.
- Optional pause occurs between non-empty batches.
- Only SQLite `OperationalError` messages indicating locked/busy are retried,
  with bounded exponential backoff and jitter. Permanent errors propagate.
- A later failure does not roll back earlier committed batches. Reruns are safe.
- The fixed policy cutoffs do not drift as batches run.

## Ownership and limits

This is a synchronous host-invoked runner, not a daemon, timer, cron service,
persistent scheduler or leader-election system. The host must ensure only its
intended maintenance worker runs concurrently; overlapping invocations are not
serialized by this runner and can increase SQLite lock contention. SQLite locking applies only to
processes sharing the same database file; it is not a distributed lock.

The replay store may backfill legacy NULL timestamp rows within its own
transaction. That legacy migration path can exceed the nominal delete batch
work and should be drained/observed operationally before high-volume use.

No cleanup audit table, metrics exporter, automatic policy persistence,
cross-database atomicity or cross-host coordination is added here.
