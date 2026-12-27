# M052 F7E-D Retention Cleanup Audit

## Scope

This change adds an opt-in audit layer around the existing synchronous retention
maintenance runner. Use `run_retention_maintenance_with_audit` with an explicit
`SQLiteRetentionAuditStore`. It records run start/success/failure and each
store cleanup batch success/failure.

## Event contract

Each event contains only:
- random run correlation ID;
- event type and policy version;
- UTC event timestamp;
- bounded operation name and batch ordinal, when applicable;
- status, deleted-row count, elapsed milliseconds, and exception class name.

The schema intentionally excludes message/request identifiers, sender/node IDs,
cluster/scope IDs, payloads, signatures, arbitrary exception messages, and
high-cardinality labels. Do not add these fields without a separate privacy and
retention review.

## Failure semantics

Audit persistence is deliberately not a correctness dependency for cleanup.
An audit write failure is swallowed at the audit boundary and surfaced in the
result's `audit.status=degraded` and `write_errors`. Cleanup continues.
If cleanup itself fails, the original cleanup exception is re-raised; a
`retention_audit` summary is attached when the exception permits attributes.
The audit log can therefore be incomplete, and operators must treat degraded
audit status as an operational signal. No false claim of atomicity is made
between cleanup transactions and the separate audit database.

## Audit lifecycle

The audit store requires an explicit positive `max_events` ceiling. Each
append transaction prunes older events so the table never grows beyond that
configured count after a successful append. This is count-based retention, not
a time-based guarantee. Choose the ceiling and database backup/deletion policy
for the deployment.

## Boundaries

- The audit wrapper does not change cleanup transaction boundaries.
- Audit storage may use a separate SQLite file; no cross-database atomicity is
  provided.
- Audit write failures do not roll back already committed cleanup batches.
- No scheduler, exporter, alerting integration, or cross-host coordination is
  added.
