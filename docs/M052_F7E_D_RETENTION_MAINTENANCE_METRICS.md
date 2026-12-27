# M052 F7E-D Retention Maintenance Metrics

## Scope

Adds an optional, dependency-free metrics collector and wrapper around the
retention maintenance runner. The host may scrape `snapshot()` or
`render_prometheus()`, or bridge observations into its existing metrics stack.
No exporter server, network listener, daemon, background thread, or persistent
metrics database is created.

## Metric contract

- `sync_request_cleanup_runs_total{status}`: completed, completed_with_backlog, failed.
- `sync_request_cleanup_deleted_rows_total{operation}`: bounded operation enum.
- `sync_request_cleanup_errors_total{operation}`: cleanup store operation failures.
- `sync_request_cleanup_backfilled_rows_total`: authoritative backfill count supplied by an instrumented host/store.
- `sync_request_cleanup_duration_seconds`: count, sum, and max duration observations.
- `sync_request_cleanup_backlog_rows`: authoritative eligible backlog gauge supplied by the host/store.
- `sync_request_cleanup_null_timestamp_rows`: authoritative NULL-timestamp gauge supplied by the host/store.

The collector deliberately does not infer backfill or eligible backlog counts from
deleted-row counts. The current store deletion API returns deleted rows only;
backfill may happen inside store transactions, and the runner's backlog result is
a bounded-work flag rather than an exact remaining-row count. Hosts must provide
authoritative observations through `add_backfilled_rows`, `set_backlog_rows`,
and `set_null_timestamp_rows`. Until supplied, these gauges remain zero and
should be treated as unobserved defaults by the deployment.

## Cardinality and privacy

All labels are fixed low-cardinality enums. Caller-supplied IDs, policy values,
exception messages, sender/node IDs, cluster/scope IDs, payloads, and signatures
are not accepted as labels or metric dimensions.

## Failure semantics

Metrics are observational only. Collector failures are isolated from cleanup;
metrics are never a correctness dependency. The in-memory collector is
thread-safe within one process but is not durable and does not aggregate across
processes or hosts. Hosts requiring aggregation should export snapshots into
their existing monitoring system.

## Boundaries

No scheduler, alert rules, external exporter, distributed aggregation, durable
time series, or automatic database inspection is included.
