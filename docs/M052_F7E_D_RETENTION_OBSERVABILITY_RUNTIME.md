# M052 F7E-D Retention Observability Runtime Composition

## Purpose

Provide one host-invoked entry point that composes the existing retention maintenance, audit, and metrics layers without requiring callers to manually wrap stores.

## API

`run_retention_maintenance_with_observability(...)` accepts the audit store, a `RetentionMetrics` collector, the versioned policy, replay/request stores, the fixed UTC `now`, and the existing bounded maintenance options.

It returns the maintenance result with:
- `audit`: the audit wrapper's run ID, event count, write-error count, and status.
- `metrics`: metrics observation status, observer write-error count, and elapsed seconds.
- `observability`: concise audit/metrics status fields.

## Failure semantics

- Store operations are passed through both audit and metrics observation boundaries.
- Cleanup errors are re-raised unchanged after audit and metrics best-effort failure recording.
- Audit write failures do not block cleanup; they remain visible in the audit summary.
- Metrics write failures do not block cleanup; they are counted in the returned metrics summary.
- Audit and metrics are not transactionally atomic with store cleanup or with each other.
- A successful maintenance run can therefore have degraded audit or metrics status.

## Host integration

The host still owns scheduling, process lifecycle, single-worker coordination, database deployment, metric scraping, alerting, and recovery approval. The runtime does not add a daemon, scheduler, exporter, or distributed coordination.

The resulting audit store and metrics collector can be supplied to `check_retention_readiness`; the returned maintenance status can be supplied as `last_run`. This makes the operational health view evidence-based without inferring unavailable observations.

## Validation

Integration tests cover successful end-to-end composition, audit event and metric consistency, readiness inspection after a completed run, cleanup failure propagation, and observer failure isolation.
