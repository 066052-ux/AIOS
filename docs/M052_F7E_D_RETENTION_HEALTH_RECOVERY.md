# M052 F7E-D Retention Health Check and Recovery Guidance

## Scope

This change adds synchronous, read-only health diagnostics for the host-invoked retention maintenance components. It separates process liveness from dependency/configuration readiness and produces recovery guidance without executing it.

## Interfaces

- `check_retention_liveness()`: confirms only that the function is executing. It does not test stores or readiness.
- `check_retention_readiness(...)`: validates the retention policy object, required store method presence, and optional audit/metrics/last-run observations.
- `recovery_guidance`: deterministic, non-executable recommendations for degraded/unhealthy checks.

## Status semantics

- `healthy`: the specific check performed successfully.
- `degraded`: an observed condition requires operator attention (for example, bounded maintenance ended with backlog).
- `unhealthy`: a required interface/configuration check failed or an optional configured component could not be read.
- `unknown`: an explicitly supplied observation has no recognized status.
- `not_configured`: optional evidence was not supplied; it is not treated as healthy.

Overall readiness is `not_ready` when policy or required store interfaces fail, `degraded` when configured optional components show a problem, and otherwise `ready`. Missing optional evidence remains visible in individual checks.

## Safety and operational boundaries

- Checks do not invoke cleanup methods, retry work, mutate data, migrate schemas, acquire distributed locks, or schedule tasks.
- Store readiness verifies required method presence only. It does not claim database connectivity or transaction success.
- Audit health uses the supplied store's read-only `list_events(limit=1)` interface.
- Metrics health reads a snapshot only; it does not reset or export metrics.
- A `completed_with_backlog` last-run status means the bounded batch limit was reached; it does not provide an exact backlog count.
- Recovery guidance is advisory and marked `automatic=false`. An operator must inspect audit/store state and explicitly approve any separate retry or repair.
- No automatic recovery engine, daemon, scheduler, alerting integration, or cross-host coordination is included.

## Validation

Tests cover liveness/readiness separation, required interface failures, optional component degradation, unknown/not-configured states, privacy of exception messages, and the guarantee that health checks do not execute cleanup.
