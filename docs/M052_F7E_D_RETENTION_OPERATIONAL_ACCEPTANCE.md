# M052 F7E-D Retention Operational Acceptance Matrix

## Purpose

This acceptance layer validates the host-visible contract across the complete
retention path:

`RetentionPolicy → Maintenance → Audit → Metrics → Health`.

It is an integration contract, not a new scheduler or recovery service. The
tests exercise the composed runtime using deterministic stores and a real
file-backed SQLite audit store.

## Acceptance matrix

| Area | Scenario | Required evidence |
|---|---|---|
| Cutoff consistency | One run drains multiple batches | All batches use the same immutable cutoff |
| Repeat safety | Same fixed time is run twice | Second run deletes no already-deleted rows; both runs remain auditable |
| Bounded work | Batch cap is reached | Result reports `completed_with_backlog`; readiness reports degraded |
| Partial progress | A later batch fails | Earlier committed batches remain committed; failure is audited and counted |
| Lock contention | SQLite busy/locked retry budget is exhausted | Attempts and sleeps remain bounded; original exception propagates |
| Observer isolation | Audit and metrics both fail | Cleanup still completes; both observers report degraded |
| Unknown observations | Optional observers are absent or last-run state is unsupported | Each check remains `not_configured` or `unknown`, never falsely healthy |
| Recovery safety | Readiness emits recovery guidance | Every suggested action remains explicitly non-automatic |

## Operator responsibilities

1. Supply a complete, reviewed, versioned retention policy.
2. Invoke maintenance from an externally managed host lifecycle.
3. Choose conservative batch and retry limits appropriate to the deployment.
4. Preserve audit storage and monitor its bounded retention capacity.
5. Supply authoritative backlog/backfill/NULL-timestamp observations if those
   measurements are required. The runtime does not infer them.
6. Treat `completed_with_backlog`, failed runs, and degraded observers as
   conditions requiring inspection before a separately approved rerun.
7. Treat readiness as a structural/read-only diagnostic, not proof of live
   database reachability or future cleanup success.

## Failure semantics

- Each store batch owns its own transaction. Earlier committed batches are not
  rolled back when a later batch fails.
- SQLite busy/locked retries are finite and apply only to recognized transient
  lock errors.
- The original cleanup exception remains the propagated failure.
- Audit and metrics are best-effort observers and are not atomic with cleanup
  or with each other.
- Missing optional observations are explicitly unknown/not configured.
- Recovery guidance is advisory only; no automatic retry, repair, migration,
  cleanup, or scheduling occurs.

## Out of scope

No daemon, scheduler, distributed lock, cross-host coordination, alerting
integration, external metrics exporter, inferred backlog count, or automated
recovery is introduced.
