# H010-D3-E: Recovery Fault-Injection and Concurrency Validation

## Purpose

D3-E validates the safety properties of the D3-B authenticated recovery store, D3-C H003 prepared-call restore boundary, and D3-D H004 approval coordinator under failure and concurrency. It is a test-only hardening slice; it does not add automatic replay or distributed orchestration.

## Added fault and race scenarios

- H004 approval revoked after approval but before recovery execution: synchronization transitions the durable record to REVOKED; the adapter is not called.
- Two concurrent execute attempts against one approved record: the SQLite compare-and-set execution claim admits one execution only; the competing attempt is rejected before adapter invocation.
- Adapter reports PARTIAL/UNKNOWN: the recovery record becomes UNKNOWN; a second execution attempt is rejected.
- Terminal recovery-state persistence fails after the adapter has returned: the durable record remains EXECUTION_CLAIMED; the caller receives an uncertainty error; another execution attempt is blocked.
- Recovery-record creation fails after H003 preparation: the coordinator discards the process-local prepared capability; direct invocation of the discarded handle is rejected.

## Safety assertions

- No test permits an unapproved, revoked, rejected, or expired approval to reach the adapter.
- No concurrent or post-crash retry can bypass the durable EXECUTION_CLAIMED transition.
- UNKNOWN and interrupted EXECUTION_CLAIMED records are not automatically replayed.
- A terminal persistence failure is surfaced as uncertain, not silently converted to success.
- Cleanup failure paths remove unused in-memory prepared capabilities where the coordinator still owns them.

## Limits

These tests exercise local SQLite and in-process Python concurrency. They do not establish cross-host distributed locking, process-kill timing coverage at every machine instruction, external provider exactly-once semantics, or production SLOs. External side effects with uncertain outcomes still require reconciliation.
