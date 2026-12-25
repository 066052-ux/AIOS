# M049 Resilience and Concurrency Experiment Plan

Status: planned; not executed. This document defines the next evidence-gathering phase. It does not claim concurrency, crash-recovery, or backup/restore stress validation has passed.

## Goals

Validate that the SQLite runtime audit ledger remains structurally valid, cryptographically verifiable, and operationally recoverable under multiple writers and interrupted operations. Keep security checks enabled throughout.

## A. Multi-process append contention

### Workload
- Use one file-backed database shared by 2, 4, and 8 independent OS processes.
- Each process appends a disjoint, deterministic event range with unique idempotency keys.
- Run at least 100, 1,000, and 5,000 total append attempts per process-count configuration; scale only after a smoke run.
- Record process count, attempts, successful commits, explicit denials, SQLite busy/locked errors, wall-clock duration, throughput, per-operation latency distribution, and final database size.
- Use a bounded worker timeout. Do not silently retry arbitrary exceptions.

### Acceptance
- Every successful append is present exactly once.
- Event IDs are strictly ordered and contiguous unless a documented transaction behavior demonstrates otherwise.
- All idempotency keys are unique.
- A fresh process can reopen the database and verify_chain() reports valid with the expected event count.
- No writer reports success for an event that is absent from the verified ledger.
- Any busy/locked outcomes are counted and explained, not discarded.

### Failure cases
- Duplicate idempotency key submitted concurrently by two processes: at most one append succeeds; the other receives the documented denial.
- Process exits before transaction commit: no partial row and no broken chain.
- Process exits after commit: committed row survives reopen and verifies.
- Concurrent verify_chain() and append: document snapshot semantics and confirm the verifier returns a self-consistent SQLite snapshot.

## B. Crash-boundary testing

Use subprocesses and explicit synchronization markers rather than timing-only sleeps. Add test-only failpoints in a dedicated harness or test adapter; do not add production failpoints.

Exercise termination:
1. Before transaction begin.
2. After transaction begin, before insert.
3. After insert, before commit.
4. Immediately after commit returns.
5. During a read-only full-chain verification.
6. During backup creation, while preserving the source database.

For each case:
- Capture process exit status and failpoint reached.
- Reopen from a separate process.
- Run PRAGMA integrity_check and production verify_chain().
- Compare verified event count/head with the last acknowledged commit boundary.
- Preserve the database and raw experiment log for diagnosis.

## C. Backup / restore and tampering

- Seed a source ledger with known v1 and v2 records.
- Create an online backup using backup_to() and verify both source and backup.
- Restore into a separate target using restore_from() and compare event count and chain head.
- Mutate backup copies independently: event JSON, previous hash, event hash, idempotency key, hash version, and SQLite page-level corruption.
- Confirm corrupt sources are rejected and the pre-existing target remains unchanged.
- Confirm same-path protection and documented overwrite semantics.
- Run backup while appenders are active only as a separately labeled experiment; record the exact SQLite snapshot and do not infer a global application-level quiescence guarantee.

## D. External trust anchor / checkpoint research

A checkpoint stored in the same SQLite file is not an independent trust anchor. Evaluate:
- A host-controlled external store with access controls independent of the database administrator.
- Periodic signed chain-head checkpoints with key rotation, timestamp, sequence number, and schema/hash-format version.
- Verification of the database against the latest trusted checkpoint, including detection of truncation and full-database rewrite.
- Rollback/replay behavior, unavailable anchor service, stale checkpoint, key compromise and recovery.
- Immutable external object storage or append-only remote audit sink as an alternative.

Do not implement a checkpoint as a security feature until its trust boundary and threat model are explicit.

## E. Reporting requirements

For every experiment preserve:
- Exact commit SHA and workflow run URL.
- OS, architecture, CPU, memory, Python, SQLite and runner metadata.
- Workload parameters, seeds, process count and timeout settings.
- Raw JSON/CSV results and complete failure logs.
- Expected versus observed event count and chain head.
- Every failure, retry, timeout and skipped test.

Separate observed facts from hypotheses. Do not claim durability beyond the tested failure model. Do not compare different runner environments as controlled performance comparisons.

## Explicit non-goals

- Do not disable SQLite integrity_check or full hash-chain verification.
- Do not weaken backup/restore verification.
- Do not accept a same-database checkpoint as independent tamper protection.
- Do not add silent retry loops that obscure failure behavior.
- Do not describe cancellation of an external handler as proof that its side effect was rolled back.


## Implemented bounded probe harness
The repository now includes `benchmarks/benchmark_runtime_audit_concurrency.py`. The PR benchmark job runs a small 2/4/8-process smoke workload (25 events per process) and uploads its JSON alongside the append benchmark. This is a CI smoke workload, not a substitute for the larger 100/1,000/5,000-event-per-process experiments described above. Results must be inspected before claiming the concurrency acceptance criteria are met.
