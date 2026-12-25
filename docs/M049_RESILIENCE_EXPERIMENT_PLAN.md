# M049 Resilience and Concurrency Experiment Plan

Status: bounded concurrency smoke, synchronized process-crash boundaries, transaction-internal SQL-boundary crash probes, and backup/restore tampering validation executed successfully in Actions run #448. Larger contention, backup/restore interruption, and independent external trust-anchor validation remain outstanding. This document distinguishes completed evidence from unexecuted acceptance experiments.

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


## Executed evidence: bounded concurrency smoke

GitHub Actions run [#434](https://github.com/066052-ux/AIOS/actions/runs/51782026338), commit `9522f36e73a33023f05f7a304ad898e98a766e3c`, ran 2/4/8 spawned writer processes with 25 appends each. All 350 attempted appends succeeded, no worker errors or abnormal exits were recorded, and fresh-process verification reported valid chains with 50/100/200 events respectively. Raw artifact: `kee-m049-pr-25-51782026338`. This is a smoke test only; it does not satisfy the larger 100/1,000/5,000 events-per-process workload in section A.

## Added deterministic crash-boundary harness

The repository now includes `benchmarks/benchmark_runtime_audit_crash.py`. It uses pipe acknowledgements to kill a child process with SIGKILL at two explicit points: while blocked before its first append, and after `append()` has returned but before process exit. After each kill it reopens the database and checks both SQLite `integrity_check` and production `verify_chain()` against the expected committed-event count.

The CI workflow now runs this harness and uploads `runtime-audit-crash.json`. Until a successful workflow artifact is inspected, the crash probe remains pending. Importantly, this harness does not kill the process inside the SQLite INSERT/COMMIT transaction and does not prove every power-loss or storage-device failure mode. Transaction-internal failpoints and backup/restore interruption experiments remain outstanding.


## Executed evidence: run #438 contention and process-crash boundaries

GitHub Actions [run #438](https://github.com/066052-ux/AIOS/actions/runs/51783125440), exact tested code commit `000f2fea7a1905d3c17cd69d4ce008e874a85a38`, completed successfully across Python 3.11/3.12/3.13 and the M049 benchmark job. Artifact: `kee-m049-pr-25-51783125440` (ID `17847728997`; ZIP SHA-256 `b9bdba7cb2d7b700f05dd55f9de74e8580159d63b065aba27617a132de58d074`).

The contention probe passed all 2/4/8-process smoke configurations: 350 attempted writes, 350 successful appends, no worker errors or abnormal exits, and valid fresh-process chain verification at 50/100/200 events. Each process wrote 25 events; larger stress criteria in section A are not yet met.

The process-crash probe passed both implemented boundaries:
- Before append was allowed to start: expected 0 events, observed 0; SQLite integrity_check `ok`; production chain valid.
- After append returned and committed, before child exit: expected 1 event, observed 1; SQLite integrity_check `ok`; production chain valid.

The probe uses synchronized pipe acknowledgements and SIGKILL. It does not interrupt execution inside SQLite INSERT/COMMIT, does not simulate power loss/storage failure, and does not cover backup/restore interruption. Those remain explicit gaps. Raw JSON for all three experiments is retained in the run artifact; the append metrics and environment are documented in `docs/M049_RUNTIME_AUDIT_BENCHMARK.md`.


## Repeat validation: GitHub Actions run #440

Run [#440](https://github.com/066052-ux/AIOS/actions/runs/51788765784), exact head `00df7ccfd7c63032895d7acaed465cdc35864ba2`, completed all Python 3.11/3.12/3.13 CI jobs and the M049 benchmark job successfully. Artifact `kee-m049-pr-25-51788765784`, ID `17850496037`, ZIP SHA-256 `1e9eab87a5cb0fdf673ba27e265dbdfcba15fd1ebcec5992c14d9676ba50ab53`.

- Bounded contention: 2/4/8 processes, 350/350 writes successful, no worker errors or abnormal exits; fresh-process verification valid for 50/100/200 events.
- Process crash boundaries: before append, 0 expected/observed; after append returned, 1 expected/observed. Both passed SQLite integrity_check and production verify_chain.
- This run repeats only the existing smoke scenarios. It does not satisfy larger concurrency targets, transaction-internal interruption, backup/restore interruption/tampering, or power-loss/storage-failure testing.
- Append benchmarks completed for 1k/10k only. 100k remains unexecuted.

Detailed measurements are in `docs/M049_RUNTIME_AUDIT_BENCHMARK.md`. No production append path or integrity policy was changed.


## Transaction-internal process termination harness added (pending CI evidence)

Added `benchmarks/benchmark_runtime_audit_transaction_crash.py` and wired it into the M049 CI job. The harness uses a spawned child and a SQLite trace callback installed only by the benchmark process; it sends SIGKILL immediately before the selected SQL statement executes:
- Before `INSERT INTO kee_runtime_audit`: expected committed ledger remains at the seeded one-event prefix.
- Before `COMMIT`, after SQLite has executed the INSERT statement: expected uncommitted row is rolled back and the seeded one-event prefix remains intact.

Each case reopens the database and checks SQLite `PRAGMA integrity_check`, production `verify_chain()`, and exact event count. No production runtime failpoint or production code modification is introduced. This is a test-only SQL-boundary crash simulation; it does not simulate power loss, kernel crash, filesystem failure, or physical storage failure. Results remain pending until a successful Actions run and raw artifact are inspected.


## Executed evidence: transaction-boundary crash probe, run #445

GitHub Actions [run #445](https://github.com/066052-ux/AIOS/actions/runs/51789797711), exact tested head `76de4b9a6fe2023211271c657c4a733547ac2e6e`, completed successfully. Python 3.11/3.12/3.13 CI matrix and the M049 benchmark job passed. Artifact `kee-m049-pr-25-51789797711` (ID `17850087524`; ZIP SHA-256 `82f2cb1815275bff104e0dbe8bec714efe65062b5762f384e3643af6cb679cc0`); the downloaded artifact hash matched this digest.

The raw transaction crash result was inspected:
- Before INSERT: expected 1 committed seed event, observed 1; SQLite integrity_check `ok`; production `verify_chain()` valid.
- After INSERT statement but before COMMIT: expected 1 committed seed event, observed 1; SQLite integrity_check `ok`; production `verify_chain()` valid.

Both child processes were terminated by SIGKILL at the instrumented SQL statement boundary. The test demonstrates rollback of the uncommitted insert and preservation of the committed prefix under these two simulated process-termination points. It is not a power-loss, kernel-crash, filesystem-failure or physical-storage durability test.

The same run repeated the bounded 2/4/8-process contention smoke: 350/350 writes succeeded, no abnormal process exits, and fresh-process chain verification was valid at 50/100/200 events. This remains a smoke test (25 events per process), not the larger concurrency acceptance workload.

Run #445 also repeated 1k/10k append measurements; detailed values and environment are recorded in `docs/M049_RUNTIME_AUDIT_BENCHMARK.md`. 100k, larger concurrency stress, backup/restore interruption and tampering experiments, and an independently protected external head anchor remain outstanding.


## Backup/restore tampering harness added (CI result pending)

Added `benchmarks/benchmark_runtime_audit_backup_restore.py` and wired it into the M049 benchmark job. The harness exercises production `backup_to()` and `restore_from()` APIs. It first checks a valid backup/restore round trip, then independently mutates copied backup rows across event JSON, previous hash, event hash, idempotency key and hash version. For every tampered source it requires restore rejection and proves the pre-existing target's event count and verified chain head remain unchanged. It also verifies that backup creation refuses a corrupt source.

The harness does not yet test interruption during the online SQLite backup/restore operation, physical page corruption, power loss or storage failure. Its CI result must be inspected before treating these tampering scenarios as passed.


## Run #448: complete M049 CI resilience probe set inspected

GitHub Actions [run #448](https://github.com/066052-ux/AIOS/actions/runs/51791808084), exact tested head `c006cc82894e930361a2d6a5e5f6391590f03a9b`, completed successfully. Python 3.11/3.12/3.13 test, wheel-build, clean-install and smoke-test jobs passed, as did every M049 benchmark step. Artifact `kee-m049-pr-25-51791808084` (ID `17850463664`; ZIP SHA-256 `22649d992993ae681c58f6d9810ac960ef4ea2c09f2c8a4c7c56c0ad0c3525ac`). The downloaded ZIP hash independently matched the GitHub artifact digest.

### Backup/restore tampering

The raw result reports `acceptance_passed: true` for the valid backup/restore round trip, all five tampering variants, and corrupt-source backup refusal. Mutated fields were `event_json`, `previous_sha256`, `event_sha256`, `idempotency_key`, and `hash_version`. Every tampered restore was rejected with `RuntimeDenied`; the pre-existing target's event count and verified head remained unchanged in all five cases. The normal round trip restored 2 events with the same chain head as the source.

### Contention and crash boundaries

- Contention: 2/4/8 processes; 350/350 attempts succeeded; no worker errors or abnormal exits; fresh-process chain verification valid for 50/100/200 events. This remains a smoke workload (25 events per process), not the 100/1,000/5,000-per-process acceptance target.
- Synchronized process crash: before append expected/observed 0; after commit expected/observed 1. Both passed SQLite integrity_check and production `verify_chain()`.
- Transaction-internal SQL boundaries: before INSERT and after INSERT/before COMMIT each retained the one committed seed event; both passed SQLite integrity_check and production `verify_chain()`. The uncommitted row was rolled back after SIGKILL.

### Remaining limits

Run #448 does not test backup/restore interruption, physical SQLite page corruption, power loss, kernel crash, filesystem failure or physical storage failure. The 100k benchmark, larger contention stress, concurrent backup with active writers, and independent external head anchoring remain outstanding. A checkpoint inside the same SQLite file is not an independent trust anchor.


## Run #450: repeat validation of contention, crash and backup/restore probes

GitHub Actions [run #450](https://github.com/066052-ux/AIOS/actions/runs/51792821346), exact tested head `37b37995f51c5f045bda07fa0f55ad0228193b47`, completed successfully. Python 3.11/3.12/3.13 test, wheel-build, clean-install and smoke-test jobs passed, as did all M049 benchmark steps. Artifact `kee-m049-pr-25-51792821346` (ID `17851507607`; ZIP SHA-256 `493f89aaa5447e13d484a7085d97f701b2aaa7f55462b332ca766b565b198d67`); downloaded ZIP hash matched the GitHub artifact digest.

- Contention: 2/4/8 processes; 350/350 writes succeeded; no worker errors or abnormal exits; fresh-process chain verification valid at 50/100/200 events. Each process wrote 25 events only; larger stress targets remain unmet.
- Synchronized process crash: before append expected/observed 0; after append returned expected/observed 1. Both passed SQLite integrity_check and production `verify_chain()`.
- Transaction-internal SQL boundaries: before INSERT and after INSERT/before COMMIT each retained exactly the committed seed event; SQLite integrity and production chain verification passed.
- Backup/restore: valid 2-event round trip; tampering of `event_json`, `previous_sha256`, `event_sha256`, `idempotency_key`, and `hash_version` was rejected; every rejected restore left the pre-existing target unchanged; corrupt-source backup was refused.

The process-kill probes do not simulate power loss, kernel crash, filesystem failure or physical storage failure. Backup/restore interruption, concurrent-writer backup semantics, physical page corruption, larger contention stress, and independently protected external anchoring remain outstanding. A same-database checkpoint is not an independent trust anchor.
