# M049 Runtime Audit Scalability Benchmark

Status: baseline harness implemented and executed in GitHub Actions for 1k and 10k events. Run #448 also passed bounded contention, process-crash, transaction-boundary crash, and backup/restore tampering probes. Results are tied to exact workflow runs and commits; they are CI-host observations, not universal performance claims. The 100k workload, larger contention stress, backup/restore interruption, and independent external trust anchor remain outstanding.

## Measured baseline

Source: GitHub Actions run [#430](https://github.com/066052-ux/AIOS/actions/runs/51780839318), commit `a6a5d2fdf0d2ec8c10f359a037effb63a35cf73e`, artifact `kee-m049-pr-25-51780839318` (SHA-256 `0763cb7f89f8861eca813d4259acb1bb63234a4f9068b2435251fd84b6319625`). Completed 2026-12-25. Environment: CPython 3.12.16, SQLite 3.46.1, Linux x86_64 (Azure runner), 4 reported CPUs.

| Metric | 1,000 events | 10,000 events |
|---|---:|---:|
| Append total duration | 4.377 s | 301.840 s |
| Append p50 | 3.953 ms | 30.224 ms |
| Append p95 | 6.595 ms | 55.958 ms |
| Throughput | 228.462 events/s | 33.130 events/s |
| SQLite integrity_check | 0.000742 s | 0.008275 s |
| Isolated hash-chain traversal | 0.004985 s | 0.050104 s |
| Production verify_chain | 0.005569 s | 0.056933 s |
| Database size | 434,176 bytes | 4,296,704 bytes |

Both workloads verified the expected event count and matching chain head using the isolated diagnostic verifier and production `verify_chain()`. SQLite integrity_check returned `ok`.

The 10x increase in event count produced approximately 7.65x p50 append latency, 8.49x p95 latency, and 6.90x lower throughput in this run. This is consistent with the current per-append full integrity/hash verification cost, but this single runner result does not isolate all causal effects. It is not a cross-machine comparison or a benchmark of an optimized implementation.

## Method and reproduction

Install the project and execute from the repository root:

```bash
python -m pip install -e ".[dev]"
python benchmarks/benchmark_runtime_audit.py --sizes 1000 10000 100000 --output benchmark-results/runtime-audit.json
```

The harness exercises production `SQLiteRuntimeAuditStore.append()` and `verify_chain()` without disabling integrity checks. It separately times SQLite `PRAGMA integrity_check`, a benchmark-local hash-version traversal diagnostic, and the complete production verifier. The isolated traversal is not a production API or a substitute for `verify_chain()`; the harness checks parity and chain-head equality.

The PR CI workflow runs 1k/10k and uploads raw JSON. The manual workflow supports 1k/10k/100k once it exists on the default branch; GitHub only enables `workflow_dispatch` for workflow files on the default branch. The 100k workload is opt-in because the current append path performs full integrity and chain verification on every append.

## Remaining M049 work

- Execute and preserve a 100k baseline on a controlled runner.
- Model multiple processes writing concurrently; test serialization, lock/busy behavior, and chain validity.
- Inject process interruption/crash at defined append/backup/restore boundaries and verify recovery.
- Exercise backup/restore and tampering, including source corruption, target replacement, and concurrent-writer quiescence.
- Evaluate independently protected external head anchoring and immutable segment checkpoints. A checkpoint stored in the same SQLite database is not an independent security anchor.
- Compare any future optimization against the same environment and workload. Preserve full `verify_chain()`, backup and restore verification; do not weaken controls to improve the benchmark.

No production optimization or integrity-policy reduction is introduced by this benchmark.


## Repeatability run and bounded multi-process result

A second benchmark execution was captured on GitHub Actions [run #434](https://github.com/066052-ux/AIOS/actions/runs/51782026338), exact head commit `9522f36e73a33023f05f7a304ad898e98a766e3c`, artifact `kee-m049-pr-25-51782026338` (artifact ID `17846514687`; ZIP SHA-256 `f09754241ca18ef8c204c78d32df5daa88f1912660576a1aac3a1c0c7d8b6e02`). Environment metadata again reported CPython 3.12.16, SQLite 3.46.1, Linux x86_64 Azure runner and 4 CPUs.

| Metric | 1,000 events | 10,000 events |
|---|---:|---:|
| Append total duration | 4.997 s | 384.276 s |
| Append p50 | 4.847 ms | 37.847 ms |
| Append p95 | 8.183 ms | 72.347 ms |
| Throughput | 200.116 events/s | 26.023 events/s |
| SQLite integrity_check | 0.001012 s | 0.011297 s |
| Isolated hash-chain traversal | 0.006403 s | 0.064168 s |
| Production verify_chain | 0.007156 s | 0.073968 s |
| Database size | 434,176 bytes | 4,296,704 bytes |

The second run independently verified all expected rows and matching chain heads. Its append latency was higher than run #430 (p50: 4.847 vs 3.953 ms at 1k; 37.847 vs 30.224 ms at 10k). The reported software/OS/CPU metadata matches, but hosted-runner hardware contention and placement are not controlled; treat this as observed run-to-run variance, not a controlled regression measurement.

The same run executed the new multi-process contention smoke probe with production append verification enabled:

| Writers | Attempts | Successful appends | p50 | p95 | Throughput | Chain verification |
|---:|---:|---:|---:|---:|---:|---|
| 2 | 50 | 50 | 1.194 ms | 1.622 ms | 246.537 events/s | valid, 50 |
| 4 | 100 | 100 | 1.592 ms | 2.644 ms | 272.142 events/s | valid, 100 |
| 8 | 200 | 200 | 2.125 ms | 4.641 ms | 264.821 events/s | valid, 200 |

No worker errors or abnormal exits were recorded. These are small smoke workloads (25 appends per process), not the larger contention acceptance workload. Raw JSON SHA-256: concurrency `e0bd77f72477f80e912e83326597fe1d3594bb01a9810a68a6ab88b779406e64`; append benchmark `23e848be40eccd4a152685e01004a288eb75aa4e4f17473986f41023873c8242`.

The CI run #434 completed successfully across Python 3.11/3.12/3.13 and the M049 benchmark job. The crash-boundary probe has since been added to CI but has not yet produced a result.


## Run #438: repeatability, contention and process-crash boundaries

Source: GitHub Actions run [#438](https://github.com/066052-ux/AIOS/actions/runs/51783125440), exact head commit `000f2fea7a1905d3c17cd69d4ce008e874a85a38`, artifact `kee-m049-pr-25-51783125440` (artifact ID `17847728997`; ZIP SHA-256 `b9bdba7cb2d7b700f05dd55f9de74e8580159d63b065aba27617a132de58d074`). Completed 2026-12-25. Environment: CPython 3.12.16, SQLite 3.46.1, Linux x86_64 (Azure runner), 4 reported CPUs. Python 3.11/3.12/3.13 test, wheel-build, clean-install and smoke-test matrix passed; the M049 benchmark job passed.

### Repeatability measurements

| Metric | 1,000 events | 10,000 events |
|---|---:|---:|
| Append total duration | 4.503 s | 374.664 s |
| Append p50 | 4.438 ms | 37.646 ms |
| Append p95 | 7.529 ms | 71.066 ms |
| Throughput | 222.059 events/s | 26.691 events/s |
| SQLite integrity_check | 0.000917 s | 0.010504 s |
| Isolated hash-chain traversal | 0.006154 s | 0.063231 s |
| Production verify_chain | 0.006815 s | 0.073254 s |
| Database size | 434,176 bytes | 4,296,704 bytes |

The run verified all expected events and the chain head at both sizes. This is another hosted-runner observation; do not interpret differences from #430/#434 as a controlled regression or improvement.

### Multi-process contention smoke

The synchronized spawn-based probe used independent processes against one file-backed SQLite database per configuration, retained production integrity/hash verification on every append, used no automatic retries, and verified the chain from a fresh connection afterward.

| Writers | Attempts | Successful | p50 | p95 | Throughput | Chain |
|---:|---:|---:|---:|---:|---:|---|
| 2 | 50 | 50 | 1.100 ms | 1.714 ms | 262.204/s | valid, 50 |
| 4 | 100 | 100 | 1.339 ms | 2.278 ms | 298.796/s | valid, 100 |
| 8 | 200 | 200 | 1.778 ms | 5.260 ms | 254.309/s | valid, 200 |

All 350 attempted writes succeeded; no worker errors or abnormal exits were recorded. This remains a bounded smoke workload (25 appends per process), not large-scale stress or a guarantee for arbitrary contention.

### Synchronized process-crash boundary probe

The harness used pipe acknowledgements and SIGKILL against a spawned child, then reopened the database and ran SQLite `PRAGMA integrity_check` plus production `verify_chain()`.

| Kill boundary | Expected events | Observed events | SQLite integrity | Chain |
|---|---:|---:|---|---|
| Before append is allowed to start | 0 | 0 | ok | valid |
| After append returned (commit complete), before child exit | 1 | 1 | ok | valid |

Both scenarios passed. This demonstrates recovery at these two explicitly synchronized process boundaries only. It does **not** kill inside SQLite INSERT/COMMIT, simulate power loss or storage failure, or validate transaction-internal crash behavior. No transaction-level failpoint is installed.

### Remaining M049 work

- Execute a 100k baseline on a controlled runner.
- Expand multi-process contention to materially larger per-worker workloads and stress lock/busy behavior.
- Add test-only transaction-internal interruption/failpoint coverage without shipping an enabled production failpoint.
- Exercise backup/restore interruption, source/target tampering, and concurrent-writer quiescence.
- Evaluate an independently protected external head anchor; a same-database checkpoint is not a security anchor.
- Compare any optimization against the same environment/workload while preserving full verification.

The raw run #438 artifact contains append, concurrency and crash JSON. Artifact ZIP SHA-256 is recorded above. No production optimization or integrity-policy reduction is introduced.


## Run #440: documentation-commit CI repeatability check

Source: GitHub Actions [run #440](https://github.com/066052-ux/AIOS/actions/runs/51788765784), exact head commit `00df7ccfd7c63032895d7acaed465cdc35864ba2`, artifact `kee-m049-pr-25-51788765784` (artifact ID `17850496037`; ZIP SHA-256 `1e9eab87a5cb0fdf673ba27e265dbdfcba15fd1ebcec5992c14d9676ba50ab53`). Completed 2026-12-25. Environment: CPython 3.12.16, SQLite 3.46.1, Linux x86_64 Azure runner, 4 reported CPUs. Python 3.11/3.12/3.13 CI matrix and M049 benchmark job passed.

| Metric | 1,000 events | 10,000 events |
|---|---:|---:|
| Append total duration | 6.361 s | 248.782 s |
| Append p50 | 3.422 ms | 25.351 ms |
| Append p95 | 15.806 ms | 44.616 ms |
| Throughput | 157.215 events/s | 40.196 events/s |
| SQLite integrity_check | 0.000716 s | 0.006886 s |
| Isolated hash-chain traversal | 0.003661 s | 0.034806 s |
| Production verify_chain | 0.004164 s | 0.041123 s |
| Database size | 434,176 bytes | 4,296,704 bytes |

Both workloads verified expected event counts and matching chain heads. As with earlier hosted-runner results, this is a single observation and not a controlled comparison against prior runs.

### Multi-process contention smoke

| Writers | Attempts | Successful | p50 | p95 | Throughput | Chain |
|---:|---:|---:|---:|---:|---:|---|
| 2 | 50 | 50 | 0.984 ms | 1.194 ms | 346.216/s | valid, 50 |
| 4 | 100 | 100 | 1.106 ms | 1.479 ms | 355.313/s | valid, 100 |
| 8 | 200 | 200 | 1.507 ms | 3.679 ms | 366.048/s | valid, 200 |

All 350 writes succeeded; no worker errors or abnormal exits were recorded. This remains a bounded smoke workload, not the larger contention acceptance workload.

### Process-crash boundary probe

Run #440 repeated the two synchronized SIGKILL boundaries. Before append: 0 expected/observed events. After append returned: 1 expected/observed event. Both cases passed SQLite integrity_check and production verify_chain. This still does not test interruption inside INSERT/COMMIT, backup/restore interruption, power loss, or storage failure.

Raw artifact contains append, concurrency and crash JSON. The 100k baseline, transaction-internal interruption, backup/restore interruption/tampering stress, larger concurrency and independent external trust anchor remain outstanding.


## Transaction-boundary crash harness added

The M049 CI job now also invokes `benchmarks/benchmark_runtime_audit_transaction_crash.py`. It uses a test-process-only SQLite trace callback to terminate a spawned writer immediately before INSERT, and immediately before COMMIT after INSERT execution. Both cases retain a previously committed seed event and require the post-crash database to contain exactly that one event with valid SQLite integrity and production chain verification. This harness has been added but its CI execution has not yet been inspected; no transaction-crash result is claimed here. It does not simulate power loss or storage-device failure.


## Run #445: transaction-boundary crash probe verified

Source: GitHub Actions [run #445](https://github.com/066052-ux/AIOS/actions/runs/51789797711), exact tested head `76de4b9a6fe2023211271c657c4a733547ac2e6e`. All Python 3.11/3.12/3.13 test, wheel-build, clean-install and smoke-test jobs passed; the M049 benchmark job also passed, including the new transaction-boundary crash step. Artifact `kee-m049-pr-25-51789797711` (artifact ID `17850087524`; ZIP SHA-256 `82f2cb1815275bff104e0dbe8bec714efe65062b5762f384e3643af6cb679cc0`). The downloaded ZIP was independently hashed and matched the GitHub artifact digest.

Environment: CPython 3.12.16, SQLite 3.46.1, Linux x86_64 Azure runner, 4 reported CPUs.

| Metric | 1,000 events | 10,000 events |
|---|---:|---:|
| Append total duration | 4.695 s | 373.863 s |
| Append p50 | 4.712 ms | 37.083 ms |
| Append p95 | 7.769 ms | 71.092 ms |
| Throughput | 213.002 events/s | 26.748 events/s |
| SQLite integrity_check | 0.001008 s | 0.011162 s |
| Isolated hash-chain traversal | 0.006334 s | 0.063401 s |
| Production verify_chain | 0.007218 s | 0.073245 s |
| Database size | 434,176 bytes | 4,296,704 bytes |

Both sizes verified the expected event count and chain head. These are hosted-runner observations, not controlled comparisons with earlier runs or universal performance guarantees. The 100k workload remains unexecuted.

### Transaction-internal SQL-boundary crash probe

The raw `runtime-audit-transaction-crash.json` was inspected. Both cases passed:

| Kill boundary | Expected events | Observed events | SQLite integrity | Production chain |
|---|---:|---:|---|---|
| Before INSERT | 1 | 1 | ok | valid, 1 event |
| After INSERT statement, before COMMIT | 1 | 1 | ok | valid, 1 event |

Both child processes exited via SIGKILL (exit code -9). The committed seed event remained exactly once; the uncommitted insert did not survive. This validates only the two instrumented SQL statement boundaries. It does not simulate power loss, kernel crash, filesystem failure, or physical storage failure.

### Run #445 bounded contention repeat

| Writers | Attempts | Successful | Chain |
|---:|---:|---:|---|
| 2 | 50 | 50 | valid, 50 |
| 4 | 100 | 100 | valid, 100 |
| 8 | 200 | 200 | valid, 200 |

All 350 attempts succeeded. This remains a 25-appends-per-process smoke test, not the larger stress acceptance workload.


## Run #448: backup/restore tampering and resilience validation

Source: GitHub Actions [run #448](https://github.com/066052-ux/AIOS/actions/runs/51791808084), exact tested head commit `c006cc82894e930361a2d6a5e5f6391590f03a9b`. Python 3.11/3.12/3.13 test, wheel-build, clean-install and smoke-test matrix passed; the M049 benchmark job passed all steps. Environment: CPython 3.12.16, SQLite 3.46.1, Linux x86_64 Azure runner, 4 reported CPUs. Artifact `kee-m049-pr-25-51791808084` (ID `17850463664`; ZIP SHA-256 `22649d992993ae681c58f6d9810ac960ef4ea2c09f2c8a4c7c56c0ad0c3525ac`). The downloaded ZIP was independently hashed and matched the GitHub artifact digest.

| Metric | 1,000 events | 10,000 events |
|---|---:|---:|
| Append total duration | 5.043 s | 385.236 s |
| Append p50 | 3.850 ms | 32.989 ms |
| Append p95 | 12.790 ms | 78.466 ms |
| Throughput | 198.298 events/s | 25.958 events/s |
| SQLite integrity_check | 0.000918 s | 0.009747 s |
| Isolated hash-chain traversal | 0.005065 s | 0.052599 s |
| Production verify_chain | 0.005684 s | 0.060654 s |
| Database size | 434,176 bytes | 4,296,704 bytes |

Both workloads verified the expected event count and chain head. The benchmark-local hash traversal is diagnostic only; production `verify_chain()` remains the authoritative runtime API. These numbers are one hosted-runner observation and should not be interpreted as a controlled comparison against earlier runs.

### Backup/restore and tampering results

The raw `runtime-audit-backup-restore.json` was inspected. All seven cases reported `acceptance_passed: true`:
- Valid backup/restore round trip: 2 source events and 2 restored events; chain heads matched.
- Restore rejected after tampering with each of: `event_json`, `previous_sha256`, `event_sha256`, `idempotency_key`, and `hash_version`.
- For all five rejected restores, the pre-existing target event count and verified chain head were unchanged.
- Backup creation was refused for a corrupt source.

Artifact integrity: downloaded ZIP SHA-256 exactly matched the GitHub artifact digest above. The probe does not test interruption during online backup/restore, SQLite page-level corruption, power loss, or physical storage failure.

### Bounded contention and crash results

- Multi-process contention: 2/4/8 workers, 350/350 writes succeeded; no worker errors or abnormal exits; fresh-process chains valid at 50/100/200 events. Each worker wrote only 25 events, so this is a smoke test, not the larger stress acceptance workload.
- Synchronized process-crash boundaries: before append, 0 expected/observed events; after append returned, 1 expected/observed event. Both passed SQLite integrity_check and production `verify_chain()`.
- Transaction-internal SQL boundaries: before INSERT and after INSERT/before COMMIT both retained exactly the committed seed event; SQLite integrity was `ok`, and production chain verification was valid. The uncommitted row did not survive SIGKILL.

These process-kill probes do not simulate power loss, kernel crash, filesystem failure or physical storage failure. No production append optimization or integrity-policy reduction was introduced. The 100k benchmark, larger contention workload, backup/restore interruption and independent external trust anchor remain outstanding.


## Run #450: repeatability and complete resilience probe set

Source: GitHub Actions [run #450](https://github.com/066052-ux/AIOS/actions/runs/51792821346), exact tested head commit `37b37995f51c5f045bda07fa0f55ad0228193b47`. Completed 2026-12-25. Python 3.11/3.12/3.13 test, wheel-build, clean-install and smoke-test jobs passed; every M049 benchmark step and artifact upload passed. Artifact `kee-m049-pr-25-51792821346` (ID `17851507607`; ZIP SHA-256 `493f89aaa5447e13d484a7085d97f701b2aaa7f55462b332ca766b565b198d67`). The downloaded ZIP SHA-256 independently matched the GitHub artifact digest.

Environment: CPython 3.12.16, SQLite 3.46.1, Linux x86_64 Azure runner, 4 reported CPUs.

| Metric | 1,000 events | 10,000 events |
|---|---:|---:|
| Append total duration | 4.688 s | 376.809 s |
| Append p50 | 4.639 ms | 37.322 ms |
| Append p95 | 7.889 ms | 71.305 ms |
| Throughput | 213.331 events/s | 26.539 events/s |
| SQLite integrity_check | 0.001020 s | 0.011203 s |
| Isolated hash-chain traversal | 0.006496 s | 0.064904 s |
| Production verify_chain | 0.007131 s | 0.075258 s |
| Database size | 434,176 bytes | 4,296,704 bytes |

Both workloads verified the expected event count and chain head. The isolated hash traversal is diagnostic only; production `verify_chain()` remains authoritative. These are hosted-runner observations, not controlled comparisons with earlier runs or universal performance guarantees. The 100k workload remains unexecuted.

### Run #450 bounded multi-process contention

| Writers | Attempts | Successful | p50 | p95 | Throughput | Chain |
|---:|---:|---:|---:|---:|---:|---|
| 2 | 50 | 50 | 1.219 ms | 4.213 ms | 246.354/s | valid, 50 |
| 4 | 100 | 100 | 1.454 ms | 3.707 ms | 271.182/s | valid, 100 |
| 8 | 200 | 200 | 2.003 ms | 6.310 ms | 283.620/s | valid, 200 |

All 350 attempted writes succeeded; no worker errors or abnormal exits were recorded. Each worker wrote only 25 events, so this remains a bounded smoke test, not the larger contention acceptance workload.

### Run #450 crash and backup/restore results

- Synchronized process-crash boundaries: before append, 0 expected/observed events; after append returned, 1 expected/observed event. Both passed SQLite integrity_check and production chain verification.
- Transaction-internal SQL boundaries: before INSERT and after INSERT/before COMMIT each retained exactly the committed seed event; SQLite integrity was `ok`, and production chain verification was valid. Both child processes were terminated with SIGKILL.
- Backup/restore: valid 2-event round trip with matching chain head; restore rejected tampering of `event_json`, `previous_sha256`, `event_sha256`, `idempotency_key`, and `hash_version`; all five rejected restores left the existing target unchanged; backup from a corrupt source was refused.

These process-kill probes do not simulate power loss, kernel crash, filesystem failure or physical storage failure. Backup/restore interruption, physical page corruption, concurrent-writer backup semantics, larger contention stress, 100k baseline, and independently protected external head anchoring remain outstanding. No production append optimization or integrity-policy reduction is introduced.
