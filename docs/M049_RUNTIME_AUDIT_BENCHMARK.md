# M049 Runtime Audit Scalability Benchmark

Status: baseline harness implemented and executed in GitHub Actions for 1k and 10k events. Results below are tied to the exact workflow run and commit; they are one CI-host observation, not a universal performance claim. The 100k workload and resilience experiments remain outstanding.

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
