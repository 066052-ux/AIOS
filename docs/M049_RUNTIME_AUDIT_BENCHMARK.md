# M049 Runtime Audit Scalability Benchmark

Status: reproducible benchmark harness and isolated verification-component measurements are implemented. No benchmark has been executed and no performance result is claimed.

## Run

Install the project and execute from the repository root:

```bash
python -m pip install -e ".[dev]"
python benchmarks/benchmark_runtime_audit.py --sizes 1000 10000 100000 --output benchmark-results/runtime-audit.json
```

The 100k workload may take substantial time because the production append path verifies SQLite integrity and traverses the full hash chain on every append. Use smaller sizes only for smoke validation; preserve the full workload for the baseline.

## GitHub Actions execution\n\nThe M048 integration branch's CI workflow now contains an M049 benchmark job that runs 1k and 10k events after the test matrix and uploads raw JSON as a 90-day artifact. The separate `.github/workflows/m049-runtime-audit-benchmark.yml` provides a manually triggered 1k/10k/100k run once that workflow is present on the repository's default branch; GitHub only enables `workflow_dispatch` for workflow files on the default branch. The 100k workload is opt-in because the current production append path performs full integrity and chain verification on every append. Record the workflow run URL and exact commit SHA with any reported results. The new benchmark workflow has not been dispatched, and no benchmark result is claimed.\n\n## Reported metrics

- p50 and p95 per-append latency (nearest-rank p95)
- append throughput and total append duration
- standalone SQLite `PRAGMA integrity_check` duration
- isolated hash-chain traversal duration, excluding SQLite integrity checking
- complete production `SQLiteRuntimeAuditStore.verify_chain()` duration
- database size, verified event count and verified chain head
- Python, SQLite, OS, machine, processor and CPU-count metadata

The isolated hash traversal is a benchmark-local diagnostic implementation of the same v1/v2 hash-version rules. It is not a production API or a substitute for `verify_chain()`. The harness cross-checks its result and chain head against the production verifier. The SQLite integrity check, hash-only traversal and complete production verification are timed separately; do not subtract component timings and present the difference as a precise causal decomposition.

The append workload exercises the production `append()` implementation without disabling integrity checks. It uses synthetic events and a temporary database.

## Remaining M049 work

This harness does not yet model concurrent processes, inject crashes, or exercise backup/restore/tampering under concurrent workloads. Those remain required M049 work. Do not compare results from different hardware or software environments as controlled experiments. Preserve raw JSON output and exact commit SHA with every published result.

No optimization or append fast path is introduced. Full verification, backup and restore contracts remain unchanged. No security control is weakened.
