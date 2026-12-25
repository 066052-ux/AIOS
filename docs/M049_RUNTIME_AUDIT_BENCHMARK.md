# M049 Runtime Audit Scalability Benchmark

Status: benchmark harness added; no benchmark has been executed or performance result claimed.

## Run

Install the project and execute from the repository root:

```bash
python -m pip install -e ".[dev]"
python benchmarks/benchmark_runtime_audit.py --sizes 1000 10000 100000 --output benchmark-results/runtime-audit.json
```

The 100k workload may take substantial time because the current production append path verifies SQLite integrity and traverses the full hash chain on every append. Use the full default workload for a baseline run; use smaller sizes only for smoke validation.

## Reported metrics

- p50 and p95 per-append latency (nearest-rank p95)
- append throughput and total append duration
- standalone SQLite `PRAGMA integrity_check` duration
- complete `SQLiteRuntimeAuditStore.verify_chain()` duration
- an explicitly labeled estimate obtained by subtracting the standalone integrity-check duration from full verification duration; this is not an isolated hash-only profile
- database size, verified event count and verified chain head
- Python, SQLite, OS, machine, processor and CPU-count metadata

The harness calls the production `append()` implementation without disabling integrity checks, and verifies the complete chain after each workload. It uses synthetic events and a temporary database.

## Limitations and next measurements

This first baseline harness does not yet isolate hash-chain traversal from query/decoding overhead, model concurrent processes, inject crashes, or exercise backup/restore/tampering. Those remain required M049 work. Do not compare results from different hardware or software environments as if they were controlled experiments. Preserve raw JSON output and exact commit SHA with every published result.

No optimization or append fast path is introduced by this benchmark. Full verification, backup and restore contracts remain unchanged.
