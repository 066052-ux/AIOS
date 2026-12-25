#!/usr/bin/env python3
"""Multi-process contention probe for KEE's SQLite runtime audit store.

This is an opt-in experiment harness, not a production load generator. Run
from a source checkout after installing KEE:

    python benchmarks/benchmark_runtime_audit_concurrency.py \
        --workers 2 4 8 --events-per-worker 100

The probe retains the production append() verification path. It records all
worker errors and validates the final ledger in a fresh parent connection.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import multiprocessing as mp
import os
from pathlib import Path
import platform
import sqlite3
import statistics
import tempfile
import time
from typing import Any

from kee.agent_runtime import RuntimeDenied, SQLiteRuntimeAuditStore


def _worker(database: str, worker_id: int, events: int, start: Any, output: Any) -> None:
    latencies_ms: list[float] = []
    successes = 0
    errors: list[dict[str, str]] = []
    try:
        store = SQLiteRuntimeAuditStore(database)
        start.wait(timeout=60)
        for sequence in range(events):
            event = {
                "event": "multiprocess_benchmark_append",
                "worker_id": worker_id,
                "sequence": sequence,
                "created_at": "2026-01-01T00:00:00+00:00",
            }
            began = time.perf_counter_ns()
            try:
                store.append(event, idempotency_key=f"mp-{worker_id}-{sequence}")
                successes += 1
                latencies_ms.append((time.perf_counter_ns() - began) / 1_000_000)
            except Exception as exc:  # preserve every failure as experiment evidence
                errors.append({"type": type(exc).__name__, "message": str(exc)[:240]})
    except Exception as exc:
        errors.append({"type": type(exc).__name__, "message": str(exc)[:240]})
    output.put({"worker_id": worker_id, "successes": successes,
                "latencies_ms": latencies_ms, "errors": errors})


def _percentile(values: list[float], quantile: float) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    index = max(0, min(len(ordered) - 1, int(len(ordered) * quantile + 0.999999) - 1))
    return ordered[index]


def run_configuration(database: Path, workers: int, events_per_worker: int,
                      timeout_seconds: int) -> dict[str, Any]:
    context = mp.get_context("spawn")
    start = context.Event()
    output = context.Queue()
    processes = [
        context.Process(target=_worker,
                        args=(str(database), worker_id, events_per_worker, start, output),
                        name=f"kee-audit-writer-{worker_id}")
        for worker_id in range(workers)
    ]
    for process in processes:
        process.start()
    began = time.perf_counter()
    start.set()
    results: list[dict[str, Any]] = []
    for _ in processes:
        try:
            results.append(output.get(timeout=timeout_seconds))
        except Exception as exc:
            results.append({"worker_id": None, "successes": 0,
                            "latencies_ms": [],
                            "errors": [{"type": type(exc).__name__,
                                        "message": "worker result unavailable before timeout"}]})
    for process in processes:
        process.join(timeout=timeout_seconds)
        if process.is_alive():
            process.terminate()
            process.join()
    elapsed = time.perf_counter() - began

    # Verify from a new store/connection after every writer has exited.
    verification = SQLiteRuntimeAuditStore(database).verify_chain()
    expected = workers * events_per_worker
    successful = sum(item["successes"] for item in results)
    latencies = [value for item in results for value in item["latencies_ms"]]
    errors = [error for item in results for error in item["errors"]]
    abnormal_exits = [process.exitcode for process in processes if process.exitcode != 0]
    return {
        "workers": workers,
        "events_per_worker": events_per_worker,
        "attempted": expected,
        "successful_appends": successful,
        "worker_errors": errors,
        "abnormal_exit_codes": abnormal_exits,
        "elapsed_seconds": round(elapsed, 6),
        "throughput_events_per_second": round(successful / elapsed, 3) if elapsed else None,
        "append_latency_ms_p50": round(statistics.median(latencies), 6) if latencies else None,
        "append_latency_ms_p95": round(_percentile(latencies, 0.95), 6) if latencies else None,
        "database_size_bytes": database.stat().st_size if database.exists() else None,
        "verification": verification,
        "acceptance_passed": (
            successful == expected and not errors and not abnormal_exits
            and verification.get("valid") is True
            and verification.get("events_checked") == expected
        ),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workers", nargs="+", type=int, default=[2, 4, 8])
    parser.add_argument("--events-per-worker", type=int, default=100)
    parser.add_argument("--timeout-seconds", type=int, default=180)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if any(value < 1 for value in args.workers):
        parser.error("worker counts must be positive")
    if args.events_per_worker < 1 or args.timeout_seconds < 1:
        parser.error("events-per-worker and timeout-seconds must be positive")

    results: dict[str, Any] = {
        "experiment": "kee_runtime_audit_multiprocess_contention",
        "started_at_utc": datetime.now(timezone.utc).isoformat(),
        "environment": {
            "python": platform.python_version(),
            "platform": platform.platform(),
            "machine": platform.machine(),
            "cpu_count": os.cpu_count(),
            "sqlite": sqlite3.sqlite_version,
        },
        "method": {
            "database": "one file-backed SQLite database per worker-count configuration",
            "append_path": "SQLiteRuntimeAuditStore.append",
            "integrity_and_hash_verification": "enabled on every production append",
            "multiprocessing_start_method": "spawn",
            "retry_policy": "no automatic retries",
        },
        "runs": [],
    }
    with tempfile.TemporaryDirectory(prefix="kee-audit-contention-") as directory:
        root = Path(directory)
        for workers in args.workers:
            database = root / f"audit-{workers}-writers.sqlite"
            results["runs"].append(run_configuration(
                database, workers, args.events_per_worker, args.timeout_seconds
            ))
    results["completed_at_utc"] = datetime.now(timezone.utc).isoformat()
    rendered = json.dumps(results, ensure_ascii=False, indent=2, sort_keys=True)
    print(rendered)
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered + "\n", encoding="utf-8")
    return 0 if all(item["acceptance_passed"] for item in results["runs"]) else 1


if __name__ == "__main__":
    raise SystemExit(main())
