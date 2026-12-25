#!/usr/bin/env python3
"""Reproducible scalability benchmark for the KEE SQLite runtime audit store.

Run from a source checkout after installing the project:
    python benchmarks/benchmark_runtime_audit.py --sizes 1000 10000 100000

This benchmark intentionally exercises the production append() and
verify_chain() paths. It does not weaken integrity checks or alter the schema.
No performance claim should be made until the emitted JSON is captured from a
named, reproducible environment.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import platform
import statistics
import sqlite3
import sys
import tempfile
import time
from typing import Any

from kee.agent_runtime import SQLiteRuntimeAuditStore


def percentile(values: list[float], quantile: float) -> float:
    """Return a nearest-rank percentile in milliseconds."""
    if not values:
        raise ValueError("percentile requires at least one sample")
    ordered = sorted(values)
    index = max(0, min(len(ordered) - 1, int((len(ordered) * quantile + 0.999999)) - 1))
    return ordered[index]


def benchmark_size(event_count: int, root: Path) -> dict[str, Any]:
    database = root / f"audit-{event_count}.sqlite"
    store = SQLiteRuntimeAuditStore(database)
    latencies_ms: list[float] = []
    started = time.perf_counter()

    for index in range(event_count):
        event = {
            "event": "benchmark_append",
            "sequence": index,
            "created_at": "2026-01-01T00:00:00+00:00",
            "payload": {"kind": "synthetic", "value": index},
        }
        append_started = time.perf_counter_ns()
        store.append(event, idempotency_key=f"benchmark-{event_count}-{index}")
        latencies_ms.append((time.perf_counter_ns() - append_started) / 1_000_000)

    append_elapsed = time.perf_counter() - started
    verify_started = time.perf_counter()
    verification = store.verify_chain()
    verify_elapsed = time.perf_counter() - verify_started
    if verification.get("valid") is not True or verification.get("events_checked") != event_count:
        raise RuntimeError(f"audit verification failed for {event_count} events: {verification}")

    return {
        "events": event_count,
        "append_elapsed_seconds": round(append_elapsed, 6),
        "append_throughput_events_per_second": round(event_count / append_elapsed, 3),
        "append_latency_ms_p50": round(statistics.median(latencies_ms), 6),
        "append_latency_ms_p95": round(percentile(latencies_ms, 0.95), 6),
        "verify_chain_seconds": round(verify_elapsed, 6),
        "database_size_bytes": database.stat().st_size,
        "verified_events": verification["events_checked"],
        "verified_head_sha256": verification["head_sha256"],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--sizes", nargs="+", type=int, default=[1000, 10000, 100000],
        help="event counts to benchmark (default: 1000 10000 100000)",
    )
    parser.add_argument(
        "--output", type=Path,
        help="optional JSON output path; stdout is always emitted",
    )
    args = parser.parse_args()
    if any(size <= 0 for size in args.sizes):
        parser.error("all event counts must be positive integers")

    results = {
        "benchmark": "kee_runtime_audit_append_scalability",
        "started_at_utc": datetime.now(timezone.utc).isoformat(),
        "environment": {
            "python": sys.version,
            "implementation": platform.python_implementation(),
            "platform": platform.platform(),
            "machine": platform.machine(),
            "processor": platform.processor(),
            "cpu_count": os.cpu_count(),
            "sqlite": sqlite3.sqlite_version,
        },
        "method": {
            "append_path": "SQLiteRuntimeAuditStore.append",
            "verification_path": "SQLiteRuntimeAuditStore.verify_chain",
            "integrity_checks_enabled": True,
            "hash_chain_verification_enabled": True,
            "latency_unit": "milliseconds",
            "percentile_method": "nearest-rank",
        },
        "runs": [],
    }

    with tempfile.TemporaryDirectory(prefix="kee-audit-benchmark-") as directory:
        root = Path(directory)
        for size in args.sizes:
            results["runs"].append(benchmark_size(size, root))

    results["completed_at_utc"] = datetime.now(timezone.utc).isoformat()
    rendered = json.dumps(results, ensure_ascii=False, indent=2, sort_keys=True)
    print(rendered)
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
