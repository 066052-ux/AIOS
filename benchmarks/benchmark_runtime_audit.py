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
import hashlib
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


def integrity_check(database: Path) -> str:
    """Run SQLite's structural integrity check without hash-chain traversal."""
    with sqlite3.connect(f"file:{database}?mode=ro", uri=True) as db:
        row = db.execute("PRAGMA integrity_check").fetchone()
    return str(row[0]) if row else "missing_result"


def verify_hash_chain_only(database: Path) -> dict[str, Any]:
    """Profile KEE's hash traversal separately from SQLite integrity_check.

    This intentionally mirrors the production hash-version rules while
    omitting PRAGMA integrity_check. It is a benchmark diagnostic, not a
    replacement for SQLiteRuntimeAuditStore.verify_chain().
    """
    with sqlite3.connect(f"file:{database}?mode=ro", uri=True) as db:
        db.row_factory = sqlite3.Row
        columns = {
            row["name"] for row in db.execute(
                "PRAGMA table_info(kee_runtime_audit)"
            ).fetchall()
        }
        has_hash_version = "hash_version" in columns
        has_idempotency = "idempotency_key" in columns
        selected = ["event_json", "previous_sha256", "event_sha256"]
        selected.append("idempotency_key" if has_idempotency else "NULL AS idempotency_key")
        selected.append("hash_version" if has_hash_version else "1 AS hash_version")
        rows = db.execute(
            f"SELECT {', '.join(selected)} FROM kee_runtime_audit ORDER BY event_id"
        ).fetchall()

    previous_hash = "0" * 64
    for index, row in enumerate(rows, start=1):
        if row["previous_sha256"] != previous_hash:
            return {"valid": False, "events_checked": index - 1,
                    "failed_event": index, "reason": "previous_hash_mismatch"}
        version = row["hash_version"]
        if version == 1:
            payload = previous_hash + row["event_json"]
        elif version == 2:
            canonical = json.dumps(
                {"event_json": row["event_json"],
                 "idempotency_key": row["idempotency_key"]},
                ensure_ascii=False, sort_keys=True, separators=(",", ":"),
                allow_nan=False,
            )
            payload = previous_hash + canonical
        else:
            return {"valid": False, "events_checked": index - 1,
                    "failed_event": index, "reason": "unsupported_hash_version"}
        digest = hashlib.sha256(payload.encode("utf-8")).hexdigest()
        if digest != row["event_sha256"]:
            return {"valid": False, "events_checked": index - 1,
                    "failed_event": index, "reason": "event_hash_mismatch"}
        previous_hash = digest
    return {"valid": True, "events_checked": len(rows), "head_sha256": previous_hash}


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
    integrity_started = time.perf_counter()
    integrity_result = integrity_check(database)
    integrity_elapsed = time.perf_counter() - integrity_started
    if integrity_result != "ok":
        raise RuntimeError(f"SQLite integrity_check failed for {event_count} events: {integrity_result}")

    hash_started = time.perf_counter()
    hash_verification = verify_hash_chain_only(database)
    hash_elapsed = time.perf_counter() - hash_started
    if hash_verification.get("valid") is not True or hash_verification.get("events_checked") != event_count:
        raise RuntimeError(f"hash-only verification failed for {event_count} events: {hash_verification}")

    verify_started = time.perf_counter()
    verification = store.verify_chain()
    verify_elapsed = time.perf_counter() - verify_started
    if verification.get("valid") is not True or verification.get("events_checked") != event_count:
        raise RuntimeError(f"production audit verification failed for {event_count} events: {verification}")
    if verification.get("head_sha256") != hash_verification.get("head_sha256"):
        raise RuntimeError("hash-only and production verification heads do not match")

    return {
        "events": event_count,
        "append_elapsed_seconds": round(append_elapsed, 6),
        "append_throughput_events_per_second": round(event_count / append_elapsed, 3),
        "append_latency_ms_p50": round(statistics.median(latencies_ms), 6),
        "append_latency_ms_p95": round(percentile(latencies_ms, 0.95), 6),
        "sqlite_integrity_check_seconds": round(integrity_elapsed, 6),
        "hash_chain_only_seconds": round(hash_elapsed, 6),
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
            "integrity_path": "PRAGMA integrity_check (read-only connection)",
            "hash_only_path": "benchmark-local implementation of KEE hash-version verification; excludes SQLite integrity_check",
            "verification_path": "SQLiteRuntimeAuditStore.verify_chain",
            "integrity_checks_enabled": True,
            "hash_chain_verification_enabled": True,
            "hash_only_profile_is_diagnostic_not_production_api": True,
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
