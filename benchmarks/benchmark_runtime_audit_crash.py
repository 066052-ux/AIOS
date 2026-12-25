#!/usr/bin/env python3
"""Deterministic process-crash boundary probe for the KEE audit ledger.

This probe kills a spawned writer at two explicit synchronization points:
before its first append is allowed to start, and after append() has returned
but before the process exits. It does NOT claim to kill SQLite between INSERT
and COMMIT; that requires an instrumented transaction-level failpoint.

Run:
    python benchmarks/benchmark_runtime_audit_crash.py
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import multiprocessing as mp
import os
from pathlib import Path
import platform
import signal
import sqlite3
import tempfile
import time
from typing import Any

from kee.agent_runtime import SQLiteRuntimeAuditStore


def _paused_writer(database: str, mode: str, connection: Any) -> None:
    store = SQLiteRuntimeAuditStore(database)
    connection.send({"state": "ready", "mode": mode})
    if connection.recv() != "continue":
        return
    if mode == "after_commit":
        store.append(
            {"event": "crash_probe_committed", "created_at": "2026-01-01T00:00:00Z"},
            idempotency_key="crash-probe-committed",
        )
        connection.send({"state": "committed", "mode": mode})
    # Keep the process alive at the selected boundary until the parent kills it.
    connection.recv()


def _kill_at_boundary(database: Path, mode: str, timeout: int) -> dict[str, Any]:
    context = mp.get_context("spawn")
    parent, child = context.Pipe(duplex=True)
    process = context.Process(
        target=_paused_writer, args=(str(database), mode, child),
        name=f"kee-audit-crash-{mode}",
    )
    process.start()
    child.close()
    started = time.perf_counter()
    try:
        if not parent.poll(timeout):
            raise TimeoutError(f"writer did not reach ready boundary: {mode}")
        ready = parent.recv()
        if ready != {"state": "ready", "mode": mode}:
            raise RuntimeError(f"unexpected writer readiness message: {ready!r}")
        if mode == "after_commit":
            parent.send("continue")
            if not parent.poll(timeout):
                raise TimeoutError("writer did not acknowledge committed append")
            committed = parent.recv()
            if committed != {"state": "committed", "mode": mode}:
                raise RuntimeError(f"unexpected commit message: {committed!r}")
            expected_events = 1
        else:
            # The child is blocked before append() is invoked.
            expected_events = 0

        os.kill(process.pid, signal.SIGKILL)
        process.join(timeout)
        if process.is_alive():
            process.kill()
            process.join()
        elapsed = time.perf_counter() - started

        # Reopen only after the killed writer has exited; no live writer remains.
        with sqlite3.connect(str(database)) as db:
            integrity = db.execute("PRAGMA integrity_check").fetchone()
        verification = SQLiteRuntimeAuditStore(database).verify_chain()
        observed = verification.get("events_checked")
        passed = (
            process.exitcode == -signal.SIGKILL
            and integrity is not None and integrity[0] == "ok"
            and verification.get("valid") is True
            and observed == expected_events
        )
        return {
            "mode": mode,
            "expected_committed_events": expected_events,
            "observed_events": observed,
            "process_exit_code": process.exitcode,
            "sqlite_integrity_check": integrity[0] if integrity else None,
            "verification": verification,
            "elapsed_seconds": round(elapsed, 6),
            "acceptance_passed": passed,
        }
    finally:
        parent.close()
        if process.is_alive():
            process.kill()
            process.join()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--timeout-seconds", type=int, default=30)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.timeout_seconds < 1:
        parser.error("timeout-seconds must be positive")

    result: dict[str, Any] = {
        "experiment": "kee_runtime_audit_process_crash_boundaries",
        "started_at_utc": datetime.now(timezone.utc).isoformat(),
        "environment": {
            "python": platform.python_version(),
            "platform": platform.platform(),
            "machine": platform.machine(),
            "cpu_count": os.cpu_count(),
            "sqlite": sqlite3.sqlite_version,
        },
        "method": {
            "termination": "SIGKILL of spawned child process",
            "synchronization": "bidirectional pipe acknowledgements",
            "writer_path": "SQLiteRuntimeAuditStore.append",
            "integrity_checks": "SQLite integrity_check and production verify_chain after process exit",
            "scope_limit": "does not terminate inside SQLite INSERT/COMMIT; no transaction-level failpoint is installed",
        },
        "runs": [],
    }
    with tempfile.TemporaryDirectory(prefix="kee-audit-crash-") as directory:
        root = Path(directory)
        result["runs"].append(_kill_at_boundary(root / "before-append.sqlite", "before_append", args.timeout_seconds))
        result["runs"].append(_kill_at_boundary(root / "after-commit.sqlite", "after_commit", args.timeout_seconds))
    result["completed_at_utc"] = datetime.now(timezone.utc).isoformat()
    rendered = json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True)
    print(rendered)
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered + "\n", encoding="utf-8")
    return 0 if all(run["acceptance_passed"] for run in result["runs"]) else 1


if __name__ == "__main__":
    raise SystemExit(main())
