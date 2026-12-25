#!/usr/bin/env python3
"""Transaction-internal crash probe using SQLite's test-process trace callback.

The callback SIGKILLs the child immediately before the selected SQL statement
is executed. In the after-insert case, SQLite has executed INSERT and invokes
the callback for COMMIT; killing there leaves the INSERT uncommitted.
This is a test harness only: no production failpoint or runtime code change.
"""
from __future__ import annotations

import argparse
import json
import multiprocessing as mp
import os
from pathlib import Path
import signal
import sqlite3
import tempfile
import time
from typing import Any

from kee.agent_runtime import SQLiteRuntimeAuditStore


def _crashing_writer(database: str, mode: str, connection: Any) -> None:
    store = SQLiteRuntimeAuditStore(database)
    original_connect = store._connect

    def connect_with_trace() -> sqlite3.Connection:
        db = original_connect()

        def failpoint(statement: str) -> None:
            normalized = " ".join(statement.strip().upper().split())
            if mode == "before_insert" and normalized.startswith("INSERT INTO KEE_RUNTIME_AUDIT"):
                os.kill(os.getpid(), signal.SIGKILL)
            if mode == "after_insert_before_commit" and normalized == "COMMIT":
                os.kill(os.getpid(), signal.SIGKILL)

        db.set_trace_callback(failpoint)
        return db

    store._connect = connect_with_trace  # type: ignore[method-assign]
    connection.send({"state": "ready", "mode": mode})
    if connection.recv() != "append":
        return
    store.append(
        {"event": "transaction_crash_probe", "mode": mode, "created_at": "2026-01-01T00:00:00Z"},
        idempotency_key=f"transaction-crash-{mode}",
    )
    connection.send({"state": "unexpected_append_return"})


def _run_case(database: Path, mode: str, timeout: int) -> dict[str, Any]:
    # Preserve a known-good prefix so the test verifies rollback without
    # discarding previously committed audit history.
    seed = SQLiteRuntimeAuditStore(database)
    seed.append({"event": "seed", "created_at": "2026-01-01T00:00:00Z"}, idempotency_key="seed")
    context = mp.get_context("spawn")
    parent, child = context.Pipe(duplex=True)
    process = context.Process(target=_crashing_writer, args=(str(database), mode, child))
    process.start()
    child.close()
    started = time.perf_counter()
    try:
        if not parent.poll(timeout):
            raise TimeoutError(f"child did not initialize for {mode}")
        ready = parent.recv()
        if ready != {"state": "ready", "mode": mode}:
            raise RuntimeError(f"unexpected child state: {ready!r}")
        parent.send("append")
        process.join(timeout)
        if process.is_alive():
            process.kill()
            process.join()
            raise TimeoutError(f"transaction failpoint was not reached: {mode}")
        with sqlite3.connect(str(database)) as db:
            sqlite_status = db.execute("PRAGMA integrity_check").fetchone()[0]
            count = db.execute("SELECT COUNT(*) FROM kee_runtime_audit").fetchone()[0]
        verification = SQLiteRuntimeAuditStore(database).verify_chain()
        passed = (
            process.exitcode == -signal.SIGKILL
            and sqlite_status == "ok"
            and count == 1
            and verification.get("valid") is True
            and verification.get("events_checked") == 1
        )
        return {
            "mode": mode,
            "process_exit_code": process.exitcode,
            "expected_events": 1,
            "observed_events": count,
            "sqlite_integrity_check": sqlite_status,
            "verification": verification,
            "elapsed_seconds": round(time.perf_counter() - started, 6),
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
    result = {
        "experiment": "kee_runtime_audit_transaction_internal_crash",
        "method": "spawned child; SQLite trace callback sends SIGKILL before INSERT or COMMIT statement execution",
        "scope_limit": "tests process termination at SQL statement boundaries; not power-loss, kernel crash, filesystem failure, or physical storage failure",
        "runs": [],
    }
    with tempfile.TemporaryDirectory(prefix="kee-audit-tx-crash-") as directory:
        root = Path(directory)
        for mode in ("before_insert", "after_insert_before_commit"):
            result["runs"].append(_run_case(root / f"{mode}.sqlite", mode, args.timeout_seconds))
    rendered = json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True)
    print(rendered)
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered + "\n", encoding="utf-8")
    return 0 if all(run["acceptance_passed"] for run in result["runs"]) else 1


if __name__ == "__main__":
    raise SystemExit(main())
