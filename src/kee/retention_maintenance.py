"""Host-invoked, bounded retention maintenance orchestration.

This module deliberately does not create threads, timers, daemons or distributed
leases. The embedding host owns invocation cadence and process lifecycle.
"""
from __future__ import annotations

import random
import sqlite3
import time
from datetime import datetime, timedelta, timezone
from typing import Callable

from .retention_policy import RetentionPolicy, RetentionPolicyError, _utc_datetime


class RetentionMaintenanceError(RuntimeError):
    """Raised when maintenance configuration or execution is invalid."""


def _positive_int(value: object, field: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise RetentionMaintenanceError(f"{field} must be a positive integer")
    return value


def _nonnegative_number(value: object, field: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or value < 0:
        raise RetentionMaintenanceError(f"{field} must be a non-negative number")
    return float(value)


def _retryable(exc: BaseException) -> bool:
    return isinstance(exc, sqlite3.OperationalError) and any(
        token in str(exc).lower() for token in ("database is locked", "database is busy", "locked", "busy")
    )


def _run_with_retry(
    operation: Callable[[], int], *, max_retries: int,
    retry_base_seconds: float, sleep: Callable[[float], None],
    jitter: Callable[[float, float], float],
) -> int:
    attempt = 0
    while True:
        try:
            return operation()
        except Exception as exc:
            if not _retryable(exc) or attempt >= max_retries:
                raise
            delay = retry_base_seconds * (2 ** attempt)
            sleep(jitter(delay * 0.5, delay * 1.5))
            attempt += 1


def run_retention_maintenance(
    *,
    policy: RetentionPolicy,
    replay_store: object,
    request_store: object,
    now: datetime,
    batch_size: int = 500,
    max_batches_per_operation: int = 10,
    batch_pause_seconds: float = 0.0,
    max_retries: int = 3,
    retry_base_seconds: float = 0.1,
    sleep: Callable[[float], None] = time.sleep,
    jitter: Callable[[float, float], float] = random.uniform,
) -> dict[str, object]:
    """Run bounded batches using one immutable cutoff snapshot.

    Each store API owns its own SQLite transaction. Earlier committed batches
    remain committed if a later batch fails; rerunning with the same or a newer
    policy snapshot is safe. This function is synchronous and host-invoked.
    """
    if not isinstance(policy, RetentionPolicy):
        raise RetentionMaintenanceError("policy must be a RetentionPolicy")
    batch_size = _positive_int(batch_size, "batch_size")
    max_batches_per_operation = _positive_int(max_batches_per_operation, "max_batches_per_operation")
    max_retries = _positive_int(max_retries + 1, "max_retries") - 1 if (
        isinstance(max_retries, int) and not isinstance(max_retries, bool) and max_retries >= 0
    ) else (_ for _ in ()).throw(RetentionMaintenanceError("max_retries must be a non-negative integer"))
    pause = _nonnegative_number(batch_pause_seconds, "batch_pause_seconds")
    retry_base = _nonnegative_number(retry_base_seconds, "retry_base_seconds")
    current = _utc_datetime(now, "now")
    cutoffs = policy.calculate_cutoffs(current)
    now_text = current.isoformat(timespec="microseconds").replace("+00:00", "Z")

    required = (
        (replay_store, "delete_received_before"),
        (replay_store, "delete_expired_pending_requests"),
        (request_store, "delete_processed_before"),
    )
    for store, method in required:
        if not callable(getattr(store, method, None)):
            raise RetentionMaintenanceError(f"store does not implement {method}")

    operations: dict[str, tuple[Callable[[], int], int, int]] = {
        "inbox_terminal": (
            lambda: replay_store.delete_received_before(cutoffs.inbox_received_before, batch_size=batch_size),
            0, 0,
        ),
        "pending_requests": (
            lambda: replay_store.delete_expired_pending_requests(
                now_text, grace_seconds=cutoffs.pending_grace_seconds, batch_size=batch_size
            ),
            0, 0,
        ),
        "processed_requests": (
            lambda: request_store.delete_processed_before(cutoffs.inbox_received_before, batch_size=batch_size),
            0, 0,
        ),
    }
    results: dict[str, dict[str, object]] = {}
    for name, (operation, _, _) in operations.items():
        deleted_total = 0
        batches = 0
        exhausted = False
        while batches < max_batches_per_operation:
            deleted = _run_with_retry(
                operation, max_retries=max_retries,
                retry_base_seconds=retry_base, sleep=sleep, jitter=jitter,
            )
            if isinstance(deleted, bool) or not isinstance(deleted, int) or deleted < 0 or deleted > batch_size:
                raise RetentionMaintenanceError(f"{name} cleanup returned an invalid deletion count")
            batches += 1
            deleted_total += deleted
            if deleted == 0:
                break
            if batches < max_batches_per_operation and pause:
                sleep(pause)
        else:
            exhausted = True
        results[name] = {
            "deleted_rows": deleted_total,
            "batches": batches,
            "batch_limit_reached": exhausted,
        }

    return {
        "status": "completed_with_backlog" if any(v["batch_limit_reached"] for v in results.values()) else "completed",
        "policy_version": policy.version,
        "calculated_at": cutoffs.calculated_at,
        "inbox_received_before": cutoffs.inbox_received_before,
        "pending_grace_seconds": cutoffs.pending_grace_seconds,
        "batch_size": batch_size,
        "max_batches_per_operation": max_batches_per_operation,
        "operations": results,
        "limitations": [
            "The host owns scheduling, process lifecycle and single-worker coordination.",
            "Each cleanup batch is a separate store transaction; earlier batches remain committed after later failure.",
            "SQLite writer locks coordinate only processes sharing the same database file.",
            "No cross-host distributed lock, persistent scheduler, audit log or metrics exporter is provided.",
            "Replay-store legacy NULL timestamp backfill may process a larger backlog inside a store transaction.",
        ],
    }


__all__ = ["RetentionMaintenanceError", "run_retention_maintenance"]
