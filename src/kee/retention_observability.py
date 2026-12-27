"""Combined audit and metrics wrapper for retention maintenance."""
from __future__ import annotations

import time
from datetime import datetime
from typing import Callable

from .retention_audit import run_retention_maintenance_with_audit
from .retention_metrics import RetentionMetrics, RetentionMetricsError


_OPERATIONS = {
    "delete_received_before": "inbox_terminal",
    "delete_expired_pending_requests": "pending_requests",
    "delete_processed_before": "processed_requests",
}


class _ObservedStoreProxy:
    """Record per-operation metrics while preserving the wrapped store contract."""

    def __init__(self, wrapped: object, metrics: RetentionMetrics, errors: list[int]):
        self._wrapped = wrapped
        self._metrics = metrics
        self._errors = errors

    def __getattr__(self, name: str):
        target = getattr(self._wrapped, name)
        operation = _OPERATIONS.get(name)
        if operation is None or not callable(target):
            return target

        def observed_call(*args, **kwargs):
            try:
                deleted = target(*args, **kwargs)
            except Exception:
                try:
                    self._metrics.increment(
                        "sync_request_cleanup_errors_total", label=operation
                    )
                except Exception:
                    self._errors[0] += 1
                raise
            amount = (
                deleted if isinstance(deleted, int)
                and not isinstance(deleted, bool) and deleted >= 0 else 0
            )
            try:
                self._metrics.increment(
                    "sync_request_cleanup_deleted_rows_total",
                    label=operation, amount=amount,
                )
            except Exception:
                self._errors[0] += 1
            return deleted

        return observed_call


def _safe_record(metrics: RetentionMetrics, errors: list[int], callback: Callable[[], None]) -> None:
    try:
        callback()
    except Exception:
        errors[0] += 1


def run_retention_maintenance_with_observability(
    *,
    audit_store: object,
    metrics: RetentionMetrics,
    policy,
    replay_store: object,
    request_store: object,
    now: datetime,
    **maintenance_options,
) -> dict[str, object]:
    """Run retention maintenance with audit and metrics in one composed call.

    Audit and metrics remain best-effort observers: neither observer failure is
    allowed to suppress the cleanup result or replace a cleanup exception.
    Store operations are audited and measured once at the wrapped operation
    boundary. Metrics are process-local; audit durability follows its store.
    """
    if not isinstance(metrics, RetentionMetrics):
        raise RetentionMetricsError("metrics must be a RetentionMetrics instance")

    metric_errors = [0]
    started = time.monotonic()
    try:
        result = run_retention_maintenance_with_audit(
            audit_store=audit_store,
            policy=policy,
            replay_store=_ObservedStoreProxy(replay_store, metrics, metric_errors),
            request_store=_ObservedStoreProxy(request_store, metrics, metric_errors),
            now=now,
            **maintenance_options,
        )
    except Exception:
        _safe_record(
            metrics, metric_errors,
            lambda: metrics.increment("sync_request_cleanup_runs_total", label="failed"),
        )
        _safe_record(
            metrics, metric_errors,
            lambda: metrics.observe_duration(max(0.0, time.monotonic() - started)),
        )
        raise

    elapsed = max(0.0, time.monotonic() - started)
    status = str(result["status"])
    _safe_record(
        metrics, metric_errors,
        lambda: metrics.increment("sync_request_cleanup_runs_total", label=status),
    )
    _safe_record(
        metrics, metric_errors,
        lambda: metrics.observe_duration(elapsed),
    )
    result["metrics"] = {
        "status": "degraded" if metric_errors[0] else "complete",
        "write_errors": metric_errors[0],
        "duration_seconds": elapsed,
    }
    result["observability"] = {
        "audit_status": result["audit"]["status"],
        "metrics_status": result["metrics"]["status"],
    }
    return result


__all__ = ["run_retention_maintenance_with_observability"]
