"""Dependency-free, low-cardinality retention maintenance metrics."""

from __future__ import annotations

from collections import defaultdict
from threading import RLock
import time
from typing import Callable

from .retention_maintenance import run_retention_maintenance


class RetentionMetricsError(ValueError):
    """Raised for invalid metric names, labels, or observations."""


_OPERATIONS = ("inbox_terminal", "pending_requests", "processed_requests")
_RUN_STATUSES = ("completed", "completed_with_backlog", "failed")


def _nonnegative_int(value: object, field: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise RetentionMetricsError(f"{field} must be a non-negative integer")
    return value


class RetentionMetrics:
    """Thread-safe in-memory metrics collector.

    It has no network exporter, background thread, persistence, or external
    dependency. Hosts may scrape snapshots or render Prometheus text themselves.
    Labels are fixed enums; caller-provided IDs and arbitrary strings are rejected.
    """

    def __init__(self) -> None:
        self._lock = RLock()
        self._counters: dict[tuple[str, str], int] = defaultdict(int)
        self._gauges: dict[str, int] = {
            "sync_request_cleanup_backlog_rows": 0,
            "sync_request_cleanup_null_timestamp_rows": 0,
        }
        self._duration_count = 0
        self._duration_sum = 0.0
        self._duration_max = 0.0

    def increment(self, metric: str, *, label: str, amount: int = 1) -> None:
        amount = _nonnegative_int(amount, "amount")
        allowed = {
            "sync_request_cleanup_runs_total": _RUN_STATUSES,
            "sync_request_cleanup_deleted_rows_total": _OPERATIONS,
            "sync_request_cleanup_errors_total": _OPERATIONS,
        }
        if metric not in allowed or label not in allowed[metric]:
            raise RetentionMetricsError("metric or low-cardinality label is unsupported")
        with self._lock:
            self._counters[(metric, label)] += amount

    def observe_duration(self, seconds: float) -> None:
        if isinstance(seconds, bool) or not isinstance(seconds, (int, float)) or seconds < 0:
            raise RetentionMetricsError("duration must be a non-negative number")
        value = float(seconds)
        with self._lock:
            self._duration_count += 1
            self._duration_sum += value
            self._duration_max = max(self._duration_max, value)

    def add_backfilled_rows(self, amount: int) -> None:
        """Add an authoritative backfill count supplied by an instrumented host/store."""
        amount = _nonnegative_int(amount, "amount")
        with self._lock:
            self._counters[("sync_request_cleanup_backfilled_rows_total", "")] += amount

    def set_backlog_rows(self, amount: int) -> None:
        """Set an authoritative eligible-backlog gauge supplied by the host/store."""
        amount = _nonnegative_int(amount, "amount")
        with self._lock:
            self._gauges["sync_request_cleanup_backlog_rows"] = amount

    def set_null_timestamp_rows(self, amount: int) -> None:
        """Set an authoritative NULL-timestamp gauge supplied by the host/store."""
        amount = _nonnegative_int(amount, "amount")
        with self._lock:
            self._gauges["sync_request_cleanup_null_timestamp_rows"] = amount

    def snapshot(self) -> dict[str, object]:
        with self._lock:
            counters = {
                metric: {
                    label: value for (name, label), value in self._counters.items()
                    if name == metric
                }
                for metric in (
                    "sync_request_cleanup_runs_total",
                    "sync_request_cleanup_deleted_rows_total",
                    "sync_request_cleanup_errors_total",
                )
            }
            counters["sync_request_cleanup_backfilled_rows_total"] = {
                "": self._counters[("sync_request_cleanup_backfilled_rows_total", "")]
            }
            return {
                "counters": counters,
                "duration_seconds": {
                    "count": self._duration_count,
                    "sum": self._duration_sum,
                    "max": self._duration_max,
                },
                "gauges": dict(self._gauges),
            }

    def render_prometheus(self) -> str:
        """Render a minimal Prometheus text exposition with fixed labels."""
        snapshot = self.snapshot()
        lines = []
        for metric, labels in snapshot["counters"].items():
            for label, value in sorted(labels.items()):
                if label:
                    lines.append(f'{metric}{{operation="{label}"}} {value}')
                else:
                    lines.append(f"{metric} {value}")
        duration = snapshot["duration_seconds"]
        lines.extend([
            f"sync_request_cleanup_duration_seconds_count {duration['count']}",
            f"sync_request_cleanup_duration_seconds_sum {duration['sum']}",
            f"sync_request_cleanup_duration_seconds_max {duration['max']}",
        ])
        for metric, value in sorted(snapshot["gauges"].items()):
            lines.append(f"{metric} {value}")
        return "\n".join(lines) + "\n"


class _MetricsStoreProxy:
    _METHODS = {
        "delete_received_before": "inbox_terminal",
        "delete_expired_pending_requests": "pending_requests",
        "delete_processed_before": "processed_requests",
    }

    def __init__(self, wrapped: object, metrics: RetentionMetrics):
        self._wrapped = wrapped
        self._metrics = metrics

    def __getattr__(self, name: str):
        target = getattr(self._wrapped, name)
        operation = self._METHODS.get(name)
        if operation is None or not callable(target):
            return target

        def measured_call(*args, **kwargs):
            try:
                deleted = target(*args, **kwargs)
            except Exception:
                try:
                    self._metrics.increment("sync_request_cleanup_errors_total", label=operation)
                except Exception:
                    pass
                raise
            try:
                self._metrics.increment(
                    "sync_request_cleanup_deleted_rows_total",
                    label=operation,
                    amount=deleted if isinstance(deleted, int) and not isinstance(deleted, bool) and deleted >= 0 else 0,
                )
            except Exception:
                pass
            return deleted

        return measured_call


def run_retention_maintenance_with_metrics(
    *, metrics: RetentionMetrics, policy, replay_store: object,
    request_store: object, now, **maintenance_options,
) -> dict[str, object]:
    """Run maintenance while recording metrics; metric failures never block cleanup."""
    if not isinstance(metrics, RetentionMetrics):
        raise RetentionMetricsError("metrics must be a RetentionMetrics instance")
    started = time.monotonic()
    try:
        result = run_retention_maintenance(
            policy=policy,
            replay_store=_MetricsStoreProxy(replay_store, metrics),
            request_store=_MetricsStoreProxy(request_store, metrics),
            now=now,
            **maintenance_options,
        )
    except Exception:
        try:
            metrics.increment("sync_request_cleanup_runs_total", label="failed")
            metrics.observe_duration(max(0.0, time.monotonic() - started))
        except Exception:
            pass
        raise
    elapsed = max(0.0, time.monotonic() - started)
    status = str(result["status"])
    try:
        metrics.increment("sync_request_cleanup_runs_total", label=status)
        metrics.observe_duration(elapsed)
    except Exception:
        pass
    result["metrics"] = {
        "recorded": True,
        "duration_seconds": elapsed,
        "status": status,
    }
    return result


__all__ = [
    "RetentionMetricsError",
    "RetentionMetrics",
    "run_retention_maintenance_with_metrics",
]
