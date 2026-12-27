from datetime import datetime, timezone

import pytest

from kee.retention_metrics import (
    RetentionMetrics,
    RetentionMetricsError,
    run_retention_maintenance_with_metrics,
)
from kee.retention_policy import RetentionPolicy


NOW = datetime(2026, 12, 27, 12, 0, tzinfo=timezone.utc)


def policy():
    return RetentionPolicy(
        version="metrics-test-v1", max_accepted_age_seconds=300,
        max_future_skew_seconds=30, clock_error_bound_seconds=5,
        retry_recovery_seconds=600, safety_margin_seconds=20,
    )


class Replay:
    def __init__(self, inbox=0, pending=0):
        self.inbox, self.pending = inbox, pending

    def delete_received_before(self, cutoff, *, batch_size):
        count = min(self.inbox, batch_size)
        self.inbox -= count
        return count

    def delete_expired_pending_requests(self, now, *, grace_seconds, batch_size):
        count = min(self.pending, batch_size)
        self.pending -= count
        return count


class Requests:
    def __init__(self, count=0):
        self.count = count

    def delete_processed_before(self, cutoff, *, batch_size):
        count = min(self.count, batch_size)
        self.count -= count
        return count


def test_records_run_deleted_rows_and_duration():
    metrics = RetentionMetrics()
    result = run_retention_maintenance_with_metrics(
        metrics=metrics, policy=policy(),
        replay_store=Replay(inbox=3, pending=2),
        request_store=Requests(4), now=NOW, batch_size=2,
    )
    snapshot = metrics.snapshot()
    assert result["status"] == "completed"
    assert snapshot["counters"]["sync_request_cleanup_runs_total"]["completed"] == 1
    deleted = snapshot["counters"]["sync_request_cleanup_deleted_rows_total"]
    assert deleted == {"inbox_terminal": 3, "pending_requests": 2, "processed_requests": 4}
    assert snapshot["duration_seconds"]["count"] == 1
    assert snapshot["duration_seconds"]["sum"] >= 0


def test_records_backlog_and_error_status():
    metrics = RetentionMetrics()
    result = run_retention_maintenance_with_metrics(
        metrics=metrics, policy=policy(), replay_store=Replay(inbox=10),
        request_store=Requests(), now=NOW, batch_size=1,
        max_batches_per_operation=1,
    )
    assert result["status"] == "completed_with_backlog"
    assert metrics.snapshot()["counters"]["sync_request_cleanup_runs_total"]["completed_with_backlog"] == 1

    class FailingReplay(Replay):
        def delete_received_before(self, cutoff, *, batch_size):
            raise OSError("store unavailable")

    with pytest.raises(OSError):
        run_retention_maintenance_with_metrics(
            metrics=metrics, policy=policy(), replay_store=FailingReplay(),
            request_store=Requests(), now=NOW,
        )
    snapshot = metrics.snapshot()
    assert snapshot["counters"]["sync_request_cleanup_runs_total"]["failed"] == 1
    assert snapshot["counters"]["sync_request_cleanup_errors_total"]["inbox_terminal"] == 1


def test_host_supplied_observations_and_prometheus_rendering():
    metrics = RetentionMetrics()
    metrics.add_backfilled_rows(7)
    metrics.set_backlog_rows(12)
    metrics.set_null_timestamp_rows(3)
    rendered = metrics.render_prometheus()
    assert "sync_request_cleanup_backfilled_rows_total 7" in rendered
    assert "sync_request_cleanup_backlog_rows 12" in rendered
    assert "sync_request_cleanup_null_timestamp_rows 3" in rendered


@pytest.mark.parametrize("metric,label", [
    ("sync_request_cleanup_errors_total", "customer-123"),
    ("unknown_metric", "inbox_terminal"),
    ("sync_request_cleanup_runs_total", "running"),
])
def test_rejects_unknown_metric_or_high_cardinality_label(metric, label):
    with pytest.raises(RetentionMetricsError):
        RetentionMetrics().increment(metric, label=label)


@pytest.mark.parametrize("value", [-1, True, 1.5])
def test_rejects_invalid_gauge_and_counter_values(value):
    metrics = RetentionMetrics()
    with pytest.raises(RetentionMetricsError):
        metrics.set_backlog_rows(value)
