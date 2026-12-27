from datetime import datetime, timezone

import pytest

from kee.retention_audit import SQLiteRetentionAuditStore
from kee.retention_health import check_retention_readiness
from kee.retention_metrics import RetentionMetrics
from kee.retention_observability import run_retention_maintenance_with_observability
from kee.retention_policy import RetentionPolicy


NOW = datetime(2026, 12, 27, 12, 0, tzinfo=timezone.utc)


def policy():
    return RetentionPolicy(
        version="observability-test-v1", max_accepted_age_seconds=300,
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


def test_composes_audit_metrics_and_readiness_from_one_run(tmp_path):
    audit = SQLiteRetentionAuditStore(tmp_path / "audit.sqlite", max_events=100)
    metrics = RetentionMetrics()
    replay, requests = Replay(inbox=5, pending=2), Requests(3)

    result = run_retention_maintenance_with_observability(
        audit_store=audit, metrics=metrics, policy=policy(),
        replay_store=replay, request_store=requests, now=NOW,
        batch_size=2, max_batches_per_operation=5,
    )

    assert result["status"] == "completed"
    assert result["audit"]["status"] == "complete"
    assert result["metrics"]["status"] == "complete"
    assert result["observability"] == {
        "audit_status": "complete", "metrics_status": "complete",
    }
    snapshot = metrics.snapshot()
    assert snapshot["counters"]["sync_request_cleanup_runs_total"]["completed"] == 1
    assert snapshot["counters"]["sync_request_cleanup_deleted_rows_total"] == {
        "inbox_terminal": 5, "pending_requests": 2, "processed_requests": 3,
    }
    events = audit.list_events(limit=100)
    assert any(event["event_type"] == "run_succeeded" for event in events)
    assert sum(event["deleted_rows"] or 0 for event in events
               if event["event_type"] == "batch_succeeded") == 10

    readiness = check_retention_readiness(
        policy=policy(), replay_store=replay, request_store=requests,
        audit_store=audit, metrics=metrics, last_run=result,
    )
    assert readiness["status"] == "ready"
    statuses = {item["name"]: item["status"] for item in readiness["checks"]}
    assert statuses["audit_store"] == "healthy"
    assert statuses["metrics"] == "healthy"
    assert statuses["last_run"] == "healthy"


def test_cleanup_failure_is_audited_and_counted_then_original_error_survives(tmp_path):
    audit = SQLiteRetentionAuditStore(tmp_path / "audit.sqlite", max_events=100)
    metrics = RetentionMetrics()

    class FailingReplay(Replay):
        def delete_received_before(self, cutoff, *, batch_size):
            raise OSError("private storage error")

    with pytest.raises(OSError, match="private storage error"):
        run_retention_maintenance_with_observability(
            audit_store=audit, metrics=metrics, policy=policy(),
            replay_store=FailingReplay(), request_store=Requests(),
            now=NOW,
        )

    snapshot = metrics.snapshot()
    assert snapshot["counters"]["sync_request_cleanup_runs_total"]["failed"] == 1
    assert snapshot["counters"]["sync_request_cleanup_errors_total"]["inbox_terminal"] == 1
    events = audit.list_events(limit=100)
    assert any(event["event_type"] == "batch_failed" for event in events)
    assert any(event["event_type"] == "run_failed" for event in events)


def test_audit_failure_does_not_block_cleanup_or_metrics(tmp_path):
    class BrokenAudit:
        def record_event(self, **kwargs):
            raise OSError("audit storage unavailable")

    metrics = RetentionMetrics()
    replay = Replay(inbox=1)
    result = run_retention_maintenance_with_observability(
        audit_store=BrokenAudit(), metrics=metrics, policy=policy(),
        replay_store=replay, request_store=Requests(), now=NOW,
    )
    assert replay.inbox == 0
    assert result["audit"]["status"] == "degraded"
    assert result["metrics"]["status"] == "complete"
    assert metrics.snapshot()["counters"]["sync_request_cleanup_runs_total"]["completed"] == 1


def test_metrics_failure_does_not_block_cleanup(tmp_path):
    class BrokenMetrics(RetentionMetrics):
        def increment(self, metric, *, label, amount=1):
            raise RuntimeError("metrics unavailable")

        def observe_duration(self, seconds):
            raise RuntimeError("metrics unavailable")

    audit = SQLiteRetentionAuditStore(tmp_path / "audit.sqlite", max_events=100)
    metrics = BrokenMetrics()
    replay = Replay(inbox=2)
    result = run_retention_maintenance_with_observability(
        audit_store=audit, metrics=metrics, policy=policy(),
        replay_store=replay, request_store=Requests(), now=NOW,
    )
    assert replay.inbox == 0
    assert result["status"] == "completed"
    assert result["metrics"]["status"] == "degraded"
    assert result["metrics"]["write_errors"] >= 1
