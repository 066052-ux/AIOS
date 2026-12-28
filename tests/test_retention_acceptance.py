"""Operational acceptance matrix for the composed retention runtime."""

from datetime import datetime, timezone
import sqlite3

import pytest

from kee.retention_audit import SQLiteRetentionAuditStore
from kee.retention_health import check_retention_readiness
from kee.retention_metrics import RetentionMetrics
from kee.retention_observability import run_retention_maintenance_with_observability
from kee.retention_policy import RetentionPolicy


NOW = datetime(2026, 12, 27, 12, 0, tzinfo=timezone.utc)


def make_policy():
    return RetentionPolicy(
        version="acceptance-v1", max_accepted_age_seconds=300,
        max_future_skew_seconds=30, clock_error_bound_seconds=5,
        retry_recovery_seconds=600, safety_margin_seconds=20,
    )


class ReplayStore:
    def __init__(self, inbox=0, pending=0):
        self.inbox = inbox
        self.pending = pending
        self.inbox_cutoffs = []
        self.pending_calls = []
        self.inbox_calls = 0
        self.fail_on_inbox_call = None

    def delete_received_before(self, cutoff, *, batch_size):
        self.inbox_calls += 1
        self.inbox_cutoffs.append(cutoff)
        if self.fail_on_inbox_call == self.inbox_calls:
            raise OSError("injected failure after committed batches")
        count = min(self.inbox, batch_size)
        self.inbox -= count
        return count

    def delete_expired_pending_requests(self, now, *, grace_seconds, batch_size):
        self.pending_calls.append((now, grace_seconds))
        count = min(self.pending, batch_size)
        self.pending -= count
        return count


class RequestStore:
    def __init__(self, count=0):
        self.count = count
        self.cutoffs = []

    def delete_processed_before(self, cutoff, *, batch_size):
        self.cutoffs.append(cutoff)
        count = min(self.count, batch_size)
        self.count -= count
        return count


def run(audit, metrics, replay, requests, **options):
    return run_retention_maintenance_with_observability(
        audit_store=audit, metrics=metrics, policy=make_policy(),
        replay_store=replay, request_store=requests, now=NOW, **options,
    )


def test_repeated_run_is_idempotent_and_uses_fixed_cutoffs(tmp_path):
    audit = SQLiteRetentionAuditStore(tmp_path / "audit.sqlite", max_events=200)
    metrics = RetentionMetrics()
    replay, requests = ReplayStore(inbox=5, pending=2), RequestStore(3)

    first = run(audit, metrics, replay, requests, batch_size=2, max_batches_per_operation=5)
    second = run(audit, metrics, replay, requests, batch_size=2, max_batches_per_operation=5)

    assert first["status"] == second["status"] == "completed"
    assert replay.inbox == replay.pending == requests.count == 0
    assert len(set(replay.inbox_cutoffs)) == 1
    assert len(set(requests.cutoffs)) == 1
    assert replay.inbox_cutoffs[0] == requests.cutoffs[0]
    assert len(set(replay.pending_calls)) == 1
    snapshot = metrics.snapshot()
    assert snapshot["counters"]["sync_request_cleanup_runs_total"]["completed"] == 2
    assert sum(snapshot["counters"]["sync_request_cleanup_deleted_rows_total"].values()) == 10
    events = audit.list_events(limit=200)
    assert sum(event["event_type"] == "run_succeeded" for event in events) == 2


def test_bounded_batch_limit_is_visible_as_degraded_readiness(tmp_path):
    audit = SQLiteRetentionAuditStore(tmp_path / "audit.sqlite", max_events=100)
    metrics = RetentionMetrics()
    replay, requests = ReplayStore(inbox=20), RequestStore()

    result = run(audit, metrics, replay, requests, batch_size=2, max_batches_per_operation=2)

    assert result["status"] == "completed_with_backlog"
    assert result["operations"]["inbox_terminal"]["deleted_rows"] == 4
    assert result["operations"]["inbox_terminal"]["batch_limit_reached"] is True
    assert replay.inbox == 16
    assert metrics.snapshot()["counters"]["sync_request_cleanup_deleted_rows_total"]["inbox_terminal"] == 4

    health = check_retention_readiness(
        policy=make_policy(), replay_store=replay, request_store=requests,
        audit_store=audit, metrics=metrics, last_run=result,
    )
    assert health["status"] == "degraded"
    last_run = next(item for item in health["checks"] if item["name"] == "last_run")
    assert last_run["status"] == "degraded"
    assert "exact remaining backlog is not implied" in last_run["detail"]
    assert all(item["automatic"] == "false" for item in health["recovery_guidance"])


def test_committed_batches_survive_later_batch_failure(tmp_path):
    audit = SQLiteRetentionAuditStore(tmp_path / "audit.sqlite", max_events=100)
    metrics = RetentionMetrics()
    replay, requests = ReplayStore(inbox=9), RequestStore()
    replay.fail_on_inbox_call = 3

    with pytest.raises(OSError, match="injected failure"):
        run(audit, metrics, replay, requests, batch_size=2, max_batches_per_operation=5)

    assert replay.inbox == 5
    assert requests.cutoffs == []
    events = audit.list_events(limit=100)
    succeeded = [event for event in events if event["event_type"] == "batch_succeeded"]
    failed = [event for event in events if event["event_type"] == "batch_failed"]
    assert sum(event["deleted_rows"] or 0 for event in succeeded) == 4
    assert len(failed) == 1
    snapshot = metrics.snapshot()
    assert snapshot["counters"]["sync_request_cleanup_deleted_rows_total"]["inbox_terminal"] == 4
    assert snapshot["counters"]["sync_request_cleanup_errors_total"]["inbox_terminal"] == 1
    assert snapshot["counters"]["sync_request_cleanup_runs_total"]["failed"] == 1


def test_sqlite_busy_retry_exhaustion_is_bounded_and_audited(tmp_path):
    audit = SQLiteRetentionAuditStore(tmp_path / "audit.sqlite", max_events=100)
    metrics = RetentionMetrics()
    sleeps = []

    class LockedReplay(ReplayStore):
        def delete_received_before(self, cutoff, *, batch_size):
            self.inbox_calls += 1
            raise sqlite3.OperationalError("database is locked")

    replay = LockedReplay()
    with pytest.raises(sqlite3.OperationalError, match="database is locked"):
        run(
            audit, metrics, replay, RequestStore(),
            max_retries=2, retry_base_seconds=0.01,
            sleep=sleeps.append, jitter=lambda low, high: low,
        )

    assert replay.inbox_calls == 3
    assert len(sleeps) == 2
    assert metrics.snapshot()["counters"]["sync_request_cleanup_runs_total"]["failed"] == 1
    events = audit.list_events(limit=100)
    assert any(event["event_type"] == "batch_failed" for event in events)
    assert any(event["event_type"] == "run_failed" for event in events)


def test_absent_and_unknown_observations_are_not_reported_healthy():
    replay, requests = ReplayStore(), RequestStore()
    health = check_retention_readiness(
        policy=make_policy(), replay_store=replay, request_store=requests,
        last_run={"status": "unrecognized"},
    )
    statuses = {item["name"]: item["status"] for item in health["checks"]}
    assert statuses["audit_store"] == "not_configured"
    assert statuses["metrics"] == "not_configured"
    assert statuses["last_run"] == "unknown"
    assert statuses["audit_store"] != "healthy"
    assert statuses["metrics"] != "healthy"
    assert statuses["last_run"] != "healthy"
    assert any("not_configured or unknown" in item for item in health["limitations"])


def test_audit_and_metrics_failures_are_independently_isolated():
    class BrokenAudit:
        def record_event(self, **kwargs):
            raise OSError("audit unavailable")

    class BrokenMetrics(RetentionMetrics):
        def increment(self, metric, *, label, amount=1):
            raise RuntimeError("metrics unavailable")

        def observe_duration(self, seconds):
            raise RuntimeError("metrics unavailable")

    replay, requests = ReplayStore(inbox=3), RequestStore()
    result = run(BrokenAudit(), BrokenMetrics(), replay, requests)

    assert replay.inbox == 0
    assert result["status"] == "completed"
    assert result["audit"]["status"] == "degraded"
    assert result["metrics"]["status"] == "degraded"
    assert result["observability"] == {
        "audit_status": "degraded", "metrics_status": "degraded",
    }
