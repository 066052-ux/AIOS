from datetime import datetime, timezone
import sqlite3

import pytest

from kee.retention_audit import (
    RetentionAuditError,
    SQLiteRetentionAuditStore,
    run_retention_maintenance_with_audit,
)
from kee.retention_policy import RetentionPolicy


NOW = datetime(2026, 12, 27, 12, 0, tzinfo=timezone.utc)


def make_policy():
    return RetentionPolicy(
        version="audit-test-v1", max_accepted_age_seconds=300,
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


def test_audits_run_and_each_batch_without_sensitive_columns(tmp_path):
    audit = SQLiteRetentionAuditStore(tmp_path / "audit.sqlite", max_events=100)
    result = run_retention_maintenance_with_audit(
        audit_store=audit, policy=make_policy(),
        replay_store=Replay(inbox=5, pending=2), request_store=Requests(3),
        now=NOW, batch_size=2, max_batches_per_operation=5,
    )
    assert result["status"] == "completed"
    assert result["audit"]["status"] == "complete"
    events = audit.list_events(limit=100)
    assert events[0]["event_type"] == "run_succeeded"
    assert events[-1]["event_type"] == "run_started"
    batches = [event for event in events if event["event_type"] == "batch_succeeded"]
    assert len(batches) == 9
    assert sum(event["deleted_rows"] or 0 for event in batches) == 10
    assert all(event["run_id"] == result["audit"]["run_id"] for event in events)
    with sqlite3.connect(audit.database) as db:
        columns = {row[1] for row in db.execute("PRAGMA table_info(retention_audit_events)")}
    assert not columns.intersection({
        "message_id", "request_id", "sender_node_id", "cluster_id",
        "scope_id", "payload", "signature",
    })


def test_audit_retention_is_bounded(tmp_path):
    audit = SQLiteRetentionAuditStore(tmp_path / "audit.sqlite", max_events=2)
    run_id = "a" * 32
    for index in range(4):
        audit.record_event(
            run_id=run_id, event_type="run_started", policy_version="v1",
            occurred_at="2026-12-27T12:00:00.000000Z", status=f"event-{index}",
        )
    events = audit.list_events(limit=10)
    assert len(events) == 2
    assert {event["status"] for event in events} == {"event-2", "event-3"}


def test_audit_write_failure_does_not_block_cleanup(tmp_path):
    class BrokenAudit:
        def record_event(self, **kwargs):
            raise OSError("audit disk unavailable")

    replay, requests = Replay(inbox=1), Requests()
    result = run_retention_maintenance_with_audit(
        audit_store=BrokenAudit(), policy=make_policy(),
        replay_store=replay, request_store=requests, now=NOW,
    )
    assert replay.inbox == 0
    assert result["status"] == "completed"
    assert result["audit"]["status"] == "degraded"
    assert result["audit"]["write_errors"] >= 1


def test_cleanup_failure_is_preserved_and_audit_failure_is_attached(tmp_path):
    audit = SQLiteRetentionAuditStore(tmp_path / "audit.sqlite", max_events=20)

    class FailingReplay(Replay):
        def delete_received_before(self, cutoff, *, batch_size):
            raise ValueError("store failure")

    with pytest.raises(ValueError, match="store failure") as captured:
        run_retention_maintenance_with_audit(
            audit_store=audit, policy=make_policy(),
            replay_store=FailingReplay(), request_store=Requests(), now=NOW,
        )
    assert captured.value.retention_audit["status"] == "complete"
    assert any(event["event_type"] == "batch_failed" for event in audit.list_events(limit=20))
    assert any(event["event_type"] == "run_failed" for event in audit.list_events(limit=20))


@pytest.mark.parametrize("kwargs", [
    {"max_events": 0}, {"max_events": True}, {"max_events": 1.5},
])
def test_rejects_invalid_audit_retention_limit(tmp_path, kwargs):
    with pytest.raises(RetentionAuditError):
        SQLiteRetentionAuditStore(tmp_path / "audit.sqlite", **kwargs)


def test_rejects_sensitive_or_invalid_event_fields(tmp_path):
    audit = SQLiteRetentionAuditStore(tmp_path / "audit.sqlite", max_events=10)
    with pytest.raises(RetentionAuditError):
        audit.record_event(
            run_id="a" * 32, event_type="message_payload",
            policy_version="v1", occurred_at="2026-12-27T12:00:00Z", status="ok",
        )
