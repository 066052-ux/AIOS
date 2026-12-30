from datetime import datetime, timedelta, timezone
import multiprocessing

import pytest

from aios_harness.audit_outbox import (
    AuditEnvelope, AuditEventConflict, AuditLeaseLost, AuditOutboxError,
    SQLiteAuditOutbox,
)


def make_event(event_id="audit:1"):
    return AuditEnvelope(
        event_id, "tool.completed", datetime(2026, 12, 30, tzinfo=timezone.utc),
        {"component": "tool_gateway", "outcome": "succeeded", "reason_code": "completed"},
    )


def test_outbox_enqueue_is_durable_and_idempotent_after_reopen(tmp_path):
    path = str(tmp_path / "audit.db")
    first = SQLiteAuditOutbox(path)
    assert first.enqueue(make_event()) is True
    assert first.enqueue(make_event()) is False

    reopened = SQLiteAuditOutbox(path)
    now = datetime.now(timezone.utc) + timedelta(seconds=1)
    delivery = reopened.claim_next("worker-a", now=now)
    assert delivery is not None
    assert delivery.envelope.event_id == "audit:1"
    assert delivery.attempt_count == 1


def test_outbox_rejects_event_id_reuse_with_different_content(tmp_path):
    outbox = SQLiteAuditOutbox(str(tmp_path / "audit.db"))
    outbox.enqueue(make_event())
    changed = AuditEnvelope(
        "audit:1", "tool.failed", datetime(2026, 12, 30, tzinfo=timezone.utc),
        {"component": "tool_gateway", "outcome": "failed"},
    )
    with pytest.raises(AuditEventConflict):
        outbox.enqueue(changed)


def test_outbox_rejects_unapproved_metadata_fields_and_values(tmp_path):
    outbox = SQLiteAuditOutbox(str(tmp_path / "audit.db"))
    bad_key = AuditEnvelope(
        "audit:bad-key", "tool.completed", datetime.now(timezone.utc),
        {"raw_arguments": "customer-secret"},
    )
    with pytest.raises(ValueError, match="allowlisted"):
        outbox.enqueue(bad_key)
    bad_value = AuditEnvelope(
        "audit:bad-value", "tool.completed", datetime.now(timezone.utc),
        {"outcome": "private customer email@example.com"},
    )
    with pytest.raises(ValueError, match="bounded identifiers"):
        outbox.enqueue(bad_value)


def test_expired_lease_is_reclaimed_and_old_worker_is_fenced(tmp_path):
    outbox = SQLiteAuditOutbox(str(tmp_path / "audit.db"))
    outbox.enqueue(make_event())
    t0 = datetime.now(timezone.utc) + timedelta(seconds=1)
    first = outbox.claim_next("worker-a", now=t0, lease_seconds=5)
    assert first is not None

    second = outbox.claim_next("worker-b", now=t0 + timedelta(seconds=6), lease_seconds=5)
    assert second is not None
    assert second.attempt_count == 2
    with pytest.raises(AuditLeaseLost):
        outbox.acknowledge(first, now=t0 + timedelta(seconds=7))

    outbox.acknowledge(second, now=t0 + timedelta(seconds=8))
    assert outbox.status().delivered == 1


def test_failure_moves_to_retry_then_dead_letter_and_explicit_replay(tmp_path):
    outbox = SQLiteAuditOutbox(str(tmp_path / "audit.db"))
    outbox.enqueue(make_event())
    now = datetime.now(timezone.utc) + timedelta(seconds=1)
    first = outbox.claim_next("worker-a", now=now)
    assert first is not None
    assert outbox.fail(
        first, error_code="sink_unavailable", retry_at=now + timedelta(seconds=30),
        max_attempts=2,
    ) == "pending"
    second = outbox.claim_next("worker-b", now=now + timedelta(seconds=31))
    assert second is not None and second.attempt_count == 2

    # Let the second attempt's lease expire; the third attempt reaches the limit.
    retry = outbox.claim_next("worker-c", now=now + timedelta(seconds=62))
    assert retry is not None
    assert retry.attempt_count == 3
    assert outbox.fail(
        retry, error_code="sink_rejected", retry_at=now + timedelta(seconds=63),
        max_attempts=3,
    ) == "dead"
    assert outbox.status().dead_letter == 1

    outbox.replay_dead_letter("audit:1", at=now + timedelta(seconds=64))
    assert outbox.status().pending == 1


def test_stale_worker_cannot_ack_after_lease_reassignment(tmp_path):
    outbox = SQLiteAuditOutbox(str(tmp_path / "audit.db"))
    outbox.enqueue(make_event())
    now = datetime.now(timezone.utc) + timedelta(seconds=1)
    stale = outbox.claim_next("worker-a", now=now, lease_seconds=1)
    current = outbox.claim_next("worker-b", now=now + timedelta(seconds=2))
    assert stale is not None and current is not None
    with pytest.raises(AuditLeaseLost):
        outbox.acknowledge(stale, now=now + timedelta(seconds=3))


def test_outbox_requires_persistent_database(tmp_path):
    with pytest.raises(ValueError, match="persistent"):
        SQLiteAuditOutbox(":memory:")


def _claim_in_process(database, worker_id, at, results):
    outbox = SQLiteAuditOutbox(database)
    delivery = outbox.claim_next(worker_id, now=at, lease_seconds=60)
    results.put(delivery is not None)


def test_two_processes_cannot_claim_the_same_pending_event(tmp_path):
    database = str(tmp_path / "audit-race.db")
    SQLiteAuditOutbox(database).enqueue(make_event())
    at = datetime.now(timezone.utc) + timedelta(seconds=1)
    ctx = multiprocessing.get_context("spawn")
    results = ctx.Queue()
    workers = [
        ctx.Process(target=_claim_in_process, args=(database, f"worker-{i}", at, results))
        for i in range(2)
    ]
    for worker in workers:
        worker.start()
    for worker in workers:
        worker.join(timeout=10)
        assert worker.exitcode == 0
    claimed = [results.get(timeout=2) for _ in workers]
    assert sum(claimed) == 1
    assert SQLiteAuditOutbox(database).status().delivering == 1
