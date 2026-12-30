from datetime import datetime, timedelta, timezone
import sqlite3
import multiprocessing
import hashlib
import json
import os
import threading
import time

import pytest

from aios_harness.audit_outbox import (
    AuditDispatcher, AuditEnvelope, AuditEventConflict, AuditLeaseLost,
    AuditOutboxError, AuditWorker, AuditWorkerSupervisor, SQLiteAuditOutbox,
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
    with pytest.raises(ValueError, match="controlled lowercase codes"):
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
        max_attempts=2, now=now,
    ) == "pending"
    second = outbox.claim_next("worker-b", now=now + timedelta(seconds=31))
    assert second is not None and second.attempt_count == 2

    # Let the second attempt's lease expire; the third attempt reaches the limit.
    retry = outbox.claim_next("worker-c", now=now + timedelta(seconds=62))
    assert retry is not None
    assert retry.attempt_count == 3
    assert outbox.fail(
        retry, error_code="sink_rejected", retry_at=now + timedelta(seconds=63),
        max_attempts=3, now=now + timedelta(seconds=62),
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


class RecordingSink:
    def __init__(self):
        self.event_ids = []
    def deliver(self, envelope):
        self.event_ids.append(envelope.event_id)


class AcceptThenCrashSink:
    def __init__(self, received):
        self.received = received
    def deliver(self, envelope):
        self.received.append(envelope.event_id)
        raise SystemExit("simulated process termination after sink acceptance")


def test_dispatcher_delivers_then_acknowledges(tmp_path):
    outbox = SQLiteAuditOutbox(str(tmp_path / "audit.db"))
    outbox.enqueue(make_event())
    now = datetime.now(timezone.utc) + timedelta(seconds=1)
    sink = RecordingSink()
    dispatcher = AuditDispatcher(
        outbox, sink, worker_id="dispatcher-a", clock=lambda: now,
    )
    result = dispatcher.dispatch_once()
    assert result.outcome == "delivered"
    assert result.event_id == "audit:1"
    assert sink.event_ids == ["audit:1"]
    assert outbox.status().delivered == 1


def test_dispatcher_records_bounded_retry_without_leaking_sink_error(tmp_path):
    class FailingSink:
        def deliver(self, envelope):
            raise RuntimeError("private payload and credentials must not be persisted")

    outbox = SQLiteAuditOutbox(str(tmp_path / "audit.db"))
    outbox.enqueue(make_event())
    now = datetime.now(timezone.utc) + timedelta(seconds=1)
    dispatcher = AuditDispatcher(
        outbox, FailingSink(), worker_id="dispatcher-a",
        base_retry_seconds=10, max_retry_seconds=10,
        clock=lambda: now,
    )
    result = dispatcher.dispatch_once()
    assert result.outcome == "pending"
    assert result.attempt_count == 1
    assert outbox.status().pending == 1
    with outbox._db() as db:
        row = db.execute(
            "SELECT last_error_code FROM aios_audit_outbox WHERE event_id='audit:1'"
        ).fetchone()
    assert row["last_error_code"] == "sink_delivery_failed"


def test_sink_acceptance_before_crash_causes_safe_same_id_redelivery(tmp_path):
    outbox = SQLiteAuditOutbox(str(tmp_path / "audit.db"))
    outbox.enqueue(make_event())
    t0 = datetime.now(timezone.utc) + timedelta(seconds=1)
    received = []
    first = AuditDispatcher(
        outbox, AcceptThenCrashSink(received), worker_id="worker-crashed",
        lease_seconds=5, clock=lambda: t0,
    )
    with pytest.raises(SystemExit):
        first.dispatch_once()
    assert outbox.status().delivering == 1

    second_sink = RecordingSink()
    second = AuditDispatcher(
        outbox, second_sink, worker_id="worker-restarted",
        lease_seconds=5, clock=lambda: t0 + timedelta(seconds=6),
    )
    result = second.dispatch_once()
    assert result.outcome == "delivered"
    assert received == ["audit:1"]
    assert second_sink.event_ids == ["audit:1"]
    assert outbox.status().delivered == 1


def test_expired_worker_cannot_ack_even_before_another_worker_reclaims(tmp_path):
    outbox = SQLiteAuditOutbox(str(tmp_path / "audit.db"))
    outbox.enqueue(make_event())
    t0 = datetime.now(timezone.utc) + timedelta(seconds=1)
    delivery = outbox.claim_next("worker-a", now=t0, lease_seconds=1)
    assert delivery is not None
    with pytest.raises(AuditLeaseLost):
        outbox.acknowledge(delivery, now=t0 + timedelta(seconds=2))


def test_expired_worker_cannot_fail_delivery_after_lease_deadline(tmp_path):
    outbox = SQLiteAuditOutbox(str(tmp_path / "audit.db"))
    outbox.enqueue(make_event())
    t0 = datetime.now(timezone.utc) + timedelta(seconds=1)
    delivery = outbox.claim_next("worker-a", now=t0, lease_seconds=1)
    assert delivery is not None
    with pytest.raises(AuditLeaseLost):
        outbox.fail(
            delivery, error_code="sink_delivery_failed",
            retry_at=t0 + timedelta(seconds=3), now=t0 + timedelta(seconds=2),
        )


class FileAcceptThenCrashSink:
    def __init__(self, receiver_log):
        self.receiver_log = receiver_log
    def deliver(self, envelope):
        with open(self.receiver_log, "a", encoding="utf-8") as handle:
            handle.write(envelope.event_id + "\n")
            handle.flush()
            os.fsync(handle.fileno())
        os._exit(23)


def _crash_dispatch_process(database, receiver_log, at):
    outbox = SQLiteAuditOutbox(database)
    dispatcher = AuditDispatcher(
        outbox, FileAcceptThenCrashSink(receiver_log),
        worker_id="crashed-process", lease_seconds=5, clock=lambda: at,
    )
    dispatcher.dispatch_once()


def test_real_process_crash_after_sink_acceptance_redelivers_stable_event_id(tmp_path):
    database = str(tmp_path / "audit-crash.db")
    receiver_log = str(tmp_path / "receiver.log")
    SQLiteAuditOutbox(database).enqueue(make_event())
    at = datetime.now(timezone.utc) + timedelta(seconds=1)
    ctx = multiprocessing.get_context("spawn")
    worker = ctx.Process(
        target=_crash_dispatch_process, args=(database, receiver_log, at),
    )
    worker.start()
    worker.join(timeout=10)
    assert worker.exitcode == 23
    assert open(receiver_log, encoding="utf-8").read().splitlines() == ["audit:1"]
    assert SQLiteAuditOutbox(database).status().delivering == 1

    restarted = AuditDispatcher(
        SQLiteAuditOutbox(database), RecordingSink(),
        worker_id="restarted-process", lease_seconds=5,
        clock=lambda: at + timedelta(seconds=6),
    )
    result = restarted.dispatch_once()
    assert result.outcome == "delivered"
    assert SQLiteAuditOutbox(database).status().delivered == 1



def test_worker_processes_a_bounded_batch_and_reports_counts(tmp_path):
    outbox = SQLiteAuditOutbox(str(tmp_path / "audit.db"))
    outbox.enqueue(make_event("audit:worker:1"))
    outbox.enqueue(make_event("audit:worker:2"))
    now = datetime.now(timezone.utc) + timedelta(seconds=1)
    sink = RecordingSink()
    dispatcher = AuditDispatcher(outbox, sink, worker_id="worker-batch", clock=lambda: now)
    worker = AuditWorker(dispatcher, idle_wait_seconds=0.001, max_events=1)
    stop = threading.Event()
    report = worker.run(stop)
    assert report.dispatched == 1
    assert report.delivered == 1
    assert report.retried == report.dead_lettered == report.lease_lost == 0
    assert report.stopped is False
    assert len(sink.event_ids) == 1
    assert outbox.status().pending == 1


def test_worker_stops_cooperatively_while_idle(tmp_path):
    class StopAfterWait:
        def __init__(self):
            self.stopped = False
        def is_set(self):
            return self.stopped
        def wait(self, timeout=None):
            self.stopped = True
            return True

    outbox = SQLiteAuditOutbox(str(tmp_path / "audit.db"))
    dispatcher = AuditDispatcher(outbox, RecordingSink(), worker_id="worker-idle")
    report = AuditWorker(dispatcher, idle_wait_seconds=0.001).run(StopAfterWait())
    assert report.dispatched == 0
    assert report.stopped is True


def test_worker_survives_lease_lost_after_slow_sink_call(tmp_path):
    outbox = SQLiteAuditOutbox(str(tmp_path / "audit.db"))
    outbox.enqueue(make_event())
    t0 = datetime.now(timezone.utc) + timedelta(seconds=1)
    current = [t0]

    class SlowSink:
        def deliver(self, envelope):
            current[0] = t0 + timedelta(seconds=3)

    dispatcher = AuditDispatcher(
        outbox, SlowSink(), worker_id="slow-worker", lease_seconds=1,
        clock=lambda: current[0],
    )
    report = AuditWorker(dispatcher, max_events=1).run(threading.Event())
    assert report.dispatched == 1
    assert report.lease_lost == 1
    assert report.delivered == 0
    assert outbox.status().delivering == 1


def test_outbox_rejects_uncontrolled_scope_and_outcome_metadata(tmp_path):
    outbox = SQLiteAuditOutbox(str(tmp_path / "audit.db"))
    scope = AuditEnvelope(
        "audit:scope", "tool.completed", datetime.now(timezone.utc),
        {"component": "tool_gateway", "scope_ref": "customer_123"},
    )
    with pytest.raises(ValueError, match="allowlisted"):
        outbox.enqueue(scope)

    freeform_outcome = AuditEnvelope(
        "audit:outcome", "tool.completed", datetime.now(timezone.utc),
        {"component": "tool_gateway", "outcome": "customer_email"},
    )
    with pytest.raises(ValueError, match="fixed value"):
        outbox.enqueue(freeform_outcome)


def test_outbox_health_reports_due_backlog_and_oldest_age_without_event_data(tmp_path):
    outbox = SQLiteAuditOutbox(str(tmp_path / "audit-health.db"))
    outbox.enqueue(make_event("audit:health:1"))
    outbox.enqueue(make_event("audit:health:2"))
    now = datetime.now(timezone.utc) + timedelta(seconds=2)
    delivery = outbox.claim_next("health-worker", now=now, lease_seconds=30)
    assert delivery is not None

    health = outbox.health(now=now + timedelta(seconds=3))
    assert health.pending_total == 1
    assert health.pending_due == 1
    assert health.delivering == 1
    assert health.expired_leases == 0
    assert health.dead_letter == 0
    assert health.oldest_pending_age_seconds >= 0
    assert health.oldest_delivery_lease_remaining_seconds is not None
    assert health.oldest_delivery_lease_remaining_seconds > 0
    assert not hasattr(health, "event_id")


def test_outbox_health_counts_expired_leases_and_dead_letters(tmp_path):
    outbox = SQLiteAuditOutbox(str(tmp_path / "audit-health.db"))
    outbox.enqueue(make_event("audit:health:dead"))
    outbox.enqueue(make_event("audit:health:expired"))
    t0 = datetime.now(timezone.utc) + timedelta(seconds=1)

    dead = outbox.claim_next("worker-dead", now=t0)
    assert dead is not None
    assert outbox.fail(
        dead, error_code="sink_failed", retry_at=t0 + timedelta(seconds=3),
        max_attempts=1, now=t0,
    ) == "dead"
    expired = outbox.claim_next("worker-expired", now=t0, lease_seconds=1)
    assert expired is not None

    health = outbox.health(now=t0 + timedelta(seconds=3))
    assert health.pending_total == 0
    assert health.pending_due == 0
    assert health.expired_leases == 1
    assert health.dead_letter == 1
    assert health.delivering == 1


def test_supervisor_starts_and_stops_a_bounded_worker_pool(tmp_path):
    outbox = SQLiteAuditOutbox(str(tmp_path / "audit-supervisor.db"))
    worker_ids = []
    def factory(worker_id):
        worker_ids.append(worker_id)
        dispatcher = AuditDispatcher(outbox, RecordingSink(), worker_id=worker_id)
        return AuditWorker(dispatcher, idle_wait_seconds=0.005)

    supervisor = AuditWorkerSupervisor(factory, worker_count=3, worker_id_prefix="test-audit")
    supervisor.start()
    report = supervisor.stop(timeout_seconds=2)
    assert report.worker_count == 3
    assert report.alive_workers == 0
    assert report.completed_workers == 3
    assert report.failed_workers == 0
    assert sorted(worker_ids) == ["test-audit-1", "test-audit-2", "test-audit-3"]


def test_supervisor_can_restart_after_graceful_stop(tmp_path):
    outbox = SQLiteAuditOutbox(str(tmp_path / "audit-supervisor-restart.db"))
    def factory(worker_id):
        return AuditWorker(
            AuditDispatcher(outbox, RecordingSink(), worker_id=worker_id),
            idle_wait_seconds=0.005,
        )

    supervisor = AuditWorkerSupervisor(factory, worker_count=1)
    supervisor.start()
    first = supervisor.stop(timeout_seconds=2)
    supervisor.start()
    second = supervisor.stop(timeout_seconds=2)
    assert first.completed_workers == second.completed_workers == 1
    assert second.alive_workers == 0


def test_supervisor_reports_worker_factory_failure_without_exception_text():
    def factory(worker_id):
        raise RuntimeError("sensitive connection detail must not escape")

    supervisor = AuditWorkerSupervisor(factory, worker_count=2)
    supervisor.start()
    report = supervisor.stop(timeout_seconds=2)
    assert report.failed_workers == 2
    assert report.completed_workers == 0
    assert not hasattr(report, "errors")


def test_supervisor_stop_timeout_reports_inflight_worker_then_completes(tmp_path):
    outbox = SQLiteAuditOutbox(str(tmp_path / "audit-supervisor-timeout.db"))
    outbox.enqueue(make_event())
    started = threading.Event()
    release = threading.Event()

    class BlockingSink:
        def deliver(self, envelope):
            started.set()
            release.wait(timeout=3)

    def factory(worker_id):
        return AuditWorker(
            AuditDispatcher(outbox, BlockingSink(), worker_id=worker_id),
            idle_wait_seconds=0.005,
        )

    supervisor = AuditWorkerSupervisor(factory, worker_count=1)
    supervisor.start()
    assert started.wait(timeout=2)
    timed_out = supervisor.stop(timeout_seconds=0.01)
    assert timed_out.alive_workers == 1
    release.set()
    completed = supervisor.stop(timeout_seconds=2)
    assert completed.alive_workers == 0
    assert completed.completed_workers == 1


def test_supervisor_rejects_excessive_worker_count():
    with pytest.raises(ValueError, match="between 1 and 32"):
        AuditWorkerSupervisor(lambda worker_id: None, worker_count=33)


def test_supervisor_restarts_failed_worker_with_bounded_backoff(tmp_path):
    outbox = SQLiteAuditOutbox(str(tmp_path / "audit-supervisor-restart-failure.db"))
    attempts = []
    def factory(worker_id):
        attempts.append(worker_id)
        if len(attempts) == 1:
            raise RuntimeError("private sink endpoint")
        return AuditWorker(
            AuditDispatcher(outbox, RecordingSink(), worker_id=worker_id),
            idle_wait_seconds=0.005,
        )

    supervisor = AuditWorkerSupervisor(
        factory, worker_count=1, max_restarts=2,
        restart_backoff_seconds=0.001, max_restart_backoff_seconds=0.002,
    )
    supervisor.start()
    deadline = time.monotonic() + 2
    while len(attempts) < 2 and time.monotonic() < deadline:
        time.sleep(0.001)
    report = supervisor.stop(timeout_seconds=2)
    assert len(attempts) == 2
    assert report.restart_attempts == 1
    assert report.failed_workers == 1
    assert report.completed_workers == 1
    assert report.alive_workers == 0


def test_supervisor_exhausts_restart_budget_without_unbounded_retries():
    attempts = []
    def factory(worker_id):
        attempts.append(worker_id)
        raise RuntimeError("must not be surfaced")

    supervisor = AuditWorkerSupervisor(
        factory, worker_count=2, max_restarts=1,
        restart_backoff_seconds=0, max_restart_backoff_seconds=0,
    )
    supervisor.start()
    deadline = time.monotonic() + 2
    while supervisor.status().alive_workers and time.monotonic() < deadline:
        time.sleep(0.001)
    report = supervisor.stop(timeout_seconds=2)
    assert len(attempts) == 4
    assert report.failed_workers == 4
    assert report.restart_attempts == 2
    assert report.completed_workers == 0
    assert report.alive_workers == 0


def test_supervisor_rejects_invalid_restart_policy():
    with pytest.raises(ValueError, match="max_restarts"):
        AuditWorkerSupervisor(lambda worker_id: None, max_restarts=11)
    with pytest.raises(ValueError, match="backoff"):
        AuditWorkerSupervisor(
            lambda worker_id: None,
            restart_backoff_seconds=2,
            max_restart_backoff_seconds=1,
        )


class SQLiteIdempotentReceiver:
    """Model a receiver that atomically records an idempotency key and its effect."""
    def __init__(self, database, *, crash_after_first_commit=False):
        self.database = database
        self.crash_after_first_commit = crash_after_first_commit
        self.attempts = 0
        with sqlite3.connect(database) as db:
            db.execute("CREATE TABLE IF NOT EXISTS receipts (event_id TEXT PRIMARY KEY, content_sha256 TEXT NOT NULL)")
            db.execute("CREATE TABLE IF NOT EXISTS effects (event_id TEXT PRIMARY KEY)")

    def deliver(self, envelope):
        self.attempts += 1
        with sqlite3.connect(self.database) as db:
            db.execute("BEGIN IMMEDIATE")
            canonical = json.dumps(
                {
                    "event_id": envelope.event_id,
                    "event_type": envelope.event_type,
                    "occurred_at": envelope.occurred_at.isoformat(),
                    "metadata": dict(envelope.metadata),
                },
                sort_keys=True,
                separators=(",", ":"),
            )
            digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
            inserted = db.execute(
                "INSERT OR IGNORE INTO receipts(event_id, content_sha256) VALUES (?, ?)",
                (envelope.event_id, digest),
            ).rowcount
            if not inserted:
                prior = db.execute(
                    "SELECT content_sha256 FROM receipts WHERE event_id = ?",
                    (envelope.event_id,),
                ).fetchone()[0]
                if prior != digest:
                    raise ValueError("idempotency key reused with different event content")
            if inserted:
                db.execute(
                    "INSERT INTO effects(event_id) VALUES (?)",
                    (envelope.event_id,),
                )
            db.commit()
        if self.crash_after_first_commit:
            self.crash_after_first_commit = False
            raise SystemExit("simulated sender crash after receiver commit")


def test_receiver_deduplicates_same_event_id_across_crash_redelivery(tmp_path):
    outbox = SQLiteAuditOutbox(str(tmp_path / "audit.db"))
    receiver_db = str(tmp_path / "receiver.db")
    outbox.enqueue(make_event())
    t0 = datetime.now(timezone.utc) + timedelta(seconds=1)
    receiver = SQLiteIdempotentReceiver(receiver_db, crash_after_first_commit=True)

    first = AuditDispatcher(
        outbox, receiver, worker_id="sender-crashed",
        lease_seconds=5, clock=lambda: t0,
    )
    with pytest.raises(SystemExit):
        first.dispatch_once()
    assert outbox.status().delivering == 1

    restarted = AuditDispatcher(
        outbox, receiver, worker_id="sender-restarted",
        lease_seconds=5, clock=lambda: t0 + timedelta(seconds=6),
    )
    result = restarted.dispatch_once()
    assert result.outcome == "delivered"
    assert receiver.attempts == 2

    with sqlite3.connect(receiver_db) as db:
        receipts = db.execute("SELECT COUNT(*) FROM receipts").fetchone()[0]
        effects = db.execute("SELECT COUNT(*) FROM effects").fetchone()[0]
    assert receipts == 1
    assert effects == 1
    assert outbox.status().delivered == 1


def test_receiver_rejects_same_id_with_different_canonical_content(tmp_path):
    receiver = SQLiteIdempotentReceiver(str(tmp_path / "receiver-conflict.db"))
    original = make_event("audit:conflict")
    receiver.deliver(original)
    changed = AuditEnvelope(
        original.event_id,
        "tool.failed",
        original.occurred_at,
        {"component": "tool_gateway", "outcome": "failed"},
    )
    with pytest.raises(ValueError, match="different event content"):
        receiver.deliver(changed)

    with sqlite3.connect(receiver.database) as db:
        receipts = db.execute("SELECT COUNT(*) FROM receipts").fetchone()[0]
        effects = db.execute("SELECT COUNT(*) FROM effects").fetchone()[0]
    assert receipts == 1
    assert effects == 1
