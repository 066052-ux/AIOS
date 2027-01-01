from datetime import datetime, timedelta, timezone
import sqlite3

import pytest

from aios_harness.audit_outbox import OutboxStatus, SQLiteAuditOutbox


def _now():
    return datetime.now(timezone.utc)


def test_audit_event_and_outbox_record_commit_together(tmp_path):
    store = SQLiteAuditOutbox(str(tmp_path / "outbox.sqlite"))
    try:
        record = store.append_audit_event(
            event_type="task.completed", payload={"task_id": "t-1"},
            created_at=_now(), event_id="event-1",
        )
        assert record.status is OutboxStatus.PENDING
        assert record.idempotency_key == "event-1"
        assert record.attempts == 0
    finally:
        store.close()


def test_outbox_insert_failure_rolls_back_audit_event(tmp_path):
    database = str(tmp_path / "outbox-atomic.sqlite")
    store = SQLiteAuditOutbox(database)
    connection = sqlite3.connect(database)
    try:
        connection.execute("""
            CREATE TRIGGER reject_outbox_insert
            BEFORE INSERT ON audit_outbox_v1
            BEGIN SELECT RAISE(ABORT, 'forced outbox failure'); END
        """)
        connection.commit()
        with pytest.raises(sqlite3.DatabaseError):
            store.append_audit_event(
                event_type="task.updated", payload={"task_id": "t-2"},
                created_at=_now(), event_id="event-2",
            )
        assert connection.execute(
            "SELECT COUNT(*) FROM audit_events_v1 WHERE event_id='event-2'"
        ).fetchone()[0] == 0
        assert connection.execute(
            "SELECT COUNT(*) FROM audit_outbox_v1 WHERE event_id='event-2'"
        ).fetchone()[0] == 0
    finally:
        connection.close()
        store.close()


def test_claim_is_single_owner_and_uses_stable_idempotency_key(tmp_path):
    store = SQLiteAuditOutbox(str(tmp_path / "outbox-claim.sqlite"))
    now = _now()
    try:
        store.append_audit_event(
            event_type="invoice.issued", payload={"invoice_id": "i-1"},
            created_at=now, event_id="event-claim",
        )
        claimed = store.claim("event-claim", worker_id="worker-a", now=now)
        assert claimed.status is OutboxStatus.CLAIMED
        assert claimed.attempts == 1
        assert claimed.idempotency_key == "event-claim"
        with pytest.raises(RuntimeError, match="not claimable"):
            store.claim("event-claim", worker_id="worker-b", now=now)
    finally:
        store.close()


def test_unknown_delivery_is_not_automatically_reclaimed(tmp_path):
    store = SQLiteAuditOutbox(str(tmp_path / "outbox-unknown.sqlite"))
    now = _now()
    try:
        store.append_audit_event(
            event_type="payment.requested", payload={"payment_id": "p-1"},
            created_at=now, event_id="event-unknown",
        )
        store.claim("event-unknown", worker_id="worker-a", now=now, lease_seconds=1)
        unknown = store.mark_unknown(
            "event-unknown", worker_id="worker-a",
            now=now + timedelta(seconds=2), error_code="DELIVERY_TIMEOUT",
        )
        assert unknown.status is OutboxStatus.UNKNOWN
        with pytest.raises(RuntimeError, match="not claimable"):
            store.claim("event-unknown", worker_id="worker-b", now=now + timedelta(seconds=3))
    finally:
        store.close()


def test_known_pre_send_failure_can_return_to_pending(tmp_path):
    store = SQLiteAuditOutbox(str(tmp_path / "outbox-presend.sqlite"))
    now = _now()
    try:
        store.append_audit_event(
            event_type="report.ready", payload={"report_id": "r-1"},
            created_at=now, event_id="event-presend",
        )
        store.claim("event-presend", worker_id="worker-a", now=now)
        pending = store.mark_pre_send_retry(
            "event-presend", worker_id="worker-a", now=now + timedelta(seconds=1)
        )
        assert pending.status is OutboxStatus.PENDING
        assert pending.attempts == 1
        assert store.claim(
            "event-presend", worker_id="worker-b", now=now + timedelta(seconds=2)
        ).attempts == 2
    finally:
        store.close()


def test_delivery_requires_receiver_receipt_and_terminal_state(tmp_path):
    store = SQLiteAuditOutbox(str(tmp_path / "outbox-delivered.sqlite"))
    now = _now()
    try:
        store.append_audit_event(
            event_type="contract.signed", payload={"contract_id": "c-1"},
            created_at=now, event_id="event-delivered",
        )
        store.claim("event-delivered", worker_id="worker-a", now=now)
        with pytest.raises(ValueError, match="receipt"):
            store.mark_delivered(
                "event-delivered", worker_id="worker-a", now=now, receipt_ref=""
            )
        delivered = store.mark_delivered(
            "event-delivered", worker_id="worker-a", now=now,
            receipt_ref="receiver-receipt-123",
        )
        assert delivered.status is OutboxStatus.DELIVERED
        assert delivered.receipt_ref == "receiver-receipt-123"
        with pytest.raises(RuntimeError):
            store.claim("event-delivered", worker_id="worker-b", now=now)
    finally:
        store.close()


def test_definitive_receiver_rejection_is_failed_not_unknown(tmp_path):
    store = SQLiteAuditOutbox(str(tmp_path / "outbox-failed.sqlite"))
    now = _now()
    try:
        store.append_audit_event(
            event_type="sync.requested", payload={"sync_id": "s-1"},
            created_at=now, event_id="event-failed",
        )
        store.claim("event-failed", worker_id="worker-a", now=now)
        failed = store.mark_failed(
            "event-failed", worker_id="worker-a", now=now,
            error_code="RECEIVER_REJECTED",
        )
        assert failed.status is OutboxStatus.FAILED
        assert failed.last_error_code == "RECEIVER_REJECTED"
    finally:
        store.close()


def test_outbox_rejects_wrong_worker_state_transition(tmp_path):
    store = SQLiteAuditOutbox(str(tmp_path / "outbox-owner.sqlite"))
    now = _now()
    try:
        store.append_audit_event(
            event_type="user.updated", payload={"user_id": "u-1"},
            created_at=now, event_id="event-owner",
        )
        store.claim("event-owner", worker_id="worker-a", now=now)
        with pytest.raises(RuntimeError, match="does not match"):
            store.mark_delivered(
                "event-owner", worker_id="worker-b", now=now,
                receipt_ref="receipt",
            )
    finally:
        store.close()
