from datetime import datetime, timedelta, timezone

import pytest

from aios_harness.audit_outbox import (
    AuditOutboxDispatcher,
    OutboxStatus,
    ReceiverDeliveryOutcome,
    ReceiverDeliveryResult,
    SQLiteAuditOutbox,
)


class FakeReceiver:
    def __init__(self, result=None, lookup=None, error=None):
        self.result = result or ReceiverDeliveryResult(
            ReceiverDeliveryOutcome.ACKNOWLEDGED, "receipt-1"
        )
        self.lookup = lookup or ReceiverDeliveryResult(ReceiverDeliveryOutcome.UNKNOWN)
        self.error = error
        self.deliver_calls = []
        self.lookup_calls = []

    def deliver(self, *, event_id, event_type, payload, idempotency_key):
        self.deliver_calls.append((event_id, event_type, payload, idempotency_key))
        if self.error:
            raise self.error
        return self.result

    def lookup_delivery(self, *, event_id):
        self.lookup_calls.append(event_id)
        return self.lookup


def _create(store, event_id, now):
    return store.append_audit_event(
        event_type="audit.test", payload={"test": True},
        created_at=now, event_id=event_id,
    )


def test_expired_worker_claim_becomes_unknown_not_pending(tmp_path):
    store = SQLiteAuditOutbox(str(tmp_path / "lease.sqlite"))
    now = datetime.now(timezone.utc)
    try:
        _create(store, "lease-event", now)
        store.claim("lease-event", worker_id="worker-a", now=now, lease_seconds=5)
        expired = store.expire_claims(now=now + timedelta(seconds=6))
        assert len(expired) == 1
        assert expired[0].status is OutboxStatus.UNKNOWN
        assert expired[0].last_error_code == "WORKER_LEASE_EXPIRED"
        assert store.list_pending() == ()
        with pytest.raises(RuntimeError, match="not claimable"):
            store.claim("lease-event", worker_id="worker-b", now=now + timedelta(seconds=7))
    finally:
        store.close()


def test_expire_claims_keeps_unexpired_claims(tmp_path):
    store = SQLiteAuditOutbox(str(tmp_path / "lease-live.sqlite"))
    now = datetime.now(timezone.utc)
    try:
        _create(store, "live-event", now)
        store.claim("live-event", worker_id="worker-a", now=now, lease_seconds=30)
        assert store.expire_claims(now=now + timedelta(seconds=10)) == ()
        assert store.get("live-event").status is OutboxStatus.CLAIMED
    finally:
        store.close()


def test_dispatcher_acknowledgement_persists_receipt_and_stable_key(tmp_path):
    store = SQLiteAuditOutbox(str(tmp_path / "dispatch-ack.sqlite"))
    now = datetime.now(timezone.utc)
    receiver = FakeReceiver()
    dispatcher = AuditOutboxDispatcher(store, receiver)
    try:
        _create(store, "ack-event", now)
        delivered = dispatcher.dispatch("ack-event", worker_id="worker-a", now=now)
        assert delivered.status is OutboxStatus.DELIVERED
        assert delivered.receipt_ref == "receipt-1"
        assert receiver.deliver_calls == [
            ("ack-event", "audit.test", {"test": True}, "ack-event")
        ]
    finally:
        dispatcher.close()


def test_dispatcher_timeout_is_unknown_and_reconcile_uses_lookup_only(tmp_path):
    store = SQLiteAuditOutbox(str(tmp_path / "dispatch-timeout.sqlite"))
    now = datetime.now(timezone.utc)
    receiver = FakeReceiver(
        error=TimeoutError(),
        lookup=ReceiverDeliveryResult(ReceiverDeliveryOutcome.ACKNOWLEDGED, "remote-receipt"),
    )
    dispatcher = AuditOutboxDispatcher(store, receiver)
    try:
        _create(store, "timeout-event", now)
        unknown = dispatcher.dispatch("timeout-event", worker_id="worker-a", now=now)
        assert unknown.status is OutboxStatus.UNKNOWN
        assert len(receiver.deliver_calls) == 1
        resolved = dispatcher.reconcile_unknown("timeout-event", now=now + timedelta(seconds=1))
        assert resolved.status is OutboxStatus.DELIVERED
        assert resolved.receipt_ref == "remote-receipt"
        assert len(receiver.deliver_calls) == 1
        assert receiver.lookup_calls == ["timeout-event"]
    finally:
        dispatcher.close()


def test_dispatcher_unknown_lookup_does_not_redeliver(tmp_path):
    store = SQLiteAuditOutbox(str(tmp_path / "dispatch-unknown.sqlite"))
    now = datetime.now(timezone.utc)
    receiver = FakeReceiver(
        error=TimeoutError(),
        lookup=ReceiverDeliveryResult(ReceiverDeliveryOutcome.PENDING),
    )
    dispatcher = AuditOutboxDispatcher(store, receiver)
    try:
        _create(store, "still-unknown", now)
        dispatcher.dispatch("still-unknown", worker_id="worker-a", now=now)
        result = dispatcher.reconcile_unknown("still-unknown", now=now + timedelta(seconds=1))
        assert result.status is OutboxStatus.UNKNOWN
        assert len(receiver.deliver_calls) == 1
    finally:
        dispatcher.close()


def test_dispatcher_definitive_rejection_is_failed(tmp_path):
    store = SQLiteAuditOutbox(str(tmp_path / "dispatch-reject.sqlite"))
    now = datetime.now(timezone.utc)
    receiver = FakeReceiver(
        result=ReceiverDeliveryResult(ReceiverDeliveryOutcome.REJECTED)
    )
    dispatcher = AuditOutboxDispatcher(store, receiver)
    try:
        _create(store, "reject-event", now)
        result = dispatcher.dispatch("reject-event", worker_id="worker-a", now=now)
        assert result.status is OutboxStatus.FAILED
    finally:
        dispatcher.close()


def test_dispatcher_invalid_ack_without_receipt_is_unknown(tmp_path):
    store = SQLiteAuditOutbox(str(tmp_path / "dispatch-invalid-ack.sqlite"))
    now = datetime.now(timezone.utc)
    receiver = FakeReceiver(
        result=ReceiverDeliveryResult(ReceiverDeliveryOutcome.ACKNOWLEDGED)
    )
    dispatcher = AuditOutboxDispatcher(store, receiver)
    try:
        _create(store, "no-receipt", now)
        result = dispatcher.dispatch("no-receipt", worker_id="worker-a", now=now)
        assert result.status is OutboxStatus.UNKNOWN
        assert result.last_error_code == "ACK_WITHOUT_RECEIPT"
    finally:
        dispatcher.close()
