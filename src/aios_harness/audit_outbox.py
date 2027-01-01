"""Transactional audit outbox primitives (M065.1).

The audit event and its delivery record are committed in one SQLite transaction.
This module does not perform network I/O. Delivery is at-least-once only when a
dispatcher and receiver implement idempotency using the stable event_id.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from enum import Enum
import hashlib
import hmac
import json
import sqlite3
import uuid
from typing import Protocol


class OutboxStatus(str, Enum):
    PENDING = "PENDING"
    CLAIMED = "CLAIMED"
    DELIVERED = "DELIVERED"
    FAILED = "FAILED"
    UNKNOWN = "UNKNOWN"


@dataclass(frozen=True)
class OutboxRecord:
    event_id: str
    event_type: str
    payload_json: str
    payload_digest: str
    status: OutboxStatus
    attempts: int
    lease_owner: str | None
    lease_until: datetime | None
    created_at: datetime
    updated_at: datetime
    receipt_ref: str | None = None
    last_error_code: str | None = None

    @property
    def idempotency_key(self) -> str:
        """Stable receiver idempotency key; never regenerate per attempt."""
        return self.event_id


class SQLiteAuditOutbox:
    """SQLite transactional outbox; caller owns the database lifecycle."""

    def __init__(self, database: str, *, timeout_seconds: float = 10.0) -> None:
        if not isinstance(database, str) or not database.strip():
            raise ValueError("database must be a non-empty path")
        if isinstance(timeout_seconds, bool) or not isinstance(timeout_seconds, (int, float)) or timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be positive")
        self._db = sqlite3.connect(
            database, timeout=float(timeout_seconds), isolation_level=None
        )
        self._db.execute("PRAGMA busy_timeout = %d" % int(timeout_seconds * 1000))
        self._db.execute("""
            CREATE TABLE IF NOT EXISTS audit_events_v1 (
                event_id TEXT PRIMARY KEY,
                event_type TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                payload_digest TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
        """)
        self._db.execute("""
            CREATE TABLE IF NOT EXISTS audit_outbox_v1 (
                event_id TEXT PRIMARY KEY REFERENCES audit_events_v1(event_id),
                status TEXT NOT NULL CHECK(status IN
                    ('PENDING','CLAIMED','DELIVERED','FAILED','UNKNOWN')),
                attempts INTEGER NOT NULL DEFAULT 0 CHECK(attempts >= 0),
                lease_owner TEXT,
                lease_until TEXT,
                receipt_ref TEXT,
                last_error_code TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
        """)
        self._db.execute("""
            CREATE INDEX IF NOT EXISTS audit_outbox_pending_idx
            ON audit_outbox_v1(status, created_at)
        """)
        self._db.execute("""
            CREATE TRIGGER IF NOT EXISTS audit_events_v1_no_update
            BEFORE UPDATE ON audit_events_v1
            BEGIN SELECT RAISE(ABORT, 'audit events are append-only'); END
        """)
        self._db.execute("""
            CREATE TRIGGER IF NOT EXISTS audit_events_v1_no_delete
            BEFORE DELETE ON audit_events_v1
            BEGIN SELECT RAISE(ABORT, 'audit events are append-only'); END
        """)

    @staticmethod
    def _utc(value: datetime, name: str) -> str:
        if not isinstance(value, datetime) or value.tzinfo is None or value.utcoffset() is None:
            raise ValueError(f"{name} must be timezone-aware")
        return value.astimezone(timezone.utc).isoformat()

    @staticmethod
    def _record(row) -> OutboxRecord:
        return OutboxRecord(
            event_id=row[0], event_type=row[1], payload_json=row[2],
            payload_digest=row[3], status=OutboxStatus(row[4]), attempts=row[5],
            lease_owner=row[6], lease_until=datetime.fromisoformat(row[7]) if row[7] else None,
            created_at=datetime.fromisoformat(row[8]), updated_at=datetime.fromisoformat(row[9]),
            receipt_ref=row[10], last_error_code=row[11],
        )

    def append_audit_event(
        self, *, event_type: str, payload: dict, created_at: datetime,
        event_id: str | None = None,
    ) -> OutboxRecord:
        """Atomically append the immutable audit event and PENDING outbox row."""
        if not isinstance(event_type, str) or not event_type.strip():
            raise ValueError("event_type must be a non-empty string")
        if not isinstance(payload, dict):
            raise ValueError("payload must be a JSON object")
        created = self._utc(created_at, "created_at")
        identifier = event_id or str(uuid.uuid4())
        if not isinstance(identifier, str) or not identifier.strip():
            raise ValueError("event_id must be a non-empty string")
        payload_json = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        digest = hashlib.sha256(
            b"AIOS-AUDIT-OUTBOX-EVENT-v1\\0" + event_type.encode("utf-8") + b"\\0" + payload_json.encode("utf-8")
        ).hexdigest()
        try:
            self._db.execute("BEGIN IMMEDIATE")
            self._db.execute(
                "INSERT INTO audit_events_v1(event_id,event_type,payload_json,payload_digest,created_at) VALUES(?,?,?,?,?)",
                (identifier, event_type, payload_json, digest, created),
            )
            self._db.execute(
                "INSERT INTO audit_outbox_v1(event_id,status,attempts,created_at,updated_at) VALUES(?,?,?,?,?)",
                (identifier, OutboxStatus.PENDING.value, 0, created, created),
            )
            self._db.execute("COMMIT")
        except Exception:
            if self._db.in_transaction:
                self._db.execute("ROLLBACK")
            raise
        return self.get(identifier)

    def get(self, event_id: str) -> OutboxRecord:
        row = self._db.execute("""
            SELECT e.event_id,e.event_type,e.payload_json,e.payload_digest,
                   o.status,o.attempts,o.lease_owner,o.lease_until,
                   o.created_at,o.updated_at,o.receipt_ref,o.last_error_code
            FROM audit_events_v1 e JOIN audit_outbox_v1 o USING(event_id)
            WHERE e.event_id=?
        """, (event_id,)).fetchone()
        if row is None:
            raise KeyError(event_id)
        expected = hashlib.sha256(
            b"AIOS-AUDIT-OUTBOX-EVENT-v1\\0" + row[1].encode("utf-8") + b"\\0" + row[2].encode("utf-8")
        ).hexdigest()
        if not hmac.compare_digest(expected, row[3]):
            raise RuntimeError("audit event integrity check failed")
        return self._record(row)

    def claim(self, event_id: str, *, worker_id: str, now: datetime, lease_seconds: int = 30) -> OutboxRecord:
        """Claim only PENDING work. Expired/ambiguous claims are never auto-replayed."""
        if not isinstance(worker_id, str) or not worker_id.strip():
            raise ValueError("worker_id must be a non-empty string")
        if isinstance(lease_seconds, bool) or not isinstance(lease_seconds, int) or lease_seconds <= 0:
            raise ValueError("lease_seconds must be a positive integer")
        current = datetime.fromisoformat(self._utc(now, "now"))
        until = (current + timedelta(seconds=lease_seconds)).isoformat()
        self._db.execute("BEGIN IMMEDIATE")
        try:
            cursor = self._db.execute("""
                UPDATE audit_outbox_v1
                SET status='CLAIMED', attempts=attempts+1, lease_owner=?,
                    lease_until=?, updated_at=?
                WHERE event_id=? AND status='PENDING'
            """, (worker_id, until, current.isoformat(), event_id))
            if cursor.rowcount != 1:
                raise RuntimeError("outbox event is not claimable")
            self._db.execute("COMMIT")
        except Exception:
            if self._db.in_transaction:
                self._db.execute("ROLLBACK")
            raise
        return self.get(event_id)

    def mark_pre_send_retry(self, event_id: str, *, worker_id: str, now: datetime) -> OutboxRecord:
        """Return to PENDING only when caller can prove no network send was attempted."""
        current = self._utc(now, "now")
        cursor = self._db.execute("""
            UPDATE audit_outbox_v1
            SET status='PENDING', lease_owner=NULL, lease_until=NULL, updated_at=?
            WHERE event_id=? AND status='CLAIMED' AND lease_owner=? AND lease_until>?
        """, (current, event_id, worker_id, current))
        if cursor.rowcount != 1:
            raise RuntimeError("outbox claim does not match worker or state")
        return self.get(event_id)

    def mark_unknown(self, event_id: str, *, worker_id: str, now: datetime, error_code: str) -> OutboxRecord:
        """Record timeout/ambiguous delivery; UNKNOWN is deliberately not claimable."""
        if not isinstance(error_code, str) or not error_code.strip():
            raise ValueError("error_code must be a non-empty string")
        cursor = self._db.execute("""
            UPDATE audit_outbox_v1
            SET status='UNKNOWN', lease_owner=NULL, lease_until=NULL,
                last_error_code=?, updated_at=?
            WHERE event_id=? AND status='CLAIMED' AND lease_owner=? AND lease_until>?
        """, (error_code, self._utc(now, "now"), event_id, worker_id, self._utc(now, "now")))
        if cursor.rowcount != 1:
            raise RuntimeError("outbox claim does not match worker or state")
        return self.get(event_id)

    def mark_delivered(self, event_id: str, *, worker_id: str, now: datetime, receipt_ref: str) -> OutboxRecord:
        if not isinstance(receipt_ref, str) or not receipt_ref.strip():
            raise ValueError("receipt_ref must be a non-empty receiver receipt")
        cursor = self._db.execute("""
            UPDATE audit_outbox_v1
            SET status='DELIVERED', receipt_ref=?, lease_owner=NULL,
                lease_until=NULL, updated_at=?
            WHERE event_id=? AND status='CLAIMED' AND lease_owner=? AND lease_until>?
        """, (receipt_ref, self._utc(now, "now"), event_id, worker_id, self._utc(now, "now")))
        if cursor.rowcount != 1:
            raise RuntimeError("outbox claim does not match worker or state")
        return self.get(event_id)

    def mark_failed(self, event_id: str, *, worker_id: str, now: datetime, error_code: str) -> OutboxRecord:
        """Use only for an authoritative, definitive receiver rejection."""
        if not isinstance(error_code, str) or not error_code.strip():
            raise ValueError("error_code must be a non-empty string")
        cursor = self._db.execute("""
            UPDATE audit_outbox_v1
            SET status='FAILED', last_error_code=?, lease_owner=NULL,
                lease_until=NULL, updated_at=?
            WHERE event_id=? AND status='CLAIMED' AND lease_owner=? AND lease_until>?
        """, (error_code, self._utc(now, "now"), event_id, worker_id, self._utc(now, "now")))
        if cursor.rowcount != 1:
            raise RuntimeError("outbox claim does not match worker or state")
        return self.get(event_id)


    def list_pending(self, *, limit: int = 100) -> tuple[OutboxRecord, ...]:
        """Return a bounded snapshot of PENDING events in creation order."""
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 1000:
            raise ValueError("limit must be an integer between 1 and 1000")
        ids = self._db.execute(
            "SELECT event_id FROM audit_outbox_v1 WHERE status='PENDING' "
            "ORDER BY created_at,event_id LIMIT ?", (limit,)
        ).fetchall()
        return tuple(self.get(row[0]) for row in ids)

    def expire_claims(self, *, now: datetime) -> tuple[OutboxRecord, ...]:
        """Move expired claims to UNKNOWN; never assume an interrupted send was absent."""
        current = self._utc(now, "now")
        self._db.execute("BEGIN IMMEDIATE")
        try:
            ids = self._db.execute(
                "SELECT event_id FROM audit_outbox_v1 "
                "WHERE status='CLAIMED' AND lease_until<=? ORDER BY event_id",
                (current,),
            ).fetchall()
            self._db.executemany(
                "UPDATE audit_outbox_v1 SET status='UNKNOWN', lease_owner=NULL, "
                "lease_until=NULL, last_error_code='WORKER_LEASE_EXPIRED', updated_at=? "
                "WHERE event_id=? AND status='CLAIMED'",
                [(current, row[0]) for row in ids],
            )
            self._db.execute("COMMIT")
        except Exception:
            if self._db.in_transaction:
                self._db.execute("ROLLBACK")
            raise
        return tuple(self.get(row[0]) for row in ids)

    def expire_claim_to_unknown(self, event_id: str, *, now: datetime) -> OutboxRecord:
        """Expired worker leases become UNKNOWN, never PENDING or automatically replayable."""
        current = self._utc(now, "now")
        cursor = self._db.execute("""
            UPDATE audit_outbox_v1
            SET status='UNKNOWN', lease_owner=NULL, lease_until=NULL,
                last_error_code='WORKER_LEASE_EXPIRED', updated_at=?
            WHERE event_id=? AND status='CLAIMED' AND lease_until<=?
        """, (current, event_id, current))
        if cursor.rowcount != 1:
            raise RuntimeError("outbox claim is not expired or not CLAIMED")
        return self.get(event_id)

    def resolve_unknown(
        self, event_id: str, *, now: datetime,
        receipt_ref: str | None = None, error_code: str | None = None,
    ) -> OutboxRecord:
        """Resolve UNKNOWN only from an authoritative read-only receiver lookup."""
        if (receipt_ref is None) == (error_code is None):
            raise ValueError("provide exactly one of receipt_ref or error_code")
        if receipt_ref is not None and (not isinstance(receipt_ref, str) or not receipt_ref.strip()):
            raise ValueError("receipt_ref must be a non-empty string")
        if error_code is not None and (not isinstance(error_code, str) or not error_code.strip()):
            raise ValueError("error_code must be a non-empty string")
        if receipt_ref is not None:
            cursor = self._db.execute("""
                UPDATE audit_outbox_v1
                SET status='DELIVERED', receipt_ref=?, updated_at=?
                WHERE event_id=? AND status='UNKNOWN'
            """, (receipt_ref, self._utc(now, "now"), event_id))
        else:
            cursor = self._db.execute("""
                UPDATE audit_outbox_v1
                SET status='FAILED', last_error_code=?, updated_at=?
                WHERE event_id=? AND status='UNKNOWN'
            """, (error_code, self._utc(now, "now"), event_id))
        if cursor.rowcount != 1:
            raise RuntimeError("outbox event is not in UNKNOWN state")
        return self.get(event_id)




    def close(self) -> None:
        self._db.close()


class ReceiverDeliveryOutcome(str, Enum):
    """Authoritative response from an idempotent audit receiver."""

    ACKNOWLEDGED = "ACKNOWLEDGED"
    REJECTED = "REJECTED"
    PENDING = "PENDING"
    UNKNOWN = "UNKNOWN"


@dataclass(frozen=True)
class ReceiverDeliveryResult:
    outcome: ReceiverDeliveryOutcome
    receipt_ref: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.outcome, ReceiverDeliveryOutcome):
            raise ValueError("outcome must be a ReceiverDeliveryOutcome")
        if self.receipt_ref is not None and (
            not isinstance(self.receipt_ref, str) or not self.receipt_ref.strip()
        ):
            raise ValueError("receipt_ref must be a non-empty string when supplied")


class AuditOutboxReceiver(Protocol):
    """Receiver contract; deliver MUST deduplicate by the supplied idempotency key."""

    def deliver(
        self, *, event_id: str, event_type: str, payload: dict,
        idempotency_key: str,
    ) -> ReceiverDeliveryResult:
        raise NotImplementedError

    def lookup_delivery(self, *, event_id: str) -> ReceiverDeliveryResult:
        """Read-only lookup used to resolve UNKNOWN; must never redeliver."""
        raise NotImplementedError


class AuditOutboxDispatcher:
    """Synchronous dispatcher. Network ambiguity is persisted as UNKNOWN."""

    def __init__(self, store: SQLiteAuditOutbox, receiver: AuditOutboxReceiver) -> None:
        if not callable(getattr(receiver, "deliver", None)) or not callable(
            getattr(receiver, "lookup_delivery", None)
        ):
            raise TypeError("receiver must implement deliver and lookup_delivery")
        self._store = store
        self._receiver = receiver

    def dispatch(self, event_id: str, *, worker_id: str, now: datetime) -> OutboxRecord:
        claimed = self._store.claim(event_id, worker_id=worker_id, now=now)
        payload = json.loads(claimed.payload_json)
        try:
            result = self._receiver.deliver(
                event_id=claimed.event_id,
                event_type=claimed.event_type,
                payload=payload,
                idempotency_key=claimed.idempotency_key,
            )
        except TimeoutError:
            return self._store.mark_unknown(
                event_id, worker_id=worker_id, now=now,
                error_code="DELIVERY_TIMEOUT",
            )
        except Exception:
            # Once the receiver call has begun, an arbitrary exception does not
            # prove that the remote side effect did not happen.
            return self._store.mark_unknown(
                event_id, worker_id=worker_id, now=now,
                error_code="DELIVERY_OUTCOME_UNCERTAIN",
            )
        if not isinstance(result, ReceiverDeliveryResult):
            return self._store.mark_unknown(
                event_id, worker_id=worker_id, now=now,
                error_code="INVALID_RECEIVER_RESPONSE",
            )
        if result.outcome is ReceiverDeliveryOutcome.ACKNOWLEDGED:
            if not result.receipt_ref:
                return self._store.mark_unknown(
                    event_id, worker_id=worker_id, now=now,
                    error_code="ACK_WITHOUT_RECEIPT",
                )
            return self._store.mark_delivered(
                event_id, worker_id=worker_id, now=now,
                receipt_ref=result.receipt_ref,
            )
        if result.outcome is ReceiverDeliveryOutcome.REJECTED:
            return self._store.mark_failed(
                event_id, worker_id=worker_id, now=now,
                error_code="RECEIVER_REJECTED",
            )
        return self._store.mark_unknown(
            event_id, worker_id=worker_id, now=now,
            error_code="RECEIVER_PENDING_OR_UNKNOWN",
        )

    def reconcile_unknown(self, event_id: str, *, now: datetime) -> OutboxRecord:
        """Resolve UNKNOWN by read-only receiver lookup; never calls deliver()."""
        record = self._store.get(event_id)
        if record.status is not OutboxStatus.UNKNOWN:
            raise RuntimeError("only UNKNOWN outbox events can be reconciled")
        try:
            result = self._receiver.lookup_delivery(event_id=event_id)
        except Exception:
            return record
        if not isinstance(result, ReceiverDeliveryResult):
            return record
        if result.outcome is ReceiverDeliveryOutcome.ACKNOWLEDGED and result.receipt_ref:
            return self._store.resolve_unknown(
                event_id, now=now, receipt_ref=result.receipt_ref,
            )
        if result.outcome is ReceiverDeliveryOutcome.REJECTED:
            return self._store.resolve_unknown(
                event_id, now=now, error_code="RECEIVER_REJECTED",
            )
        return record

    def close(self) -> None:
        self._store.close()
