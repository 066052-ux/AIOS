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
import json
import sqlite3
import uuid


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
        if not hashlib.compare_digest(expected, row[3]) if hasattr(hashlib, "compare_digest") else expected != row[3]:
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
            WHERE event_id=? AND status='CLAIMED' AND lease_owner=?
        """, (current, event_id, worker_id))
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
            WHERE event_id=? AND status='CLAIMED' AND lease_owner=?
        """, (error_code, self._utc(now, "now"), event_id, worker_id))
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
            WHERE event_id=? AND status='CLAIMED' AND lease_owner=?
        """, (receipt_ref, self._utc(now, "now"), event_id, worker_id))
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
            WHERE event_id=? AND status='CLAIMED' AND lease_owner=?
        """, (error_code, self._utc(now, "now"), event_id, worker_id))
        if cursor.rowcount != 1:
            raise RuntimeError("outbox claim does not match worker or state")
        return self.get(event_id)

    def close(self) -> None:
        self._db.close()
