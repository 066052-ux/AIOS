"""Durable legal-hold state and atomic H007 retention purge controls."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import math
import re

from .audit_outbox import AuditOutboxError, SQLiteAuditOutbox

_CODE = re.compile(r"^[a-z][a-z0-9_.-]{0,63}$")


class AuditRetentionStoreError(AuditOutboxError):
    """Retention or legal-hold operation could not be completed safely."""


@dataclass(frozen=True)
class AuditPurgePreview:
    eligible_count: int
    held_count: int
    unknown_hold_count: int
    cutoff: datetime


@dataclass(frozen=True)
class AuditPurgeReport:
    purged_count: int
    held_count: int
    unknown_hold_count: int
    cutoff: datetime


class SQLiteAuditRetentionStore:
    """Durable holds and fail-closed purge; both mutations serialize in SQLite."""

    def __init__(self, outbox: SQLiteAuditOutbox) -> None:
        if not isinstance(outbox, SQLiteAuditOutbox):
            raise ValueError("outbox must be SQLiteAuditOutbox")
        self.outbox = outbox
        with outbox._db() as db:
            db.executescript("""
            CREATE TABLE IF NOT EXISTS aios_audit_legal_hold (
                event_id TEXT PRIMARY KEY,
                hold_state TEXT NOT NULL CHECK(hold_state IN ('held', 'clear')),
                actor_code TEXT NOT NULL,
                reason_code TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS aios_audit_legal_hold_history (
                sequence INTEGER PRIMARY KEY AUTOINCREMENT,
                event_id TEXT NOT NULL,
                hold_state TEXT NOT NULL CHECK(hold_state IN ('held', 'clear')),
                actor_code TEXT NOT NULL,
                reason_code TEXT NOT NULL,
                recorded_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_aios_audit_hold_history_event
                ON aios_audit_legal_hold_history(event_id, sequence);
            """)

    @staticmethod
    def _timestamp(value: datetime) -> str:
        if not isinstance(value, datetime) or value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("timestamp must be timezone-aware")
        return value.astimezone(timezone.utc).isoformat()

    @staticmethod
    def _code(value: str, name: str) -> str:
        if not isinstance(value, str) or not _CODE.fullmatch(value):
            raise ValueError(f"{name} must be a controlled lowercase code")
        return value

    def set_legal_hold(
        self, event_id: str, *, held: bool, actor_code: str, reason_code: str, at: datetime
    ) -> None:
        if not isinstance(held, bool):
            raise ValueError("held must be bool")
        event_id = self.outbox._id(event_id)
        actor_code = self._code(actor_code, "actor_code")
        reason_code = self._code(reason_code, "reason_code")
        recorded_at = self._timestamp(at)
        state = "held" if held else "clear"
        with self.outbox._db() as db:
            db.execute("BEGIN IMMEDIATE")
            if db.execute(
                "SELECT 1 FROM aios_audit_purge_tombstones WHERE event_id = ?", (event_id,)
            ).fetchone():
                raise AuditRetentionStoreError("purged event cannot be placed on legal hold")
            if not db.execute(
                "SELECT 1 FROM aios_audit_outbox WHERE event_id = ?", (event_id,)
            ).fetchone():
                raise AuditRetentionStoreError("audit event not found")
            db.execute(
                """INSERT INTO aios_audit_legal_hold(event_id, hold_state, actor_code, reason_code, updated_at)
                   VALUES (?, ?, ?, ?, ?)
                   ON CONFLICT(event_id) DO UPDATE SET hold_state=excluded.hold_state,
                   actor_code=excluded.actor_code, reason_code=excluded.reason_code, updated_at=excluded.updated_at""",
                (event_id, state, actor_code, reason_code, recorded_at),
            )
            db.execute(
                """INSERT INTO aios_audit_legal_hold_history
                   (event_id, hold_state, actor_code, reason_code, recorded_at)
                   VALUES (?, ?, ?, ?, ?)""",
                (event_id, state, actor_code, reason_code, recorded_at),
            )
            db.commit()

    def preview_purge(self, *, now: datetime, retention_seconds: float) -> AuditPurgePreview:
        cutoff = self._cutoff(now, retention_seconds)
        with self.outbox._db() as db:
            eligible = db.execute(
                """SELECT COUNT(*) FROM aios_audit_outbox o
                   JOIN aios_audit_legal_hold h ON h.event_id=o.event_id
                   WHERE o.status='delivered' AND o.delivered_at<=? AND h.hold_state='clear'""",
                (cutoff.isoformat(),),
            ).fetchone()[0]
            held = db.execute(
                """SELECT COUNT(*) FROM aios_audit_outbox o
                   JOIN aios_audit_legal_hold h ON h.event_id=o.event_id
                   WHERE o.status='delivered' AND o.delivered_at<=? AND h.hold_state='held'""",
                (cutoff.isoformat(),),
            ).fetchone()[0]
            unknown = db.execute(
                """SELECT COUNT(*) FROM aios_audit_outbox o
                   LEFT JOIN aios_audit_legal_hold h ON h.event_id=o.event_id
                   WHERE o.status='delivered' AND o.delivered_at<=? AND h.event_id IS NULL""",
                (cutoff.isoformat(),),
            ).fetchone()[0]
        return AuditPurgePreview(int(eligible), int(held), int(unknown), cutoff)

    def purge_expired(
        self, *, now: datetime, retention_seconds: float, limit: int = 100
    ) -> AuditPurgeReport:
        cutoff = self._cutoff(now, retention_seconds)
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 10000:
            raise ValueError("limit must be between 1 and 10000")
        purged_at = self._timestamp(now)
        with self.outbox._db() as db:
            db.execute("BEGIN IMMEDIATE")
            eligible = db.execute(
                """SELECT o.event_id FROM aios_audit_outbox o
                   JOIN aios_audit_legal_hold h ON h.event_id=o.event_id
                   WHERE o.status='delivered' AND o.delivered_at<=? AND h.hold_state='clear'
                   ORDER BY o.delivered_at, o.event_id LIMIT ?""",
                (cutoff.isoformat(), limit),
            ).fetchall()
            held = db.execute(
                """SELECT COUNT(*) FROM aios_audit_outbox o
                   JOIN aios_audit_legal_hold h ON h.event_id=o.event_id
                   WHERE o.status='delivered' AND o.delivered_at<=? AND h.hold_state='held'""",
                (cutoff.isoformat(),),
            ).fetchone()[0]
            unknown = db.execute(
                """SELECT COUNT(*) FROM aios_audit_outbox o
                   LEFT JOIN aios_audit_legal_hold h ON h.event_id=o.event_id
                   WHERE o.status='delivered' AND o.delivered_at<=? AND h.event_id IS NULL""",
                (cutoff.isoformat(),),
            ).fetchone()[0]
            for row in eligible:
                event_id = row["event_id"]
                db.execute(
                    "INSERT INTO aios_audit_purge_tombstones(event_id, purged_at, reason_code) VALUES (?, ?, ?)",
                    (event_id, purged_at, "retention_expired"),
                )
                db.execute(
                    "DELETE FROM aios_audit_outbox WHERE event_id=? AND status='delivered'",
                    (event_id,),
                )
            db.commit()
        return AuditPurgeReport(len(eligible), int(held), int(unknown), cutoff)

    @classmethod
    def _cutoff(cls, now: datetime, retention_seconds: float) -> datetime:
        if isinstance(retention_seconds, bool) or not isinstance(retention_seconds, (int, float)):
            raise ValueError("retention_seconds must be finite and positive")
        if not math.isfinite(float(retention_seconds)) or retention_seconds <= 0:
            raise ValueError("retention_seconds must be finite and positive")
        return datetime.fromisoformat(cls._timestamp(now)) - timedelta(seconds=float(retention_seconds))
