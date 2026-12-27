"""Privacy-minimal, bounded audit records for retention maintenance."""

from __future__ import annotations

from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
import sqlite3
import time
import uuid
from typing import Callable

from .retention_maintenance import run_retention_maintenance


class RetentionAuditError(ValueError):
    """Raised for invalid retention audit configuration or records."""


_EVENT_TYPES = {"run_started", "batch_succeeded", "batch_failed", "run_succeeded", "run_failed"}
_OPERATIONS = {"inbox_terminal", "pending_requests", "processed_requests"}


def _positive_int(value: object, field: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise RetentionAuditError(f"{field} must be a positive integer")
    return value


class SQLiteRetentionAuditStore:
    """Append-only audit events with a hard count-based retention ceiling.

    The store intentionally has no columns for message, request, sender, cluster,
    scope, payload, signature, or arbitrary metadata values.
    """

    def __init__(self, database: str | Path, *, max_events: int):
        self.max_events = _positive_int(max_events, "max_events")
        if str(database) == ":memory:":
            raise RetentionAuditError("retention audit store requires file-backed SQLite")
        path = Path(database).expanduser().resolve()
        path.parent.mkdir(parents=True, exist_ok=True)
        self.database = str(path)
        with closing(self._connect()) as db:
            db.execute("""
                CREATE TABLE IF NOT EXISTS retention_audit_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    run_id TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    policy_version TEXT NOT NULL,
                    occurred_at TEXT NOT NULL,
                    operation TEXT,
                    batch_number INTEGER,
                    status TEXT NOT NULL,
                    deleted_rows INTEGER,
                    duration_ms INTEGER,
                    error_class TEXT
                )
            """)
            db.execute("""
                CREATE INDEX IF NOT EXISTS idx_retention_audit_run
                ON retention_audit_events(run_id, id)
            """)

    def _connect(self) -> sqlite3.Connection:
        db = sqlite3.connect(self.database, timeout=30, isolation_level=None)
        db.execute("PRAGMA busy_timeout=30000")
        db.execute("PRAGMA synchronous=FULL")
        return db

    def record_event(
        self, *, run_id: str, event_type: str, policy_version: str,
        occurred_at: str, status: str, operation: str | None = None,
        batch_number: int | None = None, deleted_rows: int | None = None,
        duration_ms: int | None = None, error_class: str | None = None,
    ) -> None:
        if not isinstance(run_id, str) or len(run_id) != 32 or any(c not in "0123456789abcdef" for c in run_id):
            raise RetentionAuditError("run_id must be a lowercase UUID hex string")
        if event_type not in _EVENT_TYPES:
            raise RetentionAuditError("event_type is not supported")
        if not isinstance(policy_version, str) or not policy_version or len(policy_version) > 64:
            raise RetentionAuditError("policy_version must be a non-empty string of at most 64 characters")
        if not isinstance(occurred_at, str) or not occurred_at.endswith("Z"):
            raise RetentionAuditError("occurred_at must be a UTC timestamp with Z suffix")
        try:
            parsed = datetime.fromisoformat(occurred_at[:-1] + "+00:00")
        except ValueError as exc:
            raise RetentionAuditError("occurred_at is invalid") from exc
        if parsed.utcoffset() is None or parsed.utcoffset().total_seconds() != 0:
            raise RetentionAuditError("occurred_at must be UTC")
        if not isinstance(status, str) or not status or len(status) > 40:
            raise RetentionAuditError("status must be a non-empty string of at most 40 characters")
        if operation is not None and operation not in _OPERATIONS:
            raise RetentionAuditError("operation is not supported")
        if batch_number is not None and (
            isinstance(batch_number, bool) or not isinstance(batch_number, int) or batch_number <= 0
        ):
            raise RetentionAuditError("batch_number must be a positive integer")
        for value, field in ((deleted_rows, "deleted_rows"), (duration_ms, "duration_ms")):
            if value is not None and (isinstance(value, bool) or not isinstance(value, int) or value < 0):
                raise RetentionAuditError(f"{field} must be a non-negative integer")
        if error_class is not None and (
            not isinstance(error_class, str) or not error_class.isidentifier() or len(error_class) > 80
        ):
            raise RetentionAuditError("error_class must be a simple exception class name")

        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                db.execute("""
                    INSERT INTO retention_audit_events
                    (run_id, event_type, policy_version, occurred_at, operation,
                     batch_number, status, deleted_rows, duration_ms, error_class)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """, (run_id, event_type, policy_version, occurred_at, operation,
                      batch_number, status, deleted_rows, duration_ms, error_class))
                db.execute("""
                    DELETE FROM retention_audit_events
                    WHERE id NOT IN (
                        SELECT id FROM retention_audit_events ORDER BY id DESC LIMIT ?
                    )
                """, (self.max_events,))
                db.commit()
            except Exception:
                db.rollback()
                raise

    def list_events(self, *, limit: int = 100) -> list[dict[str, object]]:
        limit = _positive_int(limit, "limit")
        with closing(self._connect()) as db:
            db.row_factory = sqlite3.Row
            rows = db.execute("""
                SELECT run_id, event_type, policy_version, occurred_at, operation,
                       batch_number, status, deleted_rows, duration_ms, error_class
                FROM retention_audit_events ORDER BY id DESC LIMIT ?
            """, (limit,)).fetchall()
        return [dict(row) for row in rows]


class _AuditState:
    def __init__(self, store: object, run_id: str, policy_version: str):
        self.store = store
        self.run_id = run_id
        self.policy_version = policy_version
        self.events_written = 0
        self.write_errors = 0

    def emit(self, event_type: str, *, status: str, operation: str | None = None,
             batch_number: int | None = None, deleted_rows: int | None = None,
             duration_ms: int | None = None, error_class: str | None = None) -> None:
        try:
            self.store.record_event(
                run_id=self.run_id, event_type=event_type,
                policy_version=self.policy_version,
                occurred_at=datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z"),
                status=status, operation=operation, batch_number=batch_number,
                deleted_rows=deleted_rows, duration_ms=duration_ms, error_class=error_class,
            )
            self.events_written += 1
        except Exception:
            # Audit persistence is deliberately not a prerequisite for cleanup.
            self.write_errors += 1

    def summary(self) -> dict[str, object]:
        return {
            "status": "degraded" if self.write_errors else "complete",
            "events_written": self.events_written,
            "write_errors": self.write_errors,
            "run_id": self.run_id,
        }


class _AuditedStoreProxy:
    _METHODS = {
        "delete_received_before": "inbox_terminal",
        "delete_expired_pending_requests": "pending_requests",
        "delete_processed_before": "processed_requests",
    }

    def __init__(self, wrapped: object, audit: _AuditState):
        self._wrapped = wrapped
        self._audit = audit
        self._batches = {name: 0 for name in self._METHODS.values()}

    def __getattr__(self, name: str):
        target = getattr(self._wrapped, name)
        operation = self._METHODS.get(name)
        if operation is None or not callable(target):
            return target

        def audited_call(*args, **kwargs):
            self._batches[operation] += 1
            batch_number = self._batches[operation]
            started = time.monotonic()
            try:
                deleted = target(*args, **kwargs)
            except Exception as exc:
                self._audit.emit(
                    "batch_failed", status="failed", operation=operation,
                    batch_number=batch_number,
                    duration_ms=max(0, int((time.monotonic() - started) * 1000)),
                    error_class=type(exc).__name__,
                )
                raise
            self._audit.emit(
                "batch_succeeded", status="succeeded", operation=operation,
                batch_number=batch_number, deleted_rows=deleted,
                duration_ms=max(0, int((time.monotonic() - started) * 1000)),
            )
            return deleted

        return audited_call


def run_retention_maintenance_with_audit(
    *, audit_store: object, policy, replay_store: object,
    request_store: object, now: datetime, **maintenance_options,
) -> dict[str, object]:
    """Run existing maintenance with run/batch audit; audit failures never block cleanup."""
    if not callable(getattr(audit_store, "record_event", None)):
        raise RetentionAuditError("audit_store must implement record_event")
    run_id = uuid.uuid4().hex
    audit = _AuditState(audit_store, run_id, policy.version)
    audit.emit("run_started", status="started")
    started = time.monotonic()
    try:
        result = run_retention_maintenance(
            policy=policy,
            replay_store=_AuditedStoreProxy(replay_store, audit),
            request_store=_AuditedStoreProxy(request_store, audit),
            now=now,
            **maintenance_options,
        )
    except Exception as exc:
        audit.emit(
            "run_failed", status="failed",
            duration_ms=max(0, int((time.monotonic() - started) * 1000)),
            error_class=type(exc).__name__,
        )
        try:
            setattr(exc, "retention_audit", audit.summary())
        except Exception:
            pass
        raise
    audit.emit(
        "run_succeeded", status=str(result["status"]),
        duration_ms=max(0, int((time.monotonic() - started) * 1000)),
        deleted_rows=sum(
            int(item["deleted_rows"]) for item in result["operations"].values()
        ),
    )
    result["audit"] = audit.summary()
    return result


__all__ = [
    "RetentionAuditError",
    "SQLiteRetentionAuditStore",
    "run_retention_maintenance_with_audit",
]
