"""F7K writer-side fencing reference implementation.

This SQLite implementation demonstrates monotonic per-writer token acceptance.
It is a local test/reference adapter, not a distributed fencing authority.
"""
from __future__ import annotations

import sqlite3
import threading


class WriterFenceError(RuntimeError):
    """Reject malformed fencing scope or token values."""


def _required_text(value: object, field: str) -> str:
    if not isinstance(value, str) or not value:
        raise WriterFenceError(f"{field} must be a non-empty string")
    return value


def _positive_token(value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise WriterFenceError("fencing token must be a positive integer")
    return value


class SQLiteWriterFenceStore:
    """Per-writer monotonic fencing state with transactional local persistence.

    Every write path must call authorize_write immediately before mutation.
    A deployment must ensure every write-capable target enforces its own
    accepted token. SQLite does not provide cross-region consensus or protect
    a writer that has not yet received the newest token.
    """

    def __init__(self, connection: sqlite3.Connection) -> None:
        self.connection = connection
        self._lock = threading.RLock()
        self.connection.execute(
            """
            CREATE TABLE IF NOT EXISTS writer_fence_state (
                tenant_ref TEXT NOT NULL,
                stream_ref TEXT NOT NULL,
                writer_id TEXT NOT NULL,
                highest_token INTEGER NOT NULL CHECK(highest_token > 0),
                drill_id TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                PRIMARY KEY (tenant_ref, stream_ref, writer_id)
            )
            """
        )
        self.connection.execute(
            """
            CREATE TABLE IF NOT EXISTS writer_fence_events (
                tenant_ref TEXT NOT NULL,
                stream_ref TEXT NOT NULL,
                writer_id TEXT NOT NULL,
                fencing_token INTEGER NOT NULL CHECK(fencing_token > 0),
                drill_id TEXT NOT NULL,
                accepted_at TEXT NOT NULL,
                PRIMARY KEY (tenant_ref, stream_ref, writer_id, fencing_token)
            )
            """
        )
        self.connection.execute(
            """
            CREATE TRIGGER IF NOT EXISTS writer_fence_events_no_update
            BEFORE UPDATE ON writer_fence_events
            BEGIN SELECT RAISE(ABORT, 'writer fence events are append-only'); END
            """
        )
        self.connection.execute(
            """
            CREATE TRIGGER IF NOT EXISTS writer_fence_events_no_delete
            BEFORE DELETE ON writer_fence_events
            BEGIN SELECT RAISE(ABORT, 'writer fence events are append-only'); END
            """
        )
        self.connection.commit()

    def advance(
        self, *, tenant_ref: str, stream_ref: str, writer_id: str,
        fencing_token: int, drill_id: str, accepted_at: str,
    ) -> bool:
        """Advance one writer's accepted token; same-token/same-drill is idempotent."""
        tenant = _required_text(tenant_ref, "tenant_ref")
        stream = _required_text(stream_ref, "stream_ref")
        writer = _required_text(writer_id, "writer_id")
        token = _positive_token(fencing_token)
        drill = _required_text(drill_id, "drill_id")
        timestamp = _required_text(accepted_at, "accepted_at")

        with self._lock:
            try:
                self.connection.execute("BEGIN IMMEDIATE")
                row = self.connection.execute(
                    """
                    SELECT highest_token, drill_id FROM writer_fence_state
                    WHERE tenant_ref=? AND stream_ref=? AND writer_id=?
                    """,
                    (tenant, stream, writer),
                ).fetchone()
                if row is not None and token < row[0]:
                    self.connection.rollback()
                    return False
                if row is not None and token == row[0]:
                    self.connection.rollback()
                    return row[1] == drill

                self.connection.execute(
                    """
                    INSERT INTO writer_fence_state
                        (tenant_ref, stream_ref, writer_id, highest_token, drill_id, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?)
                    ON CONFLICT(tenant_ref, stream_ref, writer_id) DO UPDATE SET
                        highest_token=excluded.highest_token,
                        drill_id=excluded.drill_id,
                        updated_at=excluded.updated_at
                    """,
                    (tenant, stream, writer, token, drill, timestamp),
                )
                self.connection.execute(
                    """
                    INSERT INTO writer_fence_events
                        (tenant_ref, stream_ref, writer_id, fencing_token, drill_id, accepted_at)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (tenant, stream, writer, token, drill, timestamp),
                )
                self.connection.commit()
                return True
            except Exception:
                self.connection.rollback()
                raise

    def authorize_write(
        self, *, tenant_ref: str, stream_ref: str, writer_id: str,
        fencing_token: int, drill_id: str,
    ) -> bool:
        """Allow a write only when token and drill exactly match this writer's current fence."""
        tenant = _required_text(tenant_ref, "tenant_ref")
        stream = _required_text(stream_ref, "stream_ref")
        writer = _required_text(writer_id, "writer_id")
        token = _positive_token(fencing_token)
        drill = _required_text(drill_id, "drill_id")
        with self._lock:
            row = self.connection.execute(
                """
                SELECT highest_token, drill_id FROM writer_fence_state
                WHERE tenant_ref=? AND stream_ref=? AND writer_id=?
                """,
                (tenant, stream, writer),
            ).fetchone()
        return row is not None and row[0] == token and row[1] == drill

    def highest_token(self, *, tenant_ref: str, stream_ref: str, writer_id: str) -> int:
        tenant = _required_text(tenant_ref, "tenant_ref")
        stream = _required_text(stream_ref, "stream_ref")
        writer = _required_text(writer_id, "writer_id")
        with self._lock:
            row = self.connection.execute(
                """
                SELECT highest_token FROM writer_fence_state
                WHERE tenant_ref=? AND stream_ref=? AND writer_id=?
                """,
                (tenant, stream, writer),
            ).fetchone()
        return row[0] if row is not None else 0

    def event_count(self, *, tenant_ref: str, stream_ref: str, writer_id: str) -> int:
        tenant = _required_text(tenant_ref, "tenant_ref")
        stream = _required_text(stream_ref, "stream_ref")
        writer = _required_text(writer_id, "writer_id")
        with self._lock:
            row = self.connection.execute(
                """
                SELECT COUNT(*) FROM writer_fence_events
                WHERE tenant_ref=? AND stream_ref=? AND writer_id=?
                """,
                (tenant, stream, writer),
            ).fetchone()
        return int(row[0])


__all__ = ["SQLiteWriterFenceStore", "WriterFenceError"]
