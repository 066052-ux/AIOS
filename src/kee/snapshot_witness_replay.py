"""Durable replay protection for signed snapshot-witness sync envelopes.

Freshness is evaluated against a receiver-supplied clock. The sender's signed
issued_at is never treated as trusted time. Pending outbound requests are
persisted so responses can be correlated exactly once across process restarts.
"""
from __future__ import annotations

from contextlib import closing
from datetime import datetime, timedelta, timezone
from hashlib import sha256
from pathlib import Path
import sqlite3
from typing import Mapping

from kee.anchor_protocol import canonical_json
from kee.snapshot_witness_sync import (
    SnapshotWitnessSyncError,
    verify_sync_message,
)


class SnapshotWitnessReplayError(ValueError):
    """A replayed, stale, unsolicited, or inconsistently correlated sync message."""


def _utc(value: object, field: str) -> datetime:
    if not isinstance(value, str) or not value.endswith("Z"):
        raise SnapshotWitnessReplayError(f"{field} must be UTC with Z suffix")
    try:
        parsed = datetime.fromisoformat(value[:-1] + "+00:00")
    except ValueError as exc:
        raise SnapshotWitnessReplayError(f"{field} is invalid") from exc
    if parsed.utcoffset() != timedelta(0):
        raise SnapshotWitnessReplayError(f"{field} must be UTC")
    return parsed.astimezone(timezone.utc)


def _identifier(value: object, field: str) -> str:
    if (not isinstance(value, str) or not value.strip() or len(value) > 256
            or any(ord(char) < 32 or ord(char) == 127 for char in value)):
        raise SnapshotWitnessReplayError(f"{field} must be a valid identifier")
    return value


class SQLiteSnapshotWitnessReplayStore:
    """File-backed durable replay and one-time response-correlation store."""

    def __init__(self, database: str | Path):
        self.database = str(database)
        if self.database == ":memory:":
            raise ValueError("snapshot witness replay store requires file-backed SQLite")
        Path(self.database).expanduser().resolve().parent.mkdir(parents=True, exist_ok=True)
        with closing(self._connect()) as db:
            db.execute("""CREATE TABLE IF NOT EXISTS received_sync_messages (
                message_id TEXT PRIMARY KEY,
                sender_node_id TEXT NOT NULL,
                message_type TEXT NOT NULL,
                request_id TEXT,
                cluster_id TEXT NOT NULL,
                scope_id TEXT NOT NULL,
                issued_at TEXT NOT NULL,
                received_at TEXT NOT NULL,
                message_sha256 TEXT NOT NULL
            )""")
            db.execute("""CREATE TABLE IF NOT EXISTS pending_sync_requests (
                request_id TEXT PRIMARY KEY,
                peer_node_id TEXT NOT NULL,
                cluster_id TEXT NOT NULL,
                scope_id TEXT NOT NULL,
                created_at TEXT NOT NULL,
                expires_at TEXT NOT NULL
            )""")
            db.commit()

    def _connect(self) -> sqlite3.Connection:
        db = sqlite3.connect(self.database, timeout=30, isolation_level=None)
        db.execute("PRAGMA busy_timeout=30000")
        db.execute("PRAGMA journal_mode=WAL")
        db.execute("PRAGMA synchronous=FULL")
        return db

    def register_pending_request(
        self, *, request_id: str, peer_node_id: str, cluster_id: str,
        scope_id: str, created_at: str, expires_at: str,
    ) -> None:
        """Persist an outbound request message_id before sending it to the peer."""
        request = _identifier(request_id, "request_id")
        peer = _identifier(peer_node_id, "peer_node_id")
        cluster = _identifier(cluster_id, "cluster_id")
        scope = _identifier(scope_id, "scope_id")
        created = _utc(created_at, "created_at")
        expires = _utc(expires_at, "expires_at")
        if expires <= created:
            raise SnapshotWitnessReplayError("pending request expiry must follow creation")
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                db.execute(
                    "INSERT INTO pending_sync_requests "
                    "(request_id, peer_node_id, cluster_id, scope_id, created_at, expires_at) "
                    "VALUES (?, ?, ?, ?, ?, ?)",
                    (request, peer, cluster, scope, created_at, expires_at),
                )
                db.commit()
            except sqlite3.IntegrityError as exc:
                db.rollback()
                raise SnapshotWitnessReplayError("pending request_id already registered") from exc
            except Exception:
                db.rollback()
                raise

    def accept_message(
        self, signed: Mapping[str, object], *,
        trusted_node_keys: Mapping[str, bytes],
        expected_cluster_id: str,
        expected_scope_id: str,
        expected_recipient_node_id: str,
        now: str,
        max_age_seconds: int = 300,
        max_future_skew_seconds: int = 30,
    ) -> dict[str, object]:
        """Verify, freshness-check, and durably consume a signed message exactly once."""
        if (isinstance(max_age_seconds, bool) or not isinstance(max_age_seconds, int)
                or max_age_seconds < 0):
            raise SnapshotWitnessReplayError("max_age_seconds must be a non-negative integer")
        if (isinstance(max_future_skew_seconds, bool)
                or not isinstance(max_future_skew_seconds, int)
                or max_future_skew_seconds < 0):
            raise SnapshotWitnessReplayError("max_future_skew_seconds must be a non-negative integer")
        receiver_time = _utc(now, "now")
        try:
            statement = verify_sync_message(
                signed,
                trusted_node_keys=trusted_node_keys,
                expected_cluster_id=expected_cluster_id,
                expected_scope_id=expected_scope_id,
                expected_recipient_node_id=expected_recipient_node_id,
            )
        except SnapshotWitnessSyncError as exc:
            raise SnapshotWitnessReplayError(f"sync authentication failed: {exc}") from exc

        issued = _utc(statement["issued_at"], "issued_at")
        age = (receiver_time - issued).total_seconds()
        if age > max_age_seconds:
            raise SnapshotWitnessReplayError("sync message is stale")
        if age < -max_future_skew_seconds:
            raise SnapshotWitnessReplayError("sync message issued_at is too far in the future")

        message_id = _identifier(statement["message_id"], "message_id")
        sender = _identifier(statement["sender_node_id"], "sender_node_id")
        message_type = statement["message_type"]
        request_id = statement["request_id"]
        digest = sha256(canonical_json(dict(signed))).hexdigest()

        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                if db.execute(
                    "SELECT 1 FROM received_sync_messages WHERE message_id=?", (message_id,)
                ).fetchone():
                    raise SnapshotWitnessReplayError("sync message replay detected")

                if message_type == "sync_response":
                    pending = db.execute(
                        "SELECT peer_node_id, cluster_id, scope_id, expires_at "
                        "FROM pending_sync_requests WHERE request_id=?",
                        (request_id,),
                    ).fetchone()
                    if pending is None:
                        raise SnapshotWitnessReplayError("unsolicited or already consumed sync response")
                    peer, cluster, scope, expires_at = pending
                    if (sender != peer or cluster != statement["cluster_id"]
                            or scope != statement["scope_id"]):
                        raise SnapshotWitnessReplayError("sync response does not match pending request")
                    if receiver_time > _utc(expires_at, "pending expires_at"):
                        raise SnapshotWitnessReplayError("sync response arrived after request expiry")

                db.execute(
                    "INSERT INTO received_sync_messages "
                    "(message_id, sender_node_id, message_type, request_id, cluster_id, "
                    "scope_id, issued_at, received_at, message_sha256) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (message_id, sender, message_type, request_id,
                     statement["cluster_id"], statement["scope_id"],
                     statement["issued_at"], now, digest),
                )
                if message_type == "sync_response":
                    db.execute(
                        "DELETE FROM pending_sync_requests WHERE request_id=?", (request_id,)
                    )
                db.commit()
            except sqlite3.IntegrityError as exc:
                db.rollback()
                raise SnapshotWitnessReplayError("sync message replay detected") from exc
            except Exception:
                db.rollback()
                raise

        return {
            "status": "accepted",
            "message_id": message_id,
            "message_type": message_type,
            "sender_node_id": sender,
            "request_id": request_id,
            "message_sha256": digest,
        }


__all__ = ["SnapshotWitnessReplayError", "SQLiteSnapshotWitnessReplayStore"]
