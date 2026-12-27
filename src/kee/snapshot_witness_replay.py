"""Durable replay protection and crash-recoverable processing for witness sync."""
from __future__ import annotations

from contextlib import closing
from datetime import datetime, timedelta, timezone
from hashlib import sha256
from pathlib import Path
import sqlite3
from typing import Mapping

from kee.anchor_protocol import canonical_json
from kee.snapshot_witness_sync import SnapshotWitnessSyncError, verify_sync_message


class SnapshotWitnessReplayError(ValueError):
    """A replayed, stale, unsolicited, or inconsistently correlated message."""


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


def _epoch_microseconds(value: datetime) -> int:
    """Convert an aware UTC datetime to an exact integer timestamp."""
    delta = value - datetime(1970, 1, 1, tzinfo=timezone.utc)
    return (delta.days * 86400 + delta.seconds) * 1_000_000 + delta.microseconds


def _identifier(value: object, field: str) -> str:
    if (not isinstance(value, str) or not value.strip() or len(value) > 256
            or any(ord(char) < 32 or ord(char) == 127 for char in value)):
        raise SnapshotWitnessReplayError(f"{field} must be a valid identifier")
    return value


def _digest(value: object, field: str, *, nullable: bool = False) -> None:
    if nullable and value is None:
        return
    if (not isinstance(value, str) or len(value) != 64
            or any(char not in "0123456789abcdef" for char in value)):
        raise SnapshotWitnessReplayError(f"{field} must be lowercase SHA-256 hex")


class SQLiteSnapshotWitnessReplayStore:
    """File-backed replay inbox and pending outbound-request store.

    Message reservation and completion are separate so a caller can validate
    and commit a quorum certificate before consuming its response correlation.
    A process crash leaves a processing row that can safely be retried.
    """

    def __init__(self, database: str | Path):
        if str(database) == ":memory:":
            raise ValueError("snapshot witness replay store requires file-backed SQLite")
        database_path = Path(database).expanduser().resolve()
        database_path.parent.mkdir(parents=True, exist_ok=True)
        self.database = str(database_path)
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("""CREATE TABLE IF NOT EXISTS received_sync_messages (
                message_id TEXT PRIMARY KEY,
                sender_node_id TEXT NOT NULL,
                message_type TEXT NOT NULL,
                request_id TEXT,
                cluster_id TEXT NOT NULL,
                scope_id TEXT NOT NULL,
                issued_at TEXT NOT NULL,
                received_at TEXT NOT NULL,
                message_sha256 TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'accepted',
                received_at_us INTEGER
            )""")
            columns = {row[1] for row in db.execute(
                "PRAGMA table_info(received_sync_messages)"
            ).fetchall()}
            if "status" not in columns:
                db.execute(
                    "ALTER TABLE received_sync_messages "
                    "ADD COLUMN status TEXT NOT NULL DEFAULT 'accepted'"
                )
            if "received_at_us" not in columns:
                db.execute(
                    "ALTER TABLE received_sync_messages "
                    "ADD COLUMN received_at_us INTEGER"
                )
            db.execute("""CREATE TABLE IF NOT EXISTS pending_sync_requests (
                request_id TEXT PRIMARY KEY,
                peer_node_id TEXT NOT NULL,
                cluster_id TEXT NOT NULL,
                scope_id TEXT NOT NULL,
                created_at TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                known_generation INTEGER NOT NULL DEFAULT 0,
                known_certificate_sha256 TEXT,
                expires_at_us INTEGER
            )""")
            pending_columns = {row[1] for row in db.execute(
                "PRAGMA table_info(pending_sync_requests)"
            ).fetchall()}
            if "known_generation" not in pending_columns:
                db.execute(
                    "ALTER TABLE pending_sync_requests "
                    "ADD COLUMN known_generation INTEGER NOT NULL DEFAULT 0"
                )
            if "known_certificate_sha256" not in pending_columns:
                db.execute(
                    "ALTER TABLE pending_sync_requests "
                    "ADD COLUMN known_certificate_sha256 TEXT"
                )
            if "expires_at_us" not in pending_columns:
                db.execute(
                    "ALTER TABLE pending_sync_requests "
                    "ADD COLUMN expires_at_us INTEGER"
                )
            def has_expected_index(table: str, index_name: str, expected: tuple[str, ...]) -> bool:
                index_rows = db.execute(f"PRAGMA index_list({table})").fetchall()
                matching = next((row for row in index_rows if row[1] == index_name), None)
                is_partial = (
                    bool(matching[4])
                    if matching is not None and len(matching) > 4
                    else False
                )
                if matching is None or matching[2] != 0 or is_partial:
                    return False
                columns = tuple(
                    row[2] for row in db.execute(f"PRAGMA index_info({index_name})").fetchall()
                )
                return columns == expected

            indexes = (
                (
                    "received_sync_messages",
                    "idx_received_sync_messages_retention",
                    ("status", "received_at_us", "message_id"),
                ),
                (
                    "pending_sync_requests",
                    "idx_pending_sync_requests_retention",
                    ("expires_at_us", "request_id"),
                ),
            )
            for table, index_name, expected_columns in indexes:
                if not has_expected_index(table, index_name, expected_columns):
                    db.execute(f"DROP INDEX IF EXISTS {index_name}")
                    db.execute(
                        f"CREATE INDEX {index_name} ON {table}({', '.join(expected_columns)})"
                    )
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
        known_generation: int = 0, known_certificate_sha256: str | None = None,
    ) -> None:
        """Persist a locally signed outbound request before transmitting it."""
        request = _identifier(request_id, "request_id")
        peer = _identifier(peer_node_id, "peer_node_id")
        cluster = _identifier(cluster_id, "cluster_id")
        scope = _identifier(scope_id, "scope_id")
        created = _utc(created_at, "created_at")
        expires = _utc(expires_at, "expires_at")
        if expires <= created:
            raise SnapshotWitnessReplayError("pending request expiry must follow creation")
        if (isinstance(known_generation, bool) or not isinstance(known_generation, int)
                or known_generation < 0):
            raise SnapshotWitnessReplayError("known_generation must be a non-negative integer")
        _digest(known_certificate_sha256, "known_certificate_sha256", nullable=True)
        if (known_generation == 0) != (known_certificate_sha256 is None):
            raise SnapshotWitnessReplayError("known generation and certificate hash disagree")
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                db.execute(
                    "INSERT INTO pending_sync_requests "
                    "(request_id, peer_node_id, cluster_id, scope_id, created_at, expires_at, "
                    "known_generation, known_certificate_sha256, expires_at_us) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (request, peer, cluster, scope, created_at, expires_at,
                     known_generation, known_certificate_sha256, _epoch_microseconds(expires)),
                )
                db.commit()
            except sqlite3.IntegrityError as exc:
                db.rollback()
                raise SnapshotWitnessReplayError("pending request_id already registered") from exc
            except Exception:
                db.rollback()
                raise

    def begin_receive(
        self, signed: Mapping[str, object], *,
        trusted_node_keys: Mapping[str, bytes],
        expected_cluster_id: str, expected_scope_id: str,
        expected_recipient_node_id: str, now: str,
        max_age_seconds: int = 300, max_future_skew_seconds: int = 30,
    ) -> dict[str, object]:
        """Authenticate and reserve an inbox message; safe to retry after a crash."""
        for value, name in ((max_age_seconds, "max_age_seconds"),
                            (max_future_skew_seconds, "max_future_skew_seconds")):
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                raise SnapshotWitnessReplayError(f"{name} must be a non-negative integer")
        receiver_time = _utc(now, "now")
        try:
            statement = verify_sync_message(
                signed, trusted_node_keys=trusted_node_keys,
                expected_cluster_id=expected_cluster_id,
                expected_scope_id=expected_scope_id,
                expected_recipient_node_id=expected_recipient_node_id,
            )
        except SnapshotWitnessSyncError as exc:
            raise SnapshotWitnessReplayError(f"sync authentication failed: {exc}") from exc

        issued = _utc(statement["issued_at"], "issued_at")
        age = (receiver_time - issued).total_seconds()

        message_id = _identifier(statement["message_id"], "message_id")
        sender = _identifier(statement["sender_node_id"], "sender_node_id")
        message_type = statement["message_type"]
        request_id = statement["request_id"]
        digest = sha256(canonical_json(dict(signed))).hexdigest()

        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                existing = db.execute(
                    "SELECT message_sha256, status FROM received_sync_messages WHERE message_id=?",
                    (message_id,),
                ).fetchone()
                if existing is not None:
                    old_digest, status = existing
                    if old_digest != digest:
                        raise SnapshotWitnessReplayError(
                            "message_id equivocation: same ID has different signed content"
                        )
                    if status == "accepted":
                        db.commit()
                        return {"status": "already_accepted", "message_id": message_id}
                    if status == "rejected":
                        raise SnapshotWitnessReplayError("previously rejected sync message")
                    db.commit()
                    return {
                        "status": "processing", "message_id": message_id,
                        "message_type": message_type, "sender_node_id": sender,
                        "request_id": request_id, "message_sha256": digest,
                        "statement": statement,
                    }

                # Freshness and pending-request expiry are checked only when
                # first reserving a message. An authenticated exact retry of
                # a previously reserved message must remain recoverable after
                # a process outage that exceeds either time window.
                if age > max_age_seconds:
                    raise SnapshotWitnessReplayError("sync message is stale")
                if age < -max_future_skew_seconds:
                    raise SnapshotWitnessReplayError(
                        "sync message issued_at is too far in the future"
                    )

                if message_type == "sync_response":
                    pending = db.execute(
                        "SELECT peer_node_id, cluster_id, scope_id, expires_at, "
                        "known_generation, known_certificate_sha256 "
                        "FROM pending_sync_requests WHERE request_id=?", (request_id,)
                    ).fetchone()
                    if pending is None:
                        raise SnapshotWitnessReplayError(
                            "unsolicited or already consumed sync response"
                        )
                    peer, cluster, scope, expires_at, known_generation, known_hash = pending
                    if (sender != peer or cluster != statement["cluster_id"]
                            or scope != statement["scope_id"]):
                        raise SnapshotWitnessReplayError(
                            "sync response does not match pending request"
                        )
                    if receiver_time > _utc(expires_at, "pending expires_at"):
                        raise SnapshotWitnessReplayError("sync response arrived after request expiry")
                    payload = statement["payload"]
                    if payload["from_generation"] != known_generation:
                        raise SnapshotWitnessReplayError(
                            "sync response does not start at requested generation"
                        )
                    if payload["certificates"]:
                        first_certificate = payload["certificates"][0].get("certificate")
                        if not isinstance(first_certificate, Mapping):
                            raise SnapshotWitnessReplayError("sync response certificate envelope is invalid")
                        if first_certificate.get("previous_attestation_sha256") != known_hash:
                            raise SnapshotWitnessReplayError(
                                "sync response does not extend requested certificate head"
                            )
                    elif payload["to_generation"] != known_generation:
                        raise SnapshotWitnessReplayError("empty sync response generation mismatch")

                db.execute(
                    "INSERT INTO received_sync_messages "
                    "(message_id, sender_node_id, message_type, request_id, cluster_id, "
                    "scope_id, issued_at, received_at, message_sha256, status, received_at_us) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'processing', ?)",
                    (message_id, sender, message_type, request_id,
                     statement["cluster_id"], statement["scope_id"],
                     statement["issued_at"], now, digest, _epoch_microseconds(receiver_time)),
                )
                db.commit()
            except sqlite3.IntegrityError as exc:
                db.rollback()
                raise SnapshotWitnessReplayError("sync message replay detected") from exc
            except Exception:
                db.rollback()
                raise

        return {
            "status": "processing", "message_id": message_id,
            "message_type": message_type, "sender_node_id": sender,
            "request_id": request_id, "message_sha256": digest,
            "statement": statement,
        }

    def complete_receive(self, message_id: str) -> None:
        """Mark a reserved message accepted after its application-level work commits."""
        identifier = _identifier(message_id, "message_id")
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                row = db.execute(
                    "SELECT message_type, request_id, status FROM received_sync_messages "
                    "WHERE message_id=?", (identifier,)
                ).fetchone()
                if row is None:
                    raise SnapshotWitnessReplayError("cannot complete an unreserved message")
                message_type, request_id, status = row
                if status == "accepted":
                    db.commit()
                    return
                if status != "processing":
                    raise SnapshotWitnessReplayError("only processing messages can be completed")
                db.execute(
                    "UPDATE received_sync_messages SET status='accepted' WHERE message_id=?",
                    (identifier,),
                )
                if message_type == "sync_response":
                    db.execute(
                        "DELETE FROM pending_sync_requests WHERE request_id=?", (request_id,)
                    )
                db.commit()
            except Exception:
                db.rollback()
                raise

    def reject_receive(self, message_id: str) -> None:
        """Permanently reject a cryptographically authenticated but invalid message."""
        identifier = _identifier(message_id, "message_id")
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                row = db.execute(
                    "SELECT status FROM received_sync_messages WHERE message_id=?",
                    (identifier,),
                ).fetchone()
                if row is None:
                    raise SnapshotWitnessReplayError("cannot reject an unreserved message")
                if row[0] == "accepted":
                    raise SnapshotWitnessReplayError("accepted message cannot be rejected")
                db.execute(
                    "UPDATE received_sync_messages SET status='rejected' WHERE message_id=?",
                    (identifier,),
                )
                db.commit()
            except Exception:
                db.rollback()
                raise

    def delete_received_before(self, received_before: str, *, batch_size: int = 500) -> int:
        """Delete at most batch_size terminal inbox rows before a UTC cutoff.

        Only accepted/rejected rows are eligible. Processing reservations are
        recovery state and are never removed by this maintenance operation.
        Timestamp comparison is performed as parsed UTC datetimes rather than
        lexicographic SQL text comparison.
        """
        if isinstance(batch_size, bool) or not isinstance(batch_size, int) or batch_size <= 0:
            raise SnapshotWitnessReplayError("batch_size must be a positive integer")
        cutoff = _utc(received_before, "received_before")
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                legacy_cursor = db.execute(
                    "SELECT message_id, received_at FROM received_sync_messages "
                    "WHERE received_at_us IS NULL "
                    "AND status IN ('accepted', 'rejected') ORDER BY message_id"
                )
                while True:
                    legacy_rows = legacy_cursor.fetchmany(500)
                    if not legacy_rows:
                        break
                    db.executemany(
                        "UPDATE received_sync_messages SET received_at_us=? "
                        "WHERE message_id=? AND received_at_us IS NULL",
                        (
                            (_epoch_microseconds(_utc(received_at, "received_at")), message_id)
                            for message_id, received_at in legacy_rows
                        ),
                    )
                legacy_cursor.close()
                expired_ids = [
                    row[0] for row in db.execute(
                        "SELECT message_id FROM received_sync_messages "
                        "WHERE status IN ('accepted', 'rejected') "
                        "AND received_at_us < ? "
                        "ORDER BY received_at_us, message_id LIMIT ?",
                        (_epoch_microseconds(cutoff), batch_size),
                    ).fetchall()
                ]
                db.executemany(
                    "DELETE FROM received_sync_messages WHERE message_id=? "
                    "AND status IN ('accepted', 'rejected')",
                    ((message_id,) for message_id in expired_ids),
                )
                deleted = len(expired_ids)
                db.commit()
                return deleted
            except Exception:
                db.rollback()
                raise

    def delete_expired_pending_requests(
        self, cleanup_now: str, *, grace_seconds: int, batch_size: int = 500
    ) -> int:
        """Delete at most batch_size pending requests beyond expiry grace.

        Eligibility is strict: expires_at < cleanup_now - grace_seconds.
        A pending request referenced by a processing sync_response remains
        protected until that inbox reservation reaches a terminal state.
        """
        if (isinstance(grace_seconds, bool) or not isinstance(grace_seconds, int)
                or grace_seconds < 0):
            raise SnapshotWitnessReplayError("grace_seconds must be a non-negative integer")
        if isinstance(batch_size, bool) or not isinstance(batch_size, int) or batch_size <= 0:
            raise SnapshotWitnessReplayError("batch_size must be a positive integer")
        now = _utc(cleanup_now, "cleanup_now")
        try:
            cutoff = now - timedelta(seconds=grace_seconds)
        except OverflowError as exc:
            raise SnapshotWitnessReplayError("grace_seconds is outside the supported range") from exc

        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                legacy_cursor = db.execute(
                    "SELECT request_id, expires_at FROM pending_sync_requests "
                    "WHERE expires_at_us IS NULL ORDER BY request_id"
                )
                while True:
                    legacy_rows = legacy_cursor.fetchmany(500)
                    if not legacy_rows:
                        break
                    db.executemany(
                        "UPDATE pending_sync_requests SET expires_at_us=? "
                        "WHERE request_id=? AND expires_at_us IS NULL",
                        (
                            (_epoch_microseconds(_utc(expires_at, "expires_at")), request_id)
                            for request_id, expires_at in legacy_rows
                        ),
                    )
                legacy_cursor.close()
                expired_ids = [
                    row[0] for row in db.execute(
                        "SELECT p.request_id FROM pending_sync_requests AS p "
                        "WHERE p.expires_at_us < ? AND NOT EXISTS ("
                        "SELECT 1 FROM received_sync_messages AS r "
                        "WHERE r.message_type='sync_response' "
                        "AND r.status='processing' AND r.request_id=p.request_id"
                        ") ORDER BY p.expires_at_us, p.request_id LIMIT ?",
                        (_epoch_microseconds(cutoff), batch_size),
                    ).fetchall()
                ]
                db.executemany(
                    "DELETE FROM pending_sync_requests WHERE request_id=? "
                    "AND NOT EXISTS ("
                    "SELECT 1 FROM received_sync_messages AS r "
                    "WHERE r.message_type='sync_response' "
                    "AND r.status='processing' AND r.request_id=pending_sync_requests.request_id"
                    ")",
                    ((request_id,) for request_id in expired_ids),
                )
                deleted = len(expired_ids)
                db.commit()
                return deleted
            except Exception:
                db.rollback()
                raise

    def accept_message(self, signed: Mapping[str, object], **kwargs: object) -> dict[str, object]:
        """Compatibility helper for messages whose application work is envelope-only."""
        result = self.begin_receive(signed, **kwargs)
        if result["status"] == "already_accepted":
            raise SnapshotWitnessReplayError("sync message replay detected")
        self.complete_receive(str(result["message_id"]))
        return {
            key: value for key, value in result.items()
            if key not in {"statement"}
        } | {"status": "accepted"}


__all__ = ["SnapshotWitnessReplayError", "SQLiteSnapshotWitnessReplayStore"]
