"""Durable idempotency for inbound snapshot-witness sync requests.

The request record and its signed response are committed in one SQLite
transaction. Concurrent duplicate deliveries serialize on BEGIN IMMEDIATE;
after a successful first delivery, every retry receives the exact cached
response envelope.
"""
from __future__ import annotations

from contextlib import closing
from datetime import datetime, timedelta, timezone
from hashlib import sha256
from pathlib import Path
import json
import sqlite3
from typing import Callable, Mapping

from kee.anchor_protocol import canonical_json
from kee.snapshot_witness_sync import SnapshotWitnessSyncError, verify_sync_message
from kee.snapshot_witness_replay import SnapshotWitnessReplayError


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


class SQLiteSnapshotWitnessSyncRequestStore:
    """File-backed request deduplication with durable exact-response caching.

    This store coordinates processes sharing this SQLite database on one
    deployment. It is not a cross-host distributed lock or shared replay
    service.
    """

    def __init__(self, database: str | Path):
        if str(database) == ":memory:":
            raise ValueError("snapshot witness request store requires file-backed SQLite")
        database_path = Path(database).expanduser().resolve()
        database_path.parent.mkdir(parents=True, exist_ok=True)
        self.database = str(database_path)
        with closing(self._connect()) as db:
            db.execute("""CREATE TABLE IF NOT EXISTS processed_sync_requests (
                message_id TEXT PRIMARY KEY,
                sender_node_id TEXT NOT NULL,
                cluster_id TEXT NOT NULL,
                scope_id TEXT NOT NULL,
                issued_at TEXT NOT NULL,
                received_at TEXT NOT NULL,
                received_at_us INTEGER,
                message_sha256 TEXT NOT NULL,
                response_json TEXT NOT NULL
            )""")
            # Avoid acquiring a write lock on every startup once the
            # retention schema is fully migrated. Recheck under the write lock
            # before applying changes so concurrent initializers remain safe.
            columns = {
                row[1] for row in db.execute(
                    "PRAGMA table_info(processed_sync_requests)"
                ).fetchall()
            }
            index_name = "idx_processed_sync_requests_received_at_us"

            def has_expected_retention_index() -> bool:
                index_rows = db.execute(
                    "PRAGMA index_list(processed_sync_requests)"
                ).fetchall()
                matching = next(
                    (row for row in index_rows if row[1] == index_name),
                    None,
                )
                # SQLite versions predating partial-index metadata expose
                # only the original index_list columns. Such versions cannot
                # create partial indexes, so absence of column 4 means false.
                is_partial = bool(matching[4]) if matching is not None and len(matching) > 4 else False
                if matching is None or matching[2] != 0 or is_partial:
                    return False
                index_columns = tuple(
                    row[2] for row in db.execute(
                        f"PRAGMA index_info({index_name})"
                    ).fetchall()
                )
                return index_columns == ("received_at_us", "message_id")

            has_unbackfilled_rows = db.execute(
                "SELECT 1 FROM processed_sync_requests "
                "WHERE received_at_us IS NULL LIMIT 1"
            ).fetchone() is not None if "received_at_us" in columns else True
            if (
                "received_at_us" not in columns
                or not has_expected_retention_index()
                or has_unbackfilled_rows
            ):
                db.execute("BEGIN IMMEDIATE")
                try:
                    columns = {
                        row[1] for row in db.execute(
                            "PRAGMA table_info(processed_sync_requests)"
                        ).fetchall()
                    }
                    if "received_at_us" not in columns:
                        db.execute(
                            "ALTER TABLE processed_sync_requests "
                            "ADD COLUMN received_at_us INTEGER"
                        )
                    cursor = db.execute(
                        "SELECT message_id, received_at FROM processed_sync_requests "
                        "WHERE received_at_us IS NULL"
                    )
                    while True:
                        batch = cursor.fetchmany(500)
                        if not batch:
                            break
                        db.executemany(
                            "UPDATE processed_sync_requests SET received_at_us=? "
                            "WHERE message_id=?",
                            (
                                (_epoch_microseconds(_utc(received_at, "received_at")), message_id)
                                for message_id, received_at in batch
                            ),
                        )
                    if not has_expected_retention_index():
                        db.execute(f"DROP INDEX IF EXISTS {index_name}")
                        db.execute(
                            "CREATE INDEX "
                            "idx_processed_sync_requests_received_at_us "
                            "ON processed_sync_requests(received_at_us, message_id)"
                        )
                    db.commit()
                except Exception:
                    db.rollback()
                    raise

    def _connect(self) -> sqlite3.Connection:
        db = sqlite3.connect(self.database, timeout=30, isolation_level=None)
        db.execute("PRAGMA busy_timeout=30000")
        db.execute("PRAGMA synchronous=FULL")
        return db

    def delete_processed_before(
        self, received_before: str, *, batch_size: int = 500
    ) -> int:
        """Delete at most batch_size cached responses before a UTC cutoff.

        Cleanup is explicit and bounded. Call repeatedly to drain a larger
        backlog. Deleting a record also deletes its idempotency memory, so the
        caller must retain records beyond all acceptance, future-skew and
        clock-drift windows.
        """
        if isinstance(batch_size, bool) or not isinstance(batch_size, int) or batch_size <= 0:
            raise SnapshotWitnessReplayError("batch_size must be a positive integer")
        cutoff_us = _epoch_microseconds(_utc(received_before, "received_before"))
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                # Older application processes may still insert rows without
                # the indexed timestamp column. Repair a bounded number before
                # selecting expired rows so rolling upgrades cannot strand
                # NULL-timestamp records outside the retention index.
                legacy_rows = db.execute(
                    "SELECT message_id, received_at FROM processed_sync_requests "
                    "WHERE received_at_us IS NULL ORDER BY message_id LIMIT ?",
                    (batch_size,),
                ).fetchall()
                db.executemany(
                    "UPDATE processed_sync_requests SET received_at_us=? "
                    "WHERE message_id=? AND received_at_us IS NULL",
                    (
                        (_epoch_microseconds(_utc(received_at, "received_at")), message_id)
                        for message_id, received_at in legacy_rows
                    ),
                )
                expired_ids = [
                    row[0]
                    for row in db.execute(
                        "SELECT message_id FROM processed_sync_requests "
                        "WHERE received_at_us < ? "
                        "ORDER BY received_at_us, message_id LIMIT ?",
                        (cutoff_us, batch_size),
                    ).fetchall()
                ]
                db.executemany(
                    "DELETE FROM processed_sync_requests WHERE message_id=?",
                    ((message_id,) for message_id in expired_ids),
                )
                deleted = len(expired_ids)
                db.commit()
                return deleted
            except Exception:
                db.rollback()
                raise

    def get_or_create_response(
        self,
        signed_request: Mapping[str, object],
        *,
        trusted_node_keys: Mapping[str, bytes],
        expected_cluster_id: str,
        expected_scope_id: str,
        expected_recipient_node_id: str,
        now: str,
        build_response: Callable[[], dict[str, object]],
        max_age_seconds: int = 300,
        max_future_skew_seconds: int = 30,
    ) -> dict[str, object]:
        """Validate, deduplicate and return a stable signed response.

        Response construction occurs while holding the SQLite write
        transaction. A crash rolls back the whole operation; a concurrent
        duplicate waits and then reads the committed response.
        """
        for value, name in (
            (max_age_seconds, "max_age_seconds"),
            (max_future_skew_seconds, "max_future_skew_seconds"),
        ):
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                raise SnapshotWitnessReplayError(
                    f"{name} must be a non-negative integer"
                )
        receiver_time = _utc(now, "now")
        try:
            statement = verify_sync_message(
                signed_request,
                trusted_node_keys=trusted_node_keys,
                expected_cluster_id=expected_cluster_id,
                expected_scope_id=expected_scope_id,
                expected_recipient_node_id=expected_recipient_node_id,
            )
        except SnapshotWitnessSyncError as exc:
            raise SnapshotWitnessReplayError(
                f"sync authentication failed: {exc}"
            ) from exc
        if statement["message_type"] != "sync_request":
            raise SnapshotWitnessReplayError("only sync_request messages can be processed")

        issued = _utc(statement["issued_at"], "issued_at")
        age = (receiver_time - issued).total_seconds()

        message_id = statement["message_id"]
        digest = sha256(canonical_json(dict(signed_request))).hexdigest()
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                existing = db.execute(
                    "SELECT message_sha256, response_json "
                    "FROM processed_sync_requests WHERE message_id=?",
                    (message_id,),
                ).fetchone()
                if existing is not None:
                    old_digest, response_json = existing
                    if old_digest != digest:
                        raise SnapshotWitnessReplayError(
                            "message_id equivocation: same ID has different signed content"
                        )
                    response = json.loads(response_json)
                    db.commit()
                    return {
                        "status": "already_processed",
                        "message_id": message_id,
                        "response": response,
                    }

                # Freshness applies to first-time processing. An authenticated,
                # byte-for-byte retry of a committed request must receive its
                # cached response even after the original request window expires.
                if age > max_age_seconds:
                    raise SnapshotWitnessReplayError("sync message is stale")
                if age < -max_future_skew_seconds:
                    raise SnapshotWitnessReplayError(
                        "sync message issued_at is too far in the future"
                    )

                response = build_response()
                response_json = canonical_json(response).decode("utf-8")
                db.execute(
                    "INSERT INTO processed_sync_requests "
                    "(message_id, sender_node_id, cluster_id, scope_id, issued_at, "
                    "received_at, received_at_us, message_sha256, response_json) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        message_id,
                        statement["sender_node_id"],
                        statement["cluster_id"],
                        statement["scope_id"],
                        statement["issued_at"],
                        now,
                        _epoch_microseconds(receiver_time),
                        digest,
                        response_json,
                    ),
                )
                db.commit()
                return {
                    "status": "accepted",
                    "message_id": message_id,
                    "response": response,
                }
            except Exception:
                db.rollback()
                raise


def build_sync_response_once(
    *,
    request_store: SQLiteSnapshotWitnessSyncRequestStore,
    signed_request: Mapping[str, object],
    trusted_node_keys: Mapping[str, bytes],
    local_node_id: str,
    signer: object,
    cluster_id: str,
    scope_id: str,
    ledger: object,
    policy: object,
    issued_at: str,
    now: str,
    historical_policies: Mapping[str, object] | None = None,
    max_age_seconds: int = 300,
    max_future_skew_seconds: int = 30,
) -> dict[str, object]:
    """Build a response once and durably replay the exact envelope on retries."""
    from kee.snapshot_witness_sync_runtime import build_sync_response

    return request_store.get_or_create_response(
        signed_request,
        trusted_node_keys=trusted_node_keys,
        expected_cluster_id=cluster_id,
        expected_scope_id=scope_id,
        expected_recipient_node_id=local_node_id,
        now=now,
        max_age_seconds=max_age_seconds,
        max_future_skew_seconds=max_future_skew_seconds,
        build_response=lambda: build_sync_response(
            signed_request=signed_request,
            trusted_node_keys=trusted_node_keys,
            local_node_id=local_node_id,
            signer=signer,
            cluster_id=cluster_id,
            scope_id=scope_id,
            ledger=ledger,
            policy=policy,
            issued_at=issued_at,
            historical_policies=historical_policies,
        ),
    )


__all__ = [
    "SQLiteSnapshotWitnessSyncRequestStore",
    "build_sync_response_once",
]
