"""Durable client-side outbox for M052 checkpoint anchoring.

The outbox must share the caller's SQLite database and transaction with the
local event append. Remote submission happens only after that local transaction
commits. The outbox never reports a checkpoint as anchored until a receipt has
been verified against a configured, trusted anchor public key.
"""
from __future__ import annotations

from collections.abc import Mapping
from contextlib import closing
from datetime import datetime, timezone
import json
from pathlib import Path
import sqlite3
from typing import Any, Protocol

from kee.anchor_protocol import (
    AnchorProtocolError,
    AnchorSignatureError,
    canonical_json,
    checkpoint_digest,
    strict_json_loads,
    validate_checkpoint_envelope,
    verify_receipt_signature,
)
from kee.anchor_store import AnchorConflictError


class AnchorOutboxConflictError(ValueError):
    """Raised when a stream sequence is already queued with another digest."""


class AnchorSubmitter(Protocol):
    """Transport adapter contract; implementations may call a remote service."""

    def submit_checkpoint(
        self, envelope: Mapping[str, Any], producer_signature: bytes
    ) -> Mapping[str, Any]: ...


class SQLiteAnchorOutbox:
    """Persist local checkpoints until a signed remote receipt is verified."""

    def __init__(self, database: str | Path):
        self.database = str(database)
        if self.database == ":memory:":
            raise ValueError(
                "SQLiteAnchorOutbox requires a file-backed database; "
                "separate connections cannot share a plain :memory: database"
            )
        if self.database != ":memory:":
            Path(self.database).expanduser().resolve().parent.mkdir(
                parents=True, exist_ok=True
            )
        self._initialize()

    @staticmethod
    def _now() -> str:
        return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    def _connect(self) -> sqlite3.Connection:
        db = sqlite3.connect(self.database, timeout=30, isolation_level=None)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys = ON")
        db.execute("PRAGMA busy_timeout = 30000")
        if self.database != ":memory:":
            db.execute("PRAGMA journal_mode = WAL")
            db.execute("PRAGMA synchronous = FULL")
        return db

    def _initialize(self) -> None:
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            db.execute(
                """CREATE TABLE IF NOT EXISTS kee_anchor_outbox (
                    checkpoint_sha256 TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    stream_id TEXT NOT NULL,
                    sequence INTEGER NOT NULL CHECK(sequence >= 1),
                    envelope_json TEXT NOT NULL,
                    producer_signature BLOB NOT NULL,
                    state TEXT NOT NULL CHECK(state IN (
                        'local_committed_unanchored',
                        'anchor_pending',
                        'anchored',
                        'anchor_conflict'
                    )),
                    attempts INTEGER NOT NULL DEFAULT 0 CHECK(attempts >= 0),
                    last_error TEXT,
                    receipt_json TEXT,
                    receipt_signature BLOB,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    UNIQUE(tenant_id, stream_id, sequence)
                )"""
            )
            db.execute(
                """CREATE INDEX IF NOT EXISTS idx_kee_anchor_outbox_state
                   ON kee_anchor_outbox(state, created_at)"""
            )
            db.commit()

    @staticmethod
    def enqueue_in_transaction(
        db: sqlite3.Connection,
        envelope: Mapping[str, Any],
        producer_signature: bytes,
        *,
        created_at: str | None = None,
    ) -> dict[str, Any]:
        """Insert into the caller's active transaction.

        Call this with the same SQLite connection and transaction used to append
        the local audit/task events. This is the atomic local-commit boundary.
        """
        if not db.in_transaction:
            raise RuntimeError("enqueue_in_transaction requires an active transaction")
        checkpoint = validate_checkpoint_envelope(envelope)
        if not isinstance(producer_signature, bytes) or len(producer_signature) != 64:
            raise ValueError("producer_signature must be a 64-byte Ed25519 signature")
        digest = checkpoint_digest(checkpoint)
        tenant_id = checkpoint["tenant_id"]
        stream_id = checkpoint["stream_id"]
        sequence = checkpoint["sequence"]
        existing = db.execute(
            """SELECT checkpoint_sha256, state, attempts
               FROM kee_anchor_outbox
               WHERE tenant_id=? AND stream_id=? AND sequence=?""",
            (tenant_id, stream_id, sequence),
        ).fetchone()
        if existing is not None:
            if existing["checkpoint_sha256"] != digest:
                raise AnchorOutboxConflictError(
                    "stream sequence already queued with a different checkpoint digest"
                )
            return {
                "checkpoint_sha256": digest,
                "state": existing["state"],
                "attempts": existing["attempts"],
                "status": "already_queued",
            }
        now = created_at or SQLiteAnchorOutbox._now()
        encoded = canonical_json(checkpoint).decode("utf-8")
        db.execute(
            """INSERT INTO kee_anchor_outbox
               (checkpoint_sha256, tenant_id, stream_id, sequence, envelope_json,
                producer_signature, state, attempts, created_at, updated_at)
               VALUES (?, ?, ?, ?, ?, ?, 'local_committed_unanchored', 0, ?, ?)""",
            (
                digest, tenant_id, stream_id, sequence, encoded,
                producer_signature, now, now,
            ),
        )
        return {
            "checkpoint_sha256": digest,
            "state": "local_committed_unanchored",
            "attempts": 0,
            "status": "queued",
        }

    def enqueue(
        self,
        envelope: Mapping[str, Any],
        producer_signature: bytes,
    ) -> dict[str, Any]:
        """Convenience enqueue transaction when no local event append is needed."""
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            result = self.enqueue_in_transaction(db, envelope, producer_signature)
            db.commit()
        return result

    def get(self, digest: str) -> dict[str, Any] | None:
        with closing(self._connect()) as db:
            row = db.execute(
                "SELECT * FROM kee_anchor_outbox WHERE checkpoint_sha256=?",
                (digest,),
            ).fetchone()
        return self._decode_row(row) if row is not None else None

    def list_pending(self, *, limit: int = 100) -> list[dict[str, Any]]:
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 1000:
            raise ValueError("limit must be an integer between 1 and 1000")
        with closing(self._connect()) as db:
            rows = db.execute(
                """SELECT * FROM kee_anchor_outbox
                   WHERE state IN ('local_committed_unanchored', 'anchor_pending')
                   ORDER BY created_at, checkpoint_sha256 LIMIT ?""",
                (limit,),
            ).fetchall()
        return [self._decode_row(row) for row in rows]

    @staticmethod
    def _decode_row(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "checkpoint_sha256": row["checkpoint_sha256"],
            "tenant_id": row["tenant_id"],
            "stream_id": row["stream_id"],
            "sequence": row["sequence"],
            "envelope": strict_json_loads(row["envelope_json"]),
            "producer_signature": bytes(row["producer_signature"]),
            "state": row["state"],
            "attempts": row["attempts"],
            "last_error": row["last_error"],
            "receipt": strict_json_loads(row["receipt_json"]) if row["receipt_json"] else None,
            "receipt_signature": (
                bytes(row["receipt_signature"]) if row["receipt_signature"] is not None else None
            ),
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    def _update_failure(self, digest: str, *, conflict: bool, error: str) -> dict[str, Any]:
        state = "anchor_conflict" if conflict else "anchor_pending"
        now = self._now()
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            if conflict:
                db.execute(
                    """UPDATE kee_anchor_outbox
                       SET state='anchor_conflict', last_error=?, updated_at=?
                       WHERE checkpoint_sha256=? AND state NOT IN ('anchored', 'anchor_conflict')""",
                    (error[:1024], now, digest),
                )
            else:
                db.execute(
                    """UPDATE kee_anchor_outbox
                       SET state='anchor_pending', last_error=?, updated_at=?
                       WHERE checkpoint_sha256=? AND state NOT IN ('anchored', 'anchor_conflict')""",
                    (error[:1024], now, digest),
                )
            db.commit()
        return self.get(digest) or {"checkpoint_sha256": digest, "state": state}

    def sync_one(
        self,
        digest: str,
        submitter: AnchorSubmitter,
        *,
        anchor_public_keys: Mapping[str, bytes],
    ) -> dict[str, Any]:
        """Submit one checkpoint and verify the receipt; retry is idempotent."""
        item = self.get(digest)
        if item is None:
            raise KeyError(digest)
        if item["state"] in {"anchored", "anchor_conflict"}:
            return item

        now = self._now()
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            cursor = db.execute(
                """UPDATE kee_anchor_outbox
                   SET state='anchor_pending', attempts=attempts+1,
                       last_error=NULL, updated_at=?
                   WHERE checkpoint_sha256=?
                     AND state IN ('local_committed_unanchored', 'anchor_pending')""",
                (now, digest),
            )
            db.commit()
            if cursor.rowcount != 1:
                return self.get(digest) or item

        try:
            response = submitter.submit_checkpoint(
                item["envelope"], item["producer_signature"]
            )
            if not isinstance(response, Mapping):
                raise AnchorProtocolError("anchor response must be an object")
            receipt = response.get("receipt")
            signature_hex = response.get("signature_hex")
            if not isinstance(receipt, Mapping):
                raise AnchorProtocolError("anchor response is missing receipt")
            if not isinstance(signature_hex, str):
                raise AnchorProtocolError("anchor response is missing signature_hex")
            try:
                signature = bytes.fromhex(signature_hex)
            except ValueError as exc:
                raise AnchorProtocolError("anchor signature is not valid hex") from exc
            anchor_key_id = receipt.get("anchor_key_id")
            public_key = anchor_public_keys.get(anchor_key_id)
            if public_key is None:
                raise AnchorSignatureError("receipt references an unknown anchor key")
            verify_receipt_signature(
                receipt, item["envelope"], signature, public_key
            )
            receipt_json = canonical_json(dict(receipt)).decode("utf-8")
        except AnchorConflictError as exc:
            return self._update_failure(digest, conflict=True, error=str(exc))
        except (AnchorProtocolError, AnchorSignatureError) as exc:
            return self._update_failure(digest, conflict=True, error=str(exc))
        except Exception as exc:
            # Transport timeout/connection errors are ambiguous: the remote
            # service may have accepted the request. Retry the identical signed
            # checkpoint; remote idempotency resolves the uncertainty.
            return self._update_failure(
                digest, conflict=False,
                error=f"{type(exc).__name__}: {exc}",
            )

        now = self._now()
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            db.execute(
                """UPDATE kee_anchor_outbox
                   SET state='anchored', receipt_json=?, receipt_signature=?,
                       last_error=NULL, updated_at=?
                   WHERE checkpoint_sha256=? AND state='anchor_pending'""",
                (receipt_json, signature, now, digest),
            )
            db.commit()
        return self.get(digest) or {"checkpoint_sha256": digest, "state": "anchor_pending"}


__all__ = [
    "AnchorOutboxConflictError",
    "AnchorSubmitter",
    "SQLiteAnchorOutbox",
]
