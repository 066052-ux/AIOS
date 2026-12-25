"""Deterministic SQLite-backed M052 anchor service (local reference implementation).

This service is useful for protocol integration and deterministic testing. A
production trust anchor must run in a separately administered trust domain and
keep its signing key outside the local KEE database writer's control.
"""
from __future__ import annotations

from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
from contextlib import closing
from typing import Callable, Mapping

from kee.anchor_keys import ProducerKeyRecord, ProducerKeyRegistryError, ProducerKeyResolver, StaticProducerKeyRegistry
from kee.anchor_protocol import (
    AnchorProtocolError,
    AnchorSignatureError,
    checkpoint_digest,
    receipt_digest,
    validate_checkpoint_envelope,
    verify_checkpoint_signature,
)
from kee.anchor_signer import AnchorSigner, Ed25519SeedSigner


class AnchorConflictError(ValueError):
    """Raised when a checkpoint conflicts with the accepted stream head."""


class AnchorAuthenticationError(ValueError):
    """Raised when the producer key is unknown or its signature is invalid."""


class SQLiteAnchorService:
    """Transactional, stream-scoped anchor reference service.

    Producer public keys are supplied by the host's trusted key registry.
    Receipt signing is delegated to an injected AnchorSigner. The legacy
    anchor_private_key argument remains for local compatibility only and is
    wrapped by the explicitly non-production Ed25519SeedSigner adapter.
    This class does not provide KMS/HSM custody, tenant authentication, or
    network isolation.
    """

    def __init__(
        self,
        database: str | Path,
        *,
        producer_keys: Mapping[str, bytes] | ProducerKeyResolver,
        anchor_key_id: str,
        anchor_private_key: bytes | None = None,
        anchor_signer: AnchorSigner | None = None,
        clock: Callable[[], str] | None = None,
    ) -> None:
        if not isinstance(anchor_key_id, str) or not anchor_key_id.strip():
            raise ValueError("anchor_key_id is required")
        if (anchor_private_key is None) == (anchor_signer is None):
            raise ValueError("provide exactly one of anchor_signer or anchor_private_key")
        if anchor_private_key is not None:
            if not isinstance(anchor_private_key, bytes) or len(anchor_private_key) != 32:
                raise ValueError("anchor_private_key must be a 32-byte Ed25519 seed")
            anchor_signer = Ed25519SeedSigner(
                key_id=anchor_key_id, private_key=anchor_private_key
            )
        if (
            not isinstance(getattr(anchor_signer, "key_id", None), str)
            or anchor_signer.key_id != anchor_key_id
            or not callable(getattr(anchor_signer, "sign_digest", None))
        ):
            raise ValueError("anchor_signer must expose the configured key_id and sign_digest")
        self.database = str(database)
        if self.database == ":memory:":
            raise ValueError(
                "SQLiteAnchorService requires a file-backed database; "
                "separate connections cannot share a plain :memory: database"
            )
        if callable(getattr(producer_keys, "resolve", None)):
            self.producer_keys = producer_keys
        else:
            self.producer_keys = dict(producer_keys)
        self.anchor_key_id = anchor_key_id
        self._anchor_signer = anchor_signer
        self._clock = clock or self._utc_now
        if self.database != ":memory:":
            Path(self.database).expanduser().resolve().parent.mkdir(
                parents=True, exist_ok=True
            )
        self._initialize()

    @staticmethod
    def _utc_now() -> str:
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
                """CREATE TABLE IF NOT EXISTS kee_anchor_streams (
                    tenant_id TEXT NOT NULL,
                    stream_id TEXT NOT NULL,
                    last_sequence INTEGER NOT NULL CHECK(last_sequence >= 1),
                    last_checkpoint_sha256 TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    PRIMARY KEY (tenant_id, stream_id)
                )"""
            )
            db.execute(
                """CREATE TABLE IF NOT EXISTS kee_anchor_receipts (
                    tenant_id TEXT NOT NULL,
                    stream_id TEXT NOT NULL,
                    sequence INTEGER NOT NULL CHECK(sequence >= 1),
                    checkpoint_sha256 TEXT NOT NULL,
                    previous_checkpoint_sha256 TEXT,
                    receipt_json TEXT NOT NULL,
                    signature BLOB NOT NULL,
                    PRIMARY KEY (tenant_id, stream_id, sequence),
                    UNIQUE (tenant_id, stream_id, checkpoint_sha256),
                    FOREIGN KEY (tenant_id, stream_id)
                        REFERENCES kee_anchor_streams(tenant_id, stream_id)
                        DEFERRABLE INITIALLY DEFERRED
                )"""
            )
            db.commit()

    def submit_checkpoint(
        self,
        envelope: Mapping[str, object],
        producer_signature: bytes,
    ) -> dict[str, object]:
        """Verify, accept and durably sign a checkpoint; retries are idempotent."""
        checkpoint = validate_checkpoint_envelope(envelope)
        now = self._clock()
        if callable(getattr(self.producer_keys, "resolve", None)):
            try:
                producer_key = self.producer_keys.resolve(
                    tenant_id=checkpoint["tenant_id"],
                    producer_id=checkpoint["producer_id"],
                    key_id=checkpoint["key_id"],
                    at_time=now,
                )
            except ProducerKeyRegistryError as exc:
                raise AnchorAuthenticationError("producer key is not authorized") from exc
        else:
            # Compatibility path for existing local integrations. Production
            # deployments should inject StaticProducerKeyRegistry (or an
            # equivalent externally administered resolver) for tenant scoping.
            producer_key = self.producer_keys.get(checkpoint["key_id"])
        if producer_key is None:
            raise AnchorAuthenticationError("unknown producer key_id")
        try:
            verify_checkpoint_signature(checkpoint, producer_signature, producer_key)
        except (AnchorProtocolError, AnchorSignatureError) as exc:
            raise AnchorAuthenticationError("producer checkpoint signature rejected") from exc

        digest = checkpoint_digest(checkpoint)
        tenant_id = checkpoint["tenant_id"]
        stream_id = checkpoint["stream_id"]
        sequence = checkpoint["sequence"]

        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            existing = db.execute(
                """SELECT checkpoint_sha256, receipt_json, signature
                   FROM kee_anchor_receipts
                   WHERE tenant_id=? AND stream_id=? AND sequence=?""",
                (tenant_id, stream_id, sequence),
            ).fetchone()
            if existing is not None:
                if existing["checkpoint_sha256"] != digest:
                    raise AnchorConflictError(
                        "sequence already accepted with a different checkpoint digest"
                    )
                db.commit()
                return self._result(
                    json.loads(existing["receipt_json"]),
                    bytes(existing["signature"]),
                    status="already_anchored",
                )

            head = db.execute(
                """SELECT last_sequence, last_checkpoint_sha256
                   FROM kee_anchor_streams WHERE tenant_id=? AND stream_id=?""",
                (tenant_id, stream_id),
            ).fetchone()
            if head is None:
                if sequence != 1 or checkpoint["previous_checkpoint_sha256"] is not None:
                    raise AnchorConflictError("first checkpoint must be sequence 1 with null predecessor")
            else:
                expected_sequence = head["last_sequence"] + 1
                if sequence != expected_sequence:
                    raise AnchorConflictError(
                        f"expected sequence {expected_sequence}, received {sequence}"
                    )
                if checkpoint["previous_checkpoint_sha256"] != head["last_checkpoint_sha256"]:
                    raise AnchorConflictError("checkpoint predecessor does not match anchored head")

            receipt_id = sha256(
                b"KEE:ANCHOR:RECEIPT-ID:V1\0"
                + tenant_id.encode("utf-8") + b"\0"
                + stream_id.encode("utf-8") + b"\0"
                + str(sequence).encode("ascii") + b"\0"
                + bytes.fromhex(digest)
            ).hexdigest()
            receipt = {
                "protocol": checkpoint["protocol"],
                "tenant_id": tenant_id,
                "stream_id": stream_id,
                "sequence": sequence,
                "previous_checkpoint_sha256": checkpoint["previous_checkpoint_sha256"],
                "checkpoint_sha256": digest,
                "local_head_sha256": checkpoint["local_head_sha256"],
                "event_count": checkpoint["event_count"],
                "receipt_id": receipt_id,
                "anchor_key_id": self.anchor_key_id,
                "signature_algorithm": "Ed25519",
                "anchored_at": now,
            }
            signature = self._anchor_signer.sign_digest(
                bytes.fromhex(receipt_digest(receipt))
            )
            if not isinstance(signature, bytes) or len(signature) != 64:
                raise ValueError("anchor signer must return a 64-byte Ed25519 signature")
            receipt_json = json.dumps(
                receipt, ensure_ascii=False, sort_keys=True,
                separators=(",", ":"), allow_nan=False,
            )
            if head is None:
                db.execute(
                    """INSERT INTO kee_anchor_streams
                       (tenant_id, stream_id, last_sequence, last_checkpoint_sha256, updated_at)
                       VALUES (?, ?, ?, ?, ?)""",
                    (tenant_id, stream_id, sequence, digest, now),
                )
            else:
                db.execute(
                    """UPDATE kee_anchor_streams
                       SET last_sequence=?, last_checkpoint_sha256=?, updated_at=?
                       WHERE tenant_id=? AND stream_id=?""",
                    (sequence, digest, now, tenant_id, stream_id),
                )
            db.execute(
                """INSERT INTO kee_anchor_receipts
                   (tenant_id, stream_id, sequence, checkpoint_sha256,
                    previous_checkpoint_sha256, receipt_json, signature)
                   VALUES (?, ?, ?, ?, ?, ?, ?)""",
                (
                    tenant_id, stream_id, sequence, digest,
                    checkpoint["previous_checkpoint_sha256"], receipt_json, signature,
                ),
            )
            db.commit()
        return self._result(receipt, signature, status="anchored")

    @staticmethod
    def _result(
        receipt: dict[str, object], signature: bytes, *, status: str
    ) -> dict[str, object]:
        return {
            "status": status,
            "receipt": receipt,
            "signature_hex": signature.hex(),
        }

    def get_head(self, tenant_id: str, stream_id: str) -> dict[str, object] | None:
        with closing(self._connect()) as db:
            row = db.execute(
                """SELECT tenant_id, stream_id, last_sequence,
                          last_checkpoint_sha256, updated_at
                   FROM kee_anchor_streams WHERE tenant_id=? AND stream_id=?""",
                (tenant_id, stream_id),
            ).fetchone()
        return dict(row) if row is not None else None

    def get_receipt(
        self, tenant_id: str, stream_id: str, sequence: int
    ) -> dict[str, object] | None:
        with closing(self._connect()) as db:
            row = db.execute(
                """SELECT receipt_json, signature FROM kee_anchor_receipts
                   WHERE tenant_id=? AND stream_id=? AND sequence=?""",
                (tenant_id, stream_id, sequence),
            ).fetchone()
        if row is None:
            return None
        return self._result(
            json.loads(row["receipt_json"]), bytes(row["signature"]),
            status="anchored",
        )


__all__ = [
    "AnchorConflictError",
    "AnchorAuthenticationError",
    "SQLiteAnchorService",
]
