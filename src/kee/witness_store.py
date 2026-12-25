"""Local SQLite reference engine for independently witnessing M052 anchor receipts.

This is a deterministic protocol/test adapter, NOT an independently administered
production witness. Production deployments need separate operators, storage,
identity, backup and signing-key custody.
"""
from __future__ import annotations

from collections.abc import Mapping
from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
from contextlib import closing
from typing import Protocol

from kee.anchor_protocol import (
    AnchorProtocolError,
    AnchorSignatureError,
    canonical_json,
    receipt_digest,
    validate_anchor_receipt,
    verify_receipt_signature,
)

WITNESS_PROTOCOL = "kee.anchor.witness.v1"
WITNESS_DOMAIN = b"KEE:ANCHOR:WITNESS:V1\\0"


class WitnessError(ValueError):
    """Base class for rejected witness submissions."""


class WitnessConflictError(WitnessError):
    """The submitted receipt conflicts with the witness's monotonic stream."""


class WitnessAuthenticationError(WitnessError):
    """The anchor receipt or its trust binding could not be verified."""


class WitnessSigner(Protocol):
    @property
    def key_id(self) -> str: ...

    def sign_digest(self, digest: bytes) -> bytes: ...


class Ed25519WitnessSigner:
    """Local-only signer adapter. Never use as production key custody."""

    __slots__ = ("_key_id", "_seed")

    def __init__(self, *, key_id: str, private_key: bytes) -> None:
        if not isinstance(key_id, str) or not key_id.strip():
            raise ValueError("key_id is required")
        if not isinstance(private_key, bytes) or len(private_key) != 32:
            raise ValueError("private_key must be a 32-byte Ed25519 seed")
        self._key_id = key_id
        self._seed = bytes(private_key)

    @property
    def key_id(self) -> str:
        return self._key_id

    def sign_digest(self, digest: bytes) -> bytes:
        if not isinstance(digest, bytes) or len(digest) != 32:
            raise ValueError("digest must be exactly 32 bytes")
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        return Ed25519PrivateKey.from_private_bytes(self._seed).sign(digest)


def witness_record_digest(record: Mapping[str, object]) -> bytes:
    """Return the domain-separated digest of the exact canonical witness record."""
    required = {
        "protocol", "witness_id", "tenant_id", "stream_id", "sequence",
        "checkpoint_sha256", "predecessor_sha256", "anchor_key_id",
        "anchor_receipt_sha256", "previous_witness_record_sha256",
        "observed_at", "witness_key_id",
    }
    if not isinstance(record, Mapping) or set(record) != required:
        raise WitnessError("witness record fields mismatch")
    if record["protocol"] != WITNESS_PROTOCOL:
        raise WitnessError("unsupported witness protocol")
    for field in ("witness_id", "tenant_id", "stream_id", "anchor_key_id", "witness_key_id"):
        value = record[field]
        if not isinstance(value, str) or not value.strip() or len(value) > 256:
            raise WitnessError(f"{field} must be a non-empty identifier")
    for field in ("checkpoint_sha256", "anchor_receipt_sha256"):
        value = record[field]
        if not isinstance(value, str) or len(value) != 64 or any(c not in "0123456789abcdef" for c in value):
            raise WitnessError(f"{field} must be lowercase SHA-256 hex")
    sequence = record["sequence"]
    if isinstance(sequence, bool) or not isinstance(sequence, int) or sequence < 1:
        raise WitnessError("sequence must be a positive integer")
    predecessor = record["predecessor_sha256"]
    previous_record = record["previous_witness_record_sha256"]
    for field, value in (("predecessor_sha256", predecessor), ("previous_witness_record_sha256", previous_record)):
        if value is not None and (
            not isinstance(value, str) or len(value) != 64
            or any(c not in "0123456789abcdef" for c in value)
        ):
            raise WitnessError(f"{field} must be null or lowercase SHA-256 hex")
    if (sequence == 1) != (predecessor is None):
        raise WitnessError("checkpoint predecessor does not match sequence")
    if (sequence == 1) != (previous_record is None):
        raise WitnessError("witness predecessor does not match sequence")
    observed = record["observed_at"]
    if not isinstance(observed, str) or not observed.endswith("Z"):
        raise WitnessError("observed_at must be UTC with Z suffix")
    try:
        datetime.fromisoformat(observed[:-1] + "+00:00")
    except ValueError as exc:
        raise WitnessError("observed_at is invalid") from exc
    return sha256(WITNESS_DOMAIN + canonical_json(dict(record))).digest()


def verify_witness_record(
    record: Mapping[str, object], signature: bytes, public_key: bytes
) -> bool:
    """Verify an Ed25519 witness signature over the canonical record digest."""
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        if not isinstance(signature, bytes) or len(signature) != 64:
            raise WitnessError("signature must be 64 bytes")
        if not isinstance(public_key, bytes) or len(public_key) != 32:
            raise WitnessError("public_key must be 32 bytes")
        Ed25519PublicKey.from_public_bytes(public_key).verify(
            signature, witness_record_digest(record)
        )
        return True
    except InvalidSignature as exc:
        raise WitnessAuthenticationError("witness signature verification failed") from exc


class SQLiteWitnessStore:
    """Transactional single-witness reference store; not a production trust domain."""

    def __init__(
        self, database: str | Path, *, witness_id: str,
        signer: WitnessSigner, clock=None,
    ) -> None:
        if not isinstance(witness_id, str) or not witness_id.strip():
            raise ValueError("witness_id is required")
        if not isinstance(getattr(signer, "key_id", None), str) or not callable(getattr(signer, "sign_digest", None)):
            raise ValueError("signer must expose key_id and sign_digest")
        self.database = str(database)
        if self.database == ":memory:":
            raise ValueError("SQLiteWitnessStore requires a file-backed database")
        self.witness_id = witness_id
        self.signer = signer
        self.clock = clock or self._utc_now
        Path(self.database).expanduser().resolve().parent.mkdir(parents=True, exist_ok=True)
        self._initialize()

    @staticmethod
    def _utc_now() -> str:
        return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    def _connect(self):
        db = sqlite3.connect(self.database, timeout=30, isolation_level=None)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys = ON")
        db.execute("PRAGMA busy_timeout = 30000")
        db.execute("PRAGMA journal_mode = WAL")
        db.execute("PRAGMA synchronous = FULL")
        return db

    def _initialize(self):
        with closing(self._connect()) as db:
            db.execute("""CREATE TABLE IF NOT EXISTS kee_witness_heads (
                tenant_id TEXT NOT NULL, stream_id TEXT NOT NULL,
                last_sequence INTEGER NOT NULL, last_checkpoint_sha256 TEXT NOT NULL,
                last_record_sha256 TEXT NOT NULL, updated_at TEXT NOT NULL,
                PRIMARY KEY (tenant_id, stream_id))""")
            db.execute("""CREATE TABLE IF NOT EXISTS kee_witness_records (
                tenant_id TEXT NOT NULL, stream_id TEXT NOT NULL, sequence INTEGER NOT NULL,
                anchor_receipt_sha256 TEXT NOT NULL, envelope_json TEXT NOT NULL,
                receipt_json TEXT NOT NULL, anchor_signature BLOB NOT NULL,
                record_json TEXT NOT NULL, witness_signature BLOB NOT NULL,
                record_sha256 TEXT NOT NULL,
                PRIMARY KEY (tenant_id, stream_id, sequence),
                UNIQUE (tenant_id, stream_id, anchor_receipt_sha256))""")

    def submit_receipt(
        self, *, envelope: Mapping[str, object], receipt: Mapping[str, object],
        anchor_signature: bytes, anchor_public_key: bytes,
    ) -> dict[str, object]:
        """Verify an anchor receipt, then atomically witness and advance its stream."""
        try:
            verified = validate_anchor_receipt(receipt, envelope)
            verify_receipt_signature(verified, envelope, anchor_signature, anchor_public_key)
        except (AnchorProtocolError, AnchorSignatureError, TypeError, ValueError) as exc:
            raise WitnessAuthenticationError("anchor receipt verification failed") from exc

        tenant, stream = verified["tenant_id"], verified["stream_id"]
        sequence = verified["sequence"]
        receipt_hash = receipt_digest(verified)
        checkpoint_hash = verified["checkpoint_sha256"]
        now = self.clock()

        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            existing = db.execute(
                """SELECT anchor_receipt_sha256, record_json, witness_signature, record_sha256
                   FROM kee_witness_records WHERE tenant_id=? AND stream_id=? AND sequence=?""",
                (tenant, stream, sequence),
            ).fetchone()
            if existing is not None:
                if existing["anchor_receipt_sha256"] != receipt_hash:
                    raise WitnessConflictError("sequence already witnessed with a different anchor receipt")
                db.commit()
                return self._result(existing, status="already_witnessed")

            head = db.execute(
                """SELECT last_sequence, last_checkpoint_sha256, last_record_sha256
                   FROM kee_witness_heads WHERE tenant_id=? AND stream_id=?""",
                (tenant, stream),
            ).fetchone()
            if head is None:
                if sequence != 1 or verified["previous_checkpoint_sha256"] is not None:
                    raise WitnessConflictError("first witnessed receipt must be sequence 1")
                previous_record_hash = None
            else:
                expected = head["last_sequence"] + 1
                if sequence < expected:
                    raise WitnessConflictError("lower sequence rejected as rollback")
                if sequence > expected:
                    raise WitnessConflictError(f"sequence gap: expected {expected}, received {sequence}")
                if verified["previous_checkpoint_sha256"] != head["last_checkpoint_sha256"]:
                    raise WitnessConflictError("anchor receipt predecessor does not match witnessed head")
                previous_record_hash = head["last_record_sha256"]

            record = {
                "protocol": WITNESS_PROTOCOL,
                "witness_id": self.witness_id,
                "tenant_id": tenant,
                "stream_id": stream,
                "sequence": sequence,
                "checkpoint_sha256": checkpoint_hash,
                "predecessor_sha256": verified["previous_checkpoint_sha256"],
                "anchor_key_id": verified["anchor_key_id"],
                "anchor_receipt_sha256": receipt_hash,
                "previous_witness_record_sha256": previous_record_hash,
                "observed_at": now,
                "witness_key_id": self.signer.key_id,
            }
            digest = witness_record_digest(record)
            signature = self.signer.sign_digest(digest)
            if not isinstance(signature, bytes) or len(signature) != 64:
                raise ValueError("witness signer must return a 64-byte Ed25519 signature")
            record_hash = sha256(digest).hexdigest()
            record_json = canonical_json(record).decode("utf-8")
            envelope_json = canonical_json(dict(envelope)).decode("utf-8")
            receipt_json = canonical_json(dict(verified)).decode("utf-8")
            db.execute(
                """INSERT INTO kee_witness_records
                   (tenant_id, stream_id, sequence, anchor_receipt_sha256,
                    envelope_json, receipt_json, anchor_signature, record_json,
                    witness_signature, record_sha256)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (tenant, stream, sequence, receipt_hash, envelope_json, receipt_json,
                 anchor_signature, record_json, signature, record_hash),
            )
            if head is None:
                db.execute(
                    """INSERT INTO kee_witness_heads
                       (tenant_id, stream_id, last_sequence, last_checkpoint_sha256,
                        last_record_sha256, updated_at) VALUES (?, ?, ?, ?, ?, ?)""",
                    (tenant, stream, sequence, checkpoint_hash, record_hash, now),
                )
            else:
                db.execute(
                    """UPDATE kee_witness_heads SET last_sequence=?, last_checkpoint_sha256=?,
                       last_record_sha256=?, updated_at=? WHERE tenant_id=? AND stream_id=?""",
                    (sequence, checkpoint_hash, record_hash, now, tenant, stream),
                )
            db.commit()
            return {
                "status": "witnessed", "record": record,
                "signature_hex": signature.hex(), "record_sha256": record_hash,
            }

    @staticmethod
    def _result(row, *, status):
        return {
            "status": status, "record": json.loads(row["record_json"]),
            "signature_hex": bytes(row["witness_signature"]).hex(),
            "record_sha256": row["record_sha256"],
        }

    def get_head(self, tenant_id: str, stream_id: str):
        with closing(self._connect()) as db:
            row = db.execute(
                "SELECT * FROM kee_witness_heads WHERE tenant_id=? AND stream_id=?",
                (tenant_id, stream_id),
            ).fetchone()
            return dict(row) if row is not None else None

    def get_record(self, tenant_id: str, stream_id: str, sequence: int):
        with closing(self._connect()) as db:
            row = db.execute(
                """SELECT * FROM kee_witness_records
                   WHERE tenant_id=? AND stream_id=? AND sequence=?""",
                (tenant_id, stream_id, sequence),
            ).fetchone()
            if row is None:
                return None
            return self._result(row, status="witnessed")


__all__ = [
    "WITNESS_PROTOCOL", "WitnessError", "WitnessConflictError",
    "WitnessAuthenticationError", "Ed25519WitnessSigner",
    "SQLiteWitnessStore", "witness_record_digest", "verify_witness_record",
]
