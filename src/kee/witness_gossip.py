"""Fail-closed M052 witness gossip primitives and durable peer observations.

This is a protocol/runtime reference implementation. Network transport,
independent administration, and external anti-rollback custody remain deployment
responsibilities and are not claimed by this module.
"""
from __future__ import annotations

from datetime import datetime, timezone
from hashlib import sha256
import json
import secrets
import sqlite3
from contextlib import closing
from pathlib import Path
from typing import Mapping, Protocol

from kee.anchor_protocol import canonical_json
from kee.witness_store import WitnessError, witness_record_digest, verify_witness_record

HEAD_PROTOCOL = "kee.anchor.witness.head.v1"
CHALLENGE_PROTOCOL = "kee.anchor.witness.gossip.challenge.v1"
RESPONSE_PROTOCOL = "kee.anchor.witness.gossip.response.v1"
HEAD_DOMAIN = b"KEE:ANCHOR:WITNESS:HEAD:V1\0"
CHALLENGE_DOMAIN = b"KEE:ANCHOR:WITNESS:GOSSIP:CHALLENGE:V1\0"
RESPONSE_DOMAIN = b"KEE:ANCHOR:WITNESS:GOSSIP:RESPONSE:V1\0"
CLASSIFICATIONS = frozenset({
    "consistent", "peer_ahead", "peer_rollback_suspected",
    "equivocation_conflict", "witness_record_conflict",
    "reconciliation_pending", "verification_failed", "peer_unavailable",
})


class GossipError(ValueError):
    """Malformed or unverifiable gossip protocol message."""


class GossipConflictError(GossipError):
    """A signed peer observation conflicts with previously retained evidence."""


class GossipSigner(Protocol):
    @property
    def key_id(self) -> str: ...
    def sign_digest(self, digest: bytes) -> bytes: ...


def _hex_digest(value: object, field: str) -> str:
    if not isinstance(value, str) or len(value) != 64 or any(c not in "0123456789abcdef" for c in value):
        raise GossipError(f"{field} must be lowercase SHA-256 hex")
    return value


def _identifier(value: object, field: str) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > 256:
        raise GossipError(f"{field} must be a non-empty identifier")
    return value


def _timestamp(value: object, field: str) -> str:
    if not isinstance(value, str) or not value.endswith("Z"):
        raise GossipError(f"{field} must be a UTC timestamp ending in Z")
    try:
        datetime.fromisoformat(value[:-1] + "+00:00")
    except ValueError as exc:
        raise GossipError(f"{field} is invalid") from exc
    return value


def _signature_bytes(signature_hex: object) -> bytes:
    if not isinstance(signature_hex, str) or len(signature_hex) != 128:
        raise GossipError("signature_hex must encode a 64-byte Ed25519 signature")
    try:
        raw = bytes.fromhex(signature_hex)
    except ValueError as exc:
        raise GossipError("signature_hex is malformed") from exc
    if raw.hex() != signature_hex:
        raise GossipError("signature_hex must be lowercase canonical hex")
    return raw


def head_statement_digest(statement: Mapping[str, object]) -> bytes:
    required = {
        "protocol", "witness_id", "witness_key_id", "tenant_id", "stream_id",
        "sequence", "checkpoint_sha256", "anchor_receipt_sha256",
        "witness_record_sha256", "previous_witness_record_sha256",
        "head_generation", "issued_at", "policy_id",
    }
    if not isinstance(statement, Mapping) or set(statement) != required:
        raise GossipError("head statement fields mismatch")
    if statement["protocol"] != HEAD_PROTOCOL:
        raise GossipError("unsupported head statement protocol")
    for field in ("witness_id", "witness_key_id", "tenant_id", "stream_id", "policy_id"):
        _identifier(statement[field], field)
    for field in ("checkpoint_sha256", "anchor_receipt_sha256", "witness_record_sha256"):
        _hex_digest(statement[field], field)
    previous = statement["previous_witness_record_sha256"]
    if previous is not None:
        _hex_digest(previous, "previous_witness_record_sha256")
    sequence = statement["sequence"]
    generation = statement["head_generation"]
    if isinstance(sequence, bool) or not isinstance(sequence, int) or sequence < 1:
        raise GossipError("sequence must be a positive integer")
    if isinstance(generation, bool) or not isinstance(generation, int) or generation < 1:
        raise GossipError("head_generation must be a positive integer")
    if (sequence == 1) != (previous is None):
        raise GossipError("head predecessor does not match sequence")
    _timestamp(statement["issued_at"], "issued_at")
    return sha256(HEAD_DOMAIN + canonical_json(dict(statement))).digest()


def sign_head_statement(statement: Mapping[str, object], signer: GossipSigner) -> dict[str, object]:
    digest = head_statement_digest(statement)
    signature = signer.sign_digest(digest)
    if not isinstance(signature, bytes) or len(signature) != 64:
        raise GossipError("gossip signer must return a 64-byte Ed25519 signature")
    return {"statement": dict(statement), "signature_hex": signature.hex()}


def verify_head_statement(
    signed: Mapping[str, object], *, trusted_keys: Mapping[str, Mapping[str, bytes]]
) -> dict[str, object]:
    if not isinstance(signed, Mapping) or set(signed) != {"statement", "signature_hex"}:
        raise GossipError("signed head statement fields mismatch")
    statement = signed["statement"]
    if not isinstance(statement, Mapping):
        raise GossipError("statement must be an object")
    witness_id, key_id = statement.get("witness_id"), statement.get("witness_key_id")
    if not isinstance(witness_id, str) or witness_id not in trusted_keys:
        raise GossipError("untrusted witness identity")
    if not isinstance(key_id, str) or key_id not in trusted_keys[witness_id]:
        raise GossipError("untrusted witness key version")
    public_key = trusted_keys[witness_id][key_id]
    if not isinstance(public_key, bytes) or len(public_key) != 32:
        raise GossipError("trusted witness key must be 32 bytes")
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        Ed25519PublicKey.from_public_bytes(public_key).verify(
            _signature_bytes(signed["signature_hex"]), head_statement_digest(statement)
        )
    except InvalidSignature as exc:
        raise GossipError("head statement signature verification failed") from exc
    except (TypeError, ValueError) as exc:
        if isinstance(exc, GossipError):
            raise
        raise GossipError("head statement signature verification failed") from exc
    return dict(statement)


def create_challenge(
    *, requester_id: str, responder_id: str, tenant_id: str, stream_id: str,
    ttl_seconds: int = 60, now: datetime | None = None, nonce: str | None = None,
) -> dict[str, object]:
    for field, value in (("requester_id", requester_id), ("responder_id", responder_id),
                         ("tenant_id", tenant_id), ("stream_id", stream_id)):
        _identifier(value, field)
    if isinstance(ttl_seconds, bool) or not isinstance(ttl_seconds, int) or not 1 <= ttl_seconds <= 600:
        raise GossipError("ttl_seconds must be between 1 and 600")
    issued = now or datetime.now(timezone.utc)
    if issued.tzinfo is None:
        raise GossipError("challenge time must be timezone-aware")
    nonce_value = nonce or secrets.token_hex(32)
    if not isinstance(nonce_value, str) or len(nonce_value) != 64:
        raise GossipError("nonce must contain 256 bits")
    try:
        nonce_raw = bytes.fromhex(nonce_value)
    except ValueError as exc:
        raise GossipError("nonce must be hexadecimal") from exc
    if len(nonce_raw) != 32 or nonce_raw.hex() != nonce_value:
        raise GossipError("nonce must be canonical 256-bit lowercase hex")
    expires = issued.timestamp() + ttl_seconds
    return {
        "protocol": CHALLENGE_PROTOCOL, "requester_id": requester_id,
        "responder_id": responder_id, "tenant_id": tenant_id, "stream_id": stream_id,
        "nonce": nonce_value, "issued_at": issued.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "expires_at": datetime.fromtimestamp(expires, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }


def challenge_digest(challenge: Mapping[str, object]) -> bytes:
    required = {"protocol", "requester_id", "responder_id", "tenant_id", "stream_id",
                "nonce", "issued_at", "expires_at"}
    if not isinstance(challenge, Mapping) or set(challenge) != required:
        raise GossipError("challenge fields mismatch")
    if challenge["protocol"] != CHALLENGE_PROTOCOL:
        raise GossipError("unsupported challenge protocol")
    for field in ("requester_id", "responder_id", "tenant_id", "stream_id"):
        _identifier(challenge[field], field)
    nonce = challenge["nonce"]
    if not isinstance(nonce, str) or len(nonce) != 64:
        raise GossipError("challenge nonce is invalid")
    try:
        if len(bytes.fromhex(nonce)) != 32 or bytes.fromhex(nonce).hex() != nonce:
            raise ValueError
    except ValueError as exc:
        raise GossipError("challenge nonce is invalid") from exc
    issued = _timestamp(challenge["issued_at"], "issued_at")
    expires = _timestamp(challenge["expires_at"], "expires_at")
    if datetime.fromisoformat(expires[:-1] + "+00:00") <= datetime.fromisoformat(issued[:-1] + "+00:00"):
        raise GossipError("challenge expiry must follow issue time")
    return sha256(CHALLENGE_DOMAIN + canonical_json(dict(challenge))).digest()


def _record_digest(record: Mapping[str, object]) -> str:
    return sha256(witness_record_digest(record)).hexdigest()


def verify_response(
    response: Mapping[str, object], *, challenge: Mapping[str, object],
    witness_keys: Mapping[str, Mapping[str, bytes]],
    responder_keys: Mapping[str, Mapping[str, bytes]],
    now: datetime | None = None,
) -> dict[str, object]:
    required = {"protocol", "challenge_nonce", "signed_head", "record", "record_signature_hex",
                "responder_id", "responder_key_id", "responder_signature_hex"}
    if not isinstance(response, Mapping) or set(response) != required:
        raise GossipError("response fields mismatch")
    if response["protocol"] != RESPONSE_PROTOCOL:
        raise GossipError("unsupported response protocol")
    ch_digest = challenge_digest(challenge)
    current = now or datetime.now(timezone.utc)
    if current.tzinfo is None:
        raise GossipError("verification time must be timezone-aware")
    expiry = datetime.fromisoformat(str(challenge["expires_at"])[:-1] + "+00:00")
    if current.astimezone(timezone.utc) > expiry:
        raise GossipError("challenge expired")
    if response["challenge_nonce"] != challenge["nonce"]:
        raise GossipError("challenge nonce mismatch")
    responder = _identifier(response["responder_id"], "responder_id")
    if responder != challenge["responder_id"]:
        raise GossipError("responder identity mismatch")
    statement = verify_head_statement(response["signed_head"], trusted_keys=witness_keys)
    if statement["witness_id"] != responder:
        raise GossipError("head witness identity does not match responder")
    if (statement["tenant_id"], statement["stream_id"]) != (challenge["tenant_id"], challenge["stream_id"]):
        raise GossipError("head statement scope mismatch")
    record = response["record"]
    if not isinstance(record, Mapping):
        raise GossipError("witness record must be an object")
    if (record.get("witness_id"), record.get("tenant_id"), record.get("stream_id"),
        record.get("sequence")) != (statement["witness_id"], statement["tenant_id"],
                                     statement["stream_id"], statement["sequence"]):
        raise GossipError("witness record scope mismatch")
    record_signature = _signature_bytes(response["record_signature_hex"])
    key_id = record.get("witness_key_id")
    public_key = witness_keys.get(str(record.get("witness_id")), {}).get(str(key_id))
    if public_key is None:
        raise GossipError("witness record key version is not trusted")
    try:
        verify_witness_record(record, record_signature, public_key)
    except (WitnessError, ValueError) as exc:
        raise GossipError("witness record signature verification failed") from exc
    record_hash = _record_digest(record)
    if record_hash != statement["witness_record_sha256"]:
        raise GossipError("head statement does not bind exact witness record")
    if record.get("previous_witness_record_sha256") != statement["previous_witness_record_sha256"]:
        raise GossipError("head statement predecessor binding mismatch")
    if record["checkpoint_sha256"] != statement["checkpoint_sha256"] or record["anchor_receipt_sha256"] != statement["anchor_receipt_sha256"]:
        raise GossipError("head statement receipt binding mismatch")
    responder_key_id = _identifier(response["responder_key_id"], "responder_key_id")
    responder_public = responder_keys.get(responder, {}).get(responder_key_id)
    if responder_public is None:
        raise GossipError("responder transport-signing key is not trusted")
    payload_digest = sha256(canonical_json({
        "signed_head": response["signed_head"], "record": record,
        "record_signature_hex": response["record_signature_hex"],
    })).digest()
    signed_bytes = sha256(RESPONSE_DOMAIN + ch_digest + head_statement_digest(statement) + payload_digest).digest()
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        Ed25519PublicKey.from_public_bytes(responder_public).verify(
            _signature_bytes(response["responder_signature_hex"]), signed_bytes
        )
    except InvalidSignature as exc:
        raise GossipError("responder challenge signature verification failed") from exc
    return {"statement": statement, "record": dict(record), "record_sha256": record_hash,
            "challenge_nonce": str(challenge["nonce"]), "responder_id": responder}


class SQLiteGossipLedger:
    """Append-only peer observation ledger with durable nonce and high-water state."""

    def __init__(self, database: str | Path):
        self.database = str(database)
        if self.database == ":memory:":
            raise ValueError("gossip ledger requires file-backed SQLite")
        Path(self.database).expanduser().resolve().parent.mkdir(parents=True, exist_ok=True)
        with closing(self._connect()) as db:
            db.execute("""CREATE TABLE IF NOT EXISTS gossip_nonces (
                nonce TEXT PRIMARY KEY, expires_at TEXT NOT NULL, consumed_at TEXT NOT NULL)""")
            db.execute("""CREATE TABLE IF NOT EXISTS gossip_observations (
                id INTEGER PRIMARY KEY AUTOINCREMENT, peer_id TEXT NOT NULL,
                tenant_id TEXT NOT NULL, stream_id TEXT NOT NULL, sequence INTEGER NOT NULL,
                checkpoint_sha256 TEXT NOT NULL, receipt_sha256 TEXT NOT NULL,
                record_sha256 TEXT NOT NULL, signed_head_json TEXT NOT NULL,
                record_json TEXT NOT NULL, classification TEXT NOT NULL,
                observed_at TEXT NOT NULL)""")
            db.execute("""CREATE TABLE IF NOT EXISTS gossip_peer_heads (
                peer_id TEXT NOT NULL, tenant_id TEXT NOT NULL, stream_id TEXT NOT NULL,
                sequence INTEGER NOT NULL, checkpoint_sha256 TEXT NOT NULL,
                receipt_sha256 TEXT NOT NULL, record_sha256 TEXT NOT NULL,
                PRIMARY KEY(peer_id, tenant_id, stream_id))""")

    def _connect(self):
        db = sqlite3.connect(self.database, timeout=30, isolation_level=None)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys=ON")
        db.execute("PRAGMA busy_timeout=30000")
        db.execute("PRAGMA journal_mode=WAL")
        db.execute("PRAGMA synchronous=FULL")
        return db

    def consume_nonce(self, challenge: Mapping[str, object], *, now: datetime | None = None) -> None:
        digest = challenge_digest(challenge)
        del digest
        current = now or datetime.now(timezone.utc)
        if current.tzinfo is None:
            raise GossipError("nonce consumption time must be timezone-aware")
        issued = datetime.fromisoformat(str(challenge["issued_at"])[:-1] + "+00:00")
        expires_at = datetime.fromisoformat(str(challenge["expires_at"])[:-1] + "+00:00")
        current_utc = current.astimezone(timezone.utc)
        if current_utc < issued or current_utc > expires_at:
            raise GossipError("challenge is not currently valid for nonce consumption")
        now_text = current_utc.strftime("%Y-%m-%dT%H:%M:%SZ")
        expires = str(challenge["expires_at"])
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                db.execute("INSERT INTO gossip_nonces(nonce, expires_at, consumed_at) VALUES (?, ?, ?)",
                           (challenge["nonce"], expires, now_text))
            except sqlite3.IntegrityError as exc:
                db.rollback()
                raise GossipError("challenge nonce has already been consumed") from exc
            db.commit()

    def observe(
        self, *, peer_id: str, tenant_id: str, stream_id: str,
        signed_head: Mapping[str, object], record: Mapping[str, object],
        classification: str, observed_at: str | None = None,
    ) -> str:
        if classification not in CLASSIFICATIONS:
            raise GossipError("unknown observation classification")
        _identifier(peer_id, "peer_id")
        _identifier(tenant_id, "tenant_id")
        _identifier(stream_id, "stream_id")
        statement = signed_head.get("statement") if isinstance(signed_head, Mapping) else None
        if not isinstance(statement, Mapping):
            raise GossipError("signed head statement missing")
        seq = statement.get("sequence")
        if isinstance(seq, bool) or not isinstance(seq, int) or seq < 1:
            raise GossipError("observation sequence must be a positive integer")
        checkpoint = _hex_digest(statement.get("checkpoint_sha256"), "checkpoint_sha256")
        receipt = _hex_digest(statement.get("anchor_receipt_sha256"), "anchor_receipt_sha256")
        record_hash = _hex_digest(statement.get("witness_record_sha256"), "witness_record_sha256")
        if (statement.get("tenant_id"), statement.get("stream_id")) != (tenant_id, stream_id):
            raise GossipError("observation scope mismatch")
        timestamp = observed_at or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        _timestamp(timestamp, "observed_at")
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            head = db.execute("SELECT * FROM gossip_peer_heads WHERE peer_id=? AND tenant_id=? AND stream_id=?",
                              (peer_id, tenant_id, stream_id)).fetchone()
            effective = classification
            if head is not None:
                if seq < head["sequence"]:
                    effective = "peer_rollback_suspected"
                elif seq == head["sequence"] and receipt != head["receipt_sha256"]:
                    effective = "equivocation_conflict"
                elif seq == head["sequence"] and record_hash != head["record_sha256"]:
                    effective = "witness_record_conflict"
                elif seq == head["sequence"] and receipt == head["receipt_sha256"] and record_hash == head["record_sha256"]:
                    effective = "consistent"
                elif seq > head["sequence"] and classification not in {"reconciliation_pending", "verification_failed"}:
                    effective = "peer_ahead"
            db.execute("""INSERT INTO gossip_observations
                (peer_id, tenant_id, stream_id, sequence, checkpoint_sha256, receipt_sha256,
                 record_sha256, signed_head_json, record_json, classification, observed_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (peer_id, tenant_id, stream_id, seq, checkpoint, receipt, record_hash,
                 canonical_json(dict(signed_head)).decode(), canonical_json(dict(record)).decode(),
                 effective, timestamp))
            if head is None or (seq > head["sequence"] and effective == "peer_ahead"):
                db.execute("""INSERT INTO gossip_peer_heads
                    (peer_id, tenant_id, stream_id, sequence, checkpoint_sha256, receipt_sha256, record_sha256)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(peer_id, tenant_id, stream_id) DO UPDATE SET
                    sequence=excluded.sequence, checkpoint_sha256=excluded.checkpoint_sha256,
                    receipt_sha256=excluded.receipt_sha256, record_sha256=excluded.record_sha256""",
                    (peer_id, tenant_id, stream_id, seq, checkpoint, receipt, record_hash))
            db.commit()
            return effective

    def get_peer_head(self, peer_id: str, tenant_id: str, stream_id: str):
        with closing(self._connect()) as db:
            row = db.execute("SELECT * FROM gossip_peer_heads WHERE peer_id=? AND tenant_id=? AND stream_id=?",
                             (peer_id, tenant_id, stream_id)).fetchone()
            return dict(row) if row is not None else None

    def list_observations(self, peer_id: str, tenant_id: str, stream_id: str):
        with closing(self._connect()) as db:
            rows = db.execute("""SELECT * FROM gossip_observations
                WHERE peer_id=? AND tenant_id=? AND stream_id=? ORDER BY id""",
                (peer_id, tenant_id, stream_id)).fetchall()
            return [dict(row) for row in rows]


__all__ = [
    "HEAD_PROTOCOL", "CHALLENGE_PROTOCOL", "RESPONSE_PROTOCOL", "CLASSIFICATIONS",
    "GossipError", "GossipConflictError", "head_statement_digest",
    "sign_head_statement", "verify_head_statement", "create_challenge",
    "challenge_digest", "verify_response", "SQLiteGossipLedger",
]
