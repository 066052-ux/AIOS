"""Transport-neutral signed envelopes for snapshot-witness synchronization.

This module authenticates node-to-node sync messages. It deliberately does
not implement networking, replay storage, trusted time, consensus, or ledger
replication; callers must enforce request replay/idempotency and validate
certificate payloads through the witness ledger before accepting them.
"""
from __future__ import annotations

from datetime import datetime
from hashlib import sha256
from typing import Mapping, Protocol
from uuid import uuid4

from kee.anchor_protocol import canonical_json

SYNC_PROTOCOL = "kee.m052.f7e.d.snapshot-witness-sync.v1"
SYNC_DOMAIN = b"KEE:M052:F7E:D:SNAPSHOT:WITNESS:SYNC:V1\\0"
MAX_SYNC_MESSAGE_BYTES = 1_048_576
MAX_SYNC_CERTIFICATES = 256


class SnapshotWitnessSyncError(ValueError):
    """Malformed, oversized, or unauthenticated synchronization message."""


class SnapshotWitnessNodeSigner(Protocol):
    @property
    def node_id(self) -> str: ...
    def sign_digest(self, digest: bytes) -> bytes: ...


def _identifier(value: object, field: str) -> str:
    if (not isinstance(value, str) or not value.strip() or len(value) > 256
            or any(ord(char) < 32 or ord(char) == 127 for char in value)):
        raise SnapshotWitnessSyncError(f"{field} must be a valid identifier")
    return value


def _timestamp(value: object) -> str:
    if not isinstance(value, str) or not value.endswith("Z"):
        raise SnapshotWitnessSyncError("issued_at must be UTC with Z suffix")
    try:
        parsed = datetime.fromisoformat(value[:-1] + "+00:00")
    except ValueError as exc:
        raise SnapshotWitnessSyncError("issued_at is invalid") from exc
    if parsed.utcoffset().total_seconds() != 0:
        raise SnapshotWitnessSyncError("issued_at must be UTC")
    return value


def _sha256(value: object, field: str, *, nullable: bool = False) -> None:
    if nullable and value is None:
        return
    if (not isinstance(value, str) or len(value) != 64
            or any(char not in "0123456789abcdef" for char in value)):
        raise SnapshotWitnessSyncError(f"{field} must be lowercase SHA-256 hex")


def _message_digest(statement: Mapping[str, object]) -> bytes:
    return sha256(SYNC_DOMAIN + canonical_json(dict(statement))).digest()


def create_sync_message(
    *,
    message_type: str,
    cluster_id: str,
    scope_id: str,
    recipient_node_id: str,
    signer: SnapshotWitnessNodeSigner,
    issued_at: str,
    payload: Mapping[str, object],
    request_id: str | None = None,
) -> dict[str, object]:
    """Create a signed request/response envelope for a trusted peer."""
    if message_type not in {"sync_request", "sync_response"}:
        raise SnapshotWitnessSyncError("unsupported sync message_type")
    sender_node_id = _identifier(getattr(signer, "node_id", None), "sender_node_id")
    recipient = _identifier(recipient_node_id, "recipient_node_id")
    cluster = _identifier(cluster_id, "cluster_id")
    scope = _identifier(scope_id, "scope_id")
    timestamp = _timestamp(issued_at)
    if not isinstance(payload, Mapping):
        raise SnapshotWitnessSyncError("payload must be an object")
    if message_type == "sync_request":
        if set(payload) != {"known_generation", "known_certificate_sha256"}:
            raise SnapshotWitnessSyncError("sync request payload fields mismatch")
        generation = payload["known_generation"]
        if isinstance(generation, bool) or not isinstance(generation, int) or generation < 0:
            raise SnapshotWitnessSyncError("known_generation must be a non-negative integer")
        _sha256(payload["known_certificate_sha256"], "known_certificate_sha256", nullable=True)
        if (generation == 0) != (payload["known_certificate_sha256"] is None):
            raise SnapshotWitnessSyncError("known generation and certificate hash disagree")
        if request_id is not None:
            raise SnapshotWitnessSyncError("sync request must not specify request_id")
    else:
        if set(payload) != {"from_generation", "to_generation", "certificates"}:
            raise SnapshotWitnessSyncError("sync response payload fields mismatch")
        start, end, certificates = (
            payload["from_generation"], payload["to_generation"], payload["certificates"]
        )
        if (isinstance(start, bool) or not isinstance(start, int) or start < 0
                or isinstance(end, bool) or not isinstance(end, int) or end < start):
            raise SnapshotWitnessSyncError("sync response generation range is invalid")
        if not isinstance(certificates, (list, tuple)) or len(certificates) > MAX_SYNC_CERTIFICATES:
            raise SnapshotWitnessSyncError("sync response certificate count is invalid")
        if len(certificates) != end - start:
            raise SnapshotWitnessSyncError("sync response range does not match certificate count")
        if any(not isinstance(item, Mapping) for item in certificates):
            raise SnapshotWitnessSyncError("sync response certificates must be objects")
        if request_id is None:
            raise SnapshotWitnessSyncError("sync response requires request_id")
        request_id = _identifier(request_id, "request_id")

    normalized_payload = dict(payload)
    if message_type == "sync_response":
        normalized_payload["certificates"] = [
            dict(item) for item in payload["certificates"]
        ]

    statement = {
        "protocol": SYNC_PROTOCOL,
        "message_id": str(uuid4()),
        "message_type": message_type,
        "cluster_id": cluster,
        "scope_id": scope,
        "sender_node_id": sender_node_id,
        "recipient_node_id": recipient,
        "request_id": request_id,
        "issued_at": timestamp,
        "payload": normalized_payload,
    }
    raw = canonical_json(statement)
    if len(raw) > MAX_SYNC_MESSAGE_BYTES:
        raise SnapshotWitnessSyncError("sync message exceeds maximum encoded size")
    signature = signer.sign_digest(_message_digest(statement))
    if not isinstance(signature, bytes) or len(signature) != 64:
        raise SnapshotWitnessSyncError("node signer must return a 64-byte Ed25519 signature")
    signed = {"statement": statement, "signature_hex": signature.hex()}
    if len(canonical_json(signed)) > MAX_SYNC_MESSAGE_BYTES:
        raise SnapshotWitnessSyncError("sync message exceeds maximum encoded size")
    return signed


def verify_sync_message(
    signed: Mapping[str, object],
    *,
    trusted_node_keys: Mapping[str, bytes],
    expected_cluster_id: str,
    expected_scope_id: str,
    expected_recipient_node_id: str,
) -> dict[str, object]:
    """Authenticate an envelope and bind it to the expected cluster, scope and recipient."""
    if not isinstance(signed, Mapping) or set(signed) != {"statement", "signature_hex"}:
        raise SnapshotWitnessSyncError("signed sync envelope fields mismatch")
    statement = signed["statement"]
    required = {
        "protocol", "message_id", "message_type", "cluster_id", "scope_id",
        "sender_node_id", "recipient_node_id", "request_id", "issued_at", "payload",
    }
    if not isinstance(statement, Mapping) or set(statement) != required:
        raise SnapshotWitnessSyncError("sync statement fields mismatch")
    if statement["protocol"] != SYNC_PROTOCOL:
        raise SnapshotWitnessSyncError("sync protocol mismatch")
    _identifier(statement["message_id"], "message_id")
    sender = _identifier(statement["sender_node_id"], "sender_node_id")
    if statement["cluster_id"] != _identifier(expected_cluster_id, "expected_cluster_id"):
        raise SnapshotWitnessSyncError("sync cluster mismatch")
    if statement["scope_id"] != _identifier(expected_scope_id, "expected_scope_id"):
        raise SnapshotWitnessSyncError("sync scope mismatch")
    if statement["recipient_node_id"] != _identifier(
        expected_recipient_node_id, "expected_recipient_node_id"
    ):
        raise SnapshotWitnessSyncError("sync recipient mismatch")
    _timestamp(statement["issued_at"])
    if statement["message_type"] not in {"sync_request", "sync_response"}:
        raise SnapshotWitnessSyncError("unsupported sync message_type")
    if statement["message_type"] == "sync_response":
        _identifier(statement["request_id"], "request_id")
    elif statement["request_id"] is not None:
        raise SnapshotWitnessSyncError("sync request must not specify request_id")
    payload = statement["payload"]
    if not isinstance(payload, Mapping):
        raise SnapshotWitnessSyncError("sync payload must be an object")
    if statement["message_type"] == "sync_request":
        if set(payload) != {"known_generation", "known_certificate_sha256"}:
            raise SnapshotWitnessSyncError("sync request payload fields mismatch")
        generation = payload["known_generation"]
        if isinstance(generation, bool) or not isinstance(generation, int) or generation < 0:
            raise SnapshotWitnessSyncError("known_generation must be a non-negative integer")
        _sha256(payload["known_certificate_sha256"], "known_certificate_sha256", nullable=True)
        if (generation == 0) != (payload["known_certificate_sha256"] is None):
            raise SnapshotWitnessSyncError("known generation and certificate hash disagree")
    else:
        if set(payload) != {"from_generation", "to_generation", "certificates"}:
            raise SnapshotWitnessSyncError("sync response payload fields mismatch")
        start, end, certificates = (
            payload["from_generation"], payload["to_generation"], payload["certificates"]
        )
        if (isinstance(start, bool) or not isinstance(start, int) or start < 0
                or isinstance(end, bool) or not isinstance(end, int) or end < start):
            raise SnapshotWitnessSyncError("sync response generation range is invalid")
        if not isinstance(certificates, list) or len(certificates) > MAX_SYNC_CERTIFICATES:
            raise SnapshotWitnessSyncError("sync response certificate count is invalid")
        if len(certificates) != end - start:
            raise SnapshotWitnessSyncError("sync response range does not match certificate count")
        if any(not isinstance(item, Mapping) for item in certificates):
            raise SnapshotWitnessSyncError("sync response certificates must be objects")
    if not isinstance(trusted_node_keys, Mapping) or not trusted_node_keys:
        raise SnapshotWitnessSyncError("trusted_node_keys must not be empty")
    seen_keys: set[bytes] = set()
    for node_id, public_key in trusted_node_keys.items():
        _identifier(node_id, "trusted node identity")
        if not isinstance(public_key, bytes) or len(public_key) != 32:
            raise SnapshotWitnessSyncError("trusted node public keys must be 32 bytes")
        if public_key in seen_keys:
            raise SnapshotWitnessSyncError("one public key cannot represent multiple nodes")
        seen_keys.add(public_key)
    public_key = trusted_node_keys.get(sender)
    if public_key is None:
        raise SnapshotWitnessSyncError("sync sender is not trusted")
    signature_hex = signed["signature_hex"]
    if not isinstance(signature_hex, str) or len(signature_hex) != 128:
        raise SnapshotWitnessSyncError("sync signature must be canonical 64-byte hex")
    signed_raw = canonical_json({
        "statement": dict(statement),
        "signature_hex": signature_hex,
    })
    if len(signed_raw) > MAX_SYNC_MESSAGE_BYTES:
        raise SnapshotWitnessSyncError("sync message exceeds maximum encoded size")
    try:
        signature = bytes.fromhex(signature_hex)
        if signature.hex() != signature_hex:
            raise ValueError("non-canonical signature")
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        Ed25519PublicKey.from_public_bytes(public_key).verify(
            signature, _message_digest(statement)
        )
    except (InvalidSignature, TypeError, ValueError) as exc:
        raise SnapshotWitnessSyncError("sync node signature verification failed") from exc
    return dict(statement)


__all__ = [
    "SYNC_PROTOCOL", "MAX_SYNC_MESSAGE_BYTES", "MAX_SYNC_CERTIFICATES",
    "SnapshotWitnessSyncError", "SnapshotWitnessNodeSigner",
    "create_sync_message", "verify_sync_message",
]
