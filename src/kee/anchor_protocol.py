"""M052 checkpoint envelope validation, canonicalization and Ed25519 primitives.

This module provides protocol primitives only. It does not provide a remote
trust anchor, durable outbox, tenant authentication, or production key custody.
"""
from __future__ import annotations

from datetime import datetime
from hashlib import sha256
import json
import re
from typing import Any, Mapping

PROTOCOL = "kee.anchor.checkpoint.v1"
CHECKPOINT_DOMAIN = b"KEE:ANCHOR:CHECKPOINT:V1\0"
RECEIPT_DOMAIN = b"KEE:ANCHOR:RECEIPT:V1\0"
SIGNATURE_ALGORITHM = "Ed25519"
_DIGEST_RE = re.compile(r"[0-9a-f]{64}\Z")
_TIMESTAMP_RE = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z\Z")
_REQUIRED_ENVELOPE_FIELDS = frozenset({
    "protocol", "tenant_id", "stream_id", "sequence",
    "previous_checkpoint_sha256", "local_head_sha256", "event_count",
    "digest_version", "schema_version", "created_at", "producer_id",
    "key_id", "signature_algorithm",
})
_MAX_IDENTIFIER_LENGTH = 256


class AnchorProtocolError(ValueError):
    """Raised when a checkpoint is malformed or violates protocol v1."""


class AnchorSignatureError(AnchorProtocolError):
    """Raised when a signature cannot be verified under the configured key."""


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise AnchorProtocolError(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def _reject_constant(value: str) -> None:
    raise AnchorProtocolError(f"non-finite JSON number is forbidden: {value}")


def strict_json_loads(raw: str | bytes) -> Any:
    """Parse UTF-8 JSON while rejecting duplicate keys and non-finite values."""
    if isinstance(raw, bytes):
        try:
            raw = raw.decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise AnchorProtocolError("input must be valid UTF-8") from exc
    if not isinstance(raw, str):
        raise TypeError("JSON input must be str or bytes")
    try:
        return json.loads(
            raw,
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_constant,
        )
    except AnchorProtocolError:
        raise
    except (json.JSONDecodeError, RecursionError) as exc:
        raise AnchorProtocolError("malformed or excessively nested JSON") from exc


def canonical_json(value: Any) -> bytes:
    """Encode JSON deterministically using the pinned protocol-v1 rules."""
    try:
        encoded = json.dumps(
            value, ensure_ascii=False, sort_keys=True,
            separators=(",", ":"), allow_nan=False,
        )
        return encoded.encode("utf-8", errors="strict")
    except (TypeError, ValueError, RecursionError, UnicodeEncodeError) as exc:
        raise AnchorProtocolError("value cannot be represented as canonical UTF-8 JSON") from exc


def _identifier(value: Any, field: str) -> None:
    if not isinstance(value, str) or not value.strip():
        raise AnchorProtocolError(f"{field} must be a non-empty string")
    if len(value) > _MAX_IDENTIFIER_LENGTH:
        raise AnchorProtocolError(f"{field} exceeds {_MAX_IDENTIFIER_LENGTH} characters")
    if any(ord(char) < 32 or ord(char) == 127 for char in value):
        raise AnchorProtocolError(f"{field} contains control characters")
    try:
        value.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        raise AnchorProtocolError(f"{field} contains invalid Unicode") from exc


def _positive_integer(value: Any, field: str) -> None:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise AnchorProtocolError(f"{field} must be a positive integer")


def _digest(value: Any, field: str, *, nullable: bool = False) -> None:
    if nullable and value is None:
        return
    if not isinstance(value, str) or _DIGEST_RE.fullmatch(value) is None:
        raise AnchorProtocolError(f"{field} must be lowercase 64-character SHA-256 hex")


def validate_checkpoint_envelope(envelope: Mapping[str, Any]) -> dict[str, Any]:
    """Validate and return a detached plain dict for a checkpoint envelope."""
    if not isinstance(envelope, Mapping):
        raise AnchorProtocolError("checkpoint envelope must be an object")
    value = dict(envelope)
    keys = frozenset(value)
    missing = _REQUIRED_ENVELOPE_FIELDS - keys
    extra = keys - _REQUIRED_ENVELOPE_FIELDS
    if missing or extra:
        raise AnchorProtocolError(
            f"checkpoint fields mismatch; missing={sorted(missing)}, extra={sorted(extra)}"
        )
    if value["protocol"] != PROTOCOL:
        raise AnchorProtocolError("unsupported checkpoint protocol")
    for field in ("tenant_id", "stream_id", "producer_id", "key_id"):
        _identifier(value[field], field)
    _positive_integer(value["sequence"], "sequence")
    _positive_integer(value["event_count"], "event_count")
    _positive_integer(value["digest_version"], "digest_version")
    _positive_integer(value["schema_version"], "schema_version")
    if value["sequence"] == 1:
        if value["previous_checkpoint_sha256"] is not None:
            raise AnchorProtocolError("genesis predecessor must be null")
    else:
        _digest(value["previous_checkpoint_sha256"], "previous_checkpoint_sha256")
    _digest(value["local_head_sha256"], "local_head_sha256")
    timestamp = value["created_at"]
    if not isinstance(timestamp, str) or _TIMESTAMP_RE.fullmatch(timestamp) is None:
        raise AnchorProtocolError("created_at must be RFC 3339 UTC with Z suffix")
    try:
        datetime.fromisoformat(timestamp[:-1] + "+00:00")
    except ValueError as exc:
        raise AnchorProtocolError("created_at is not a valid UTC timestamp") from exc
    if value["signature_algorithm"] != SIGNATURE_ALGORITHM:
        raise AnchorProtocolError("unsupported signature algorithm")
    # Ensure all strings can be canonically encoded before accepting the object.
    canonical_json(value)
    return value


def checkpoint_digest(envelope: Mapping[str, Any]) -> str:
    """Return the domain-separated SHA-256 digest of a validated envelope."""
    value = validate_checkpoint_envelope(envelope)
    return sha256(CHECKPOINT_DOMAIN + canonical_json(value)).hexdigest()


def receipt_digest(receipt_without_signature: Mapping[str, Any]) -> str:
    """Return a domain-separated digest for a receipt object.

    Receipt schema/binding validation is performed by the caller until the
    receipt model is introduced in the next implementation increment.
    """
    if not isinstance(receipt_without_signature, Mapping):
        raise AnchorProtocolError("receipt must be an object")
    return sha256(RECEIPT_DOMAIN + canonical_json(dict(receipt_without_signature))).hexdigest()


def sign_checkpoint(envelope: Mapping[str, Any], private_key: bytes) -> bytes:
    """Sign the raw 32-byte checkpoint digest using an Ed25519 private key seed."""
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        key = Ed25519PrivateKey.from_private_bytes(private_key)
        return key.sign(bytes.fromhex(checkpoint_digest(envelope)))
    except ImportError as exc:
        raise RuntimeError("Ed25519 support requires the 'cryptography' package") from exc
    except (TypeError, ValueError) as exc:
        raise AnchorProtocolError("invalid Ed25519 private key or checkpoint") from exc


def verify_checkpoint_signature(
    envelope: Mapping[str, Any], signature: bytes, public_key: bytes
) -> bool:
    """Verify an Ed25519 signature; malformed keys/signatures fail closed."""
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        key = Ed25519PublicKey.from_public_bytes(public_key)
        key.verify(signature, bytes.fromhex(checkpoint_digest(envelope)))
        return True
    except ImportError as exc:
        raise RuntimeError("Ed25519 support requires the 'cryptography' package") from exc
    except (InvalidSignature, TypeError, ValueError) as exc:
        raise AnchorSignatureError("checkpoint signature verification failed") from exc


__all__ = [
    "PROTOCOL", "SIGNATURE_ALGORITHM", "AnchorProtocolError",
    "AnchorSignatureError", "strict_json_loads", "canonical_json",
    "validate_checkpoint_envelope", "checkpoint_digest", "receipt_digest",
    "sign_checkpoint", "verify_checkpoint_signature",
]
