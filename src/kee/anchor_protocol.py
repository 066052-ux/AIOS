"""M052 checkpoint and receipt validation, canonicalization and Ed25519 primitives.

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
_REQUIRED_RECEIPT_FIELDS = frozenset({
    "protocol", "tenant_id", "stream_id", "sequence",
    "previous_checkpoint_sha256", "checkpoint_sha256", "local_head_sha256",
    "event_count", "receipt_id", "anchor_key_id", "signature_algorithm",
    "anchored_at",
})
_MAX_IDENTIFIER_LENGTH = 256


class AnchorProtocolError(ValueError):
    """Raised when a checkpoint or receipt is malformed or violates protocol v1."""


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


def _timestamp(value: Any, field: str) -> None:
    if not isinstance(value, str) or _TIMESTAMP_RE.fullmatch(value) is None:
        raise AnchorProtocolError(f"{field} must be RFC 3339 UTC with Z suffix")
    try:
        datetime.fromisoformat(value[:-1] + "+00:00")
    except ValueError as exc:
        raise AnchorProtocolError(f"{field} is not a valid UTC timestamp") from exc


def _exact_fields(value: Mapping[str, Any], required: frozenset[str], label: str) -> dict[str, Any]:
    if not isinstance(value, Mapping):
        raise AnchorProtocolError(f"{label} must be an object")
    result = dict(value)
    missing = required - frozenset(result)
    extra = frozenset(result) - required
    if missing or extra:
        raise AnchorProtocolError(
            f"{label} fields mismatch; missing={sorted(missing)}, extra={sorted(extra)}"
        )
    canonical_json(result)
    return result


def validate_checkpoint_envelope(envelope: Mapping[str, Any]) -> dict[str, Any]:
    """Validate and return a detached plain dict for a checkpoint envelope."""
    value = _exact_fields(envelope, _REQUIRED_ENVELOPE_FIELDS, "checkpoint")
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
    _timestamp(value["created_at"], "created_at")
    if value["signature_algorithm"] != SIGNATURE_ALGORITHM:
        raise AnchorProtocolError("unsupported signature algorithm")
    return value


def checkpoint_digest(envelope: Mapping[str, Any]) -> str:
    """Return the domain-separated SHA-256 digest of a validated envelope."""
    value = validate_checkpoint_envelope(envelope)
    return sha256(CHECKPOINT_DOMAIN + canonical_json(value)).hexdigest()


def validate_anchor_receipt(
    receipt: Mapping[str, Any], envelope: Mapping[str, Any]
) -> dict[str, Any]:
    """Validate exact receipt schema and bind every covered field to its envelope."""
    item = _exact_fields(receipt, _REQUIRED_RECEIPT_FIELDS, "receipt")
    checkpoint = validate_checkpoint_envelope(envelope)
    if item["protocol"] != PROTOCOL:
        raise AnchorProtocolError("unsupported receipt protocol")
    for field in ("tenant_id", "stream_id", "receipt_id", "anchor_key_id"):
        _identifier(item[field], field)
    _positive_integer(item["sequence"], "sequence")
    _positive_integer(item["event_count"], "event_count")
    _digest(item["checkpoint_sha256"], "checkpoint_sha256")
    _digest(item["local_head_sha256"], "local_head_sha256")
    _digest(item["previous_checkpoint_sha256"], "previous_checkpoint_sha256", nullable=True)
    _timestamp(item["anchored_at"], "anchored_at")
    if item["signature_algorithm"] != SIGNATURE_ALGORITHM:
        raise AnchorProtocolError("unsupported receipt signature algorithm")
    expected = {
        "protocol": checkpoint["protocol"],
        "tenant_id": checkpoint["tenant_id"],
        "stream_id": checkpoint["stream_id"],
        "sequence": checkpoint["sequence"],
        "previous_checkpoint_sha256": checkpoint["previous_checkpoint_sha256"],
        "checkpoint_sha256": checkpoint_digest(checkpoint),
        "local_head_sha256": checkpoint["local_head_sha256"],
        "event_count": checkpoint["event_count"],
    }
    for field, expected_value in expected.items():
        if item[field] != expected_value:
            raise AnchorProtocolError(f"receipt binding mismatch: {field}")
    return item


def receipt_digest(receipt_without_signature: Mapping[str, Any]) -> str:
    """Return the domain-separated SHA-256 digest of a schema-valid unsigned receipt."""
    item = _exact_fields(receipt_without_signature, _REQUIRED_RECEIPT_FIELDS, "receipt")
    if item["protocol"] != PROTOCOL:
        raise AnchorProtocolError("unsupported receipt protocol")
    for field in ("tenant_id", "stream_id", "receipt_id", "anchor_key_id"):
        _identifier(item[field], field)
    _positive_integer(item["sequence"], "sequence")
    _positive_integer(item["event_count"], "event_count")
    _digest(item["checkpoint_sha256"], "checkpoint_sha256")
    _digest(item["local_head_sha256"], "local_head_sha256")
    _digest(item["previous_checkpoint_sha256"], "previous_checkpoint_sha256", nullable=True)
    _timestamp(item["anchored_at"], "anchored_at")
    if item["signature_algorithm"] != SIGNATURE_ALGORITHM:
        raise AnchorProtocolError("unsupported receipt signature algorithm")
    if (item["sequence"] == 1) != (item["previous_checkpoint_sha256"] is None):
        raise AnchorProtocolError("receipt predecessor does not match sequence")
    return sha256(RECEIPT_DOMAIN + canonical_json(item)).hexdigest()


def sign_checkpoint(envelope: Mapping[str, Any], private_key: bytes) -> bytes:
    """Sign the raw 32-byte checkpoint digest using an Ed25519 private key seed."""
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        key = Ed25519PrivateKey.from_private_bytes(private_key)
        return key.sign(bytes.fromhex(checkpoint_digest(envelope)))
    except ImportError as exc:
        raise RuntimeError("Ed25519 support requires the 'cryptography' package") from exc
    except AnchorProtocolError:
        raise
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
    except AnchorProtocolError:
        raise
    except (InvalidSignature, TypeError, ValueError) as exc:
        raise AnchorSignatureError("checkpoint signature verification failed") from exc


def sign_receipt(receipt: Mapping[str, Any], private_key: bytes) -> bytes:
    """Sign the raw 32-byte receipt digest using an Ed25519 private key seed."""
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        key = Ed25519PrivateKey.from_private_bytes(private_key)
        return key.sign(bytes.fromhex(receipt_digest(receipt)))
    except ImportError as exc:
        raise RuntimeError("Ed25519 support requires the 'cryptography' package") from exc
    except AnchorProtocolError:
        raise
    except (TypeError, ValueError) as exc:
        raise AnchorProtocolError("invalid Ed25519 private key or receipt") from exc


def verify_receipt_signature(
    receipt: Mapping[str, Any], envelope: Mapping[str, Any],
    signature: bytes, public_key: bytes,
) -> bool:
    """Verify receipt signature and its complete binding to the submitted envelope."""
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        item = validate_anchor_receipt(receipt, envelope)
        key = Ed25519PublicKey.from_public_bytes(public_key)
        key.verify(signature, bytes.fromhex(receipt_digest(item)))
        return True
    except ImportError as exc:
        raise RuntimeError("Ed25519 support requires the 'cryptography' package") from exc
    except AnchorProtocolError:
        raise
    except (InvalidSignature, TypeError, ValueError) as exc:
        raise AnchorSignatureError("receipt signature verification failed") from exc


__all__ = [
    "PROTOCOL", "SIGNATURE_ALGORITHM", "AnchorProtocolError",
    "AnchorSignatureError", "strict_json_loads", "canonical_json",
    "validate_checkpoint_envelope", "checkpoint_digest",
    "validate_anchor_receipt", "receipt_digest", "sign_checkpoint",
    "verify_checkpoint_signature", "sign_receipt", "verify_receipt_signature",
]
