"""Threshold-signed, out-of-band trust-policy verification for M052 F7D.

The verifier trusts approver public keys only from separately pinned local
configuration. This module verifies policy snapshots; it does not distribute,
persist, or authenticate updates to the approver root set.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from hashlib import sha256
from typing import Mapping, Sequence

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from kee.anchor_protocol import canonical_json
from kee.transparency_keys import (
    StaticTransparencyLogKeyRegistry,
    TransparencyLogKeyError,
    TransparencyLogKeyRecord,
)

TRUST_POLICY_PROTOCOL = "kee.anchor.transparency.trust_policy.v1"
TRUST_POLICY_DOMAIN = b"KEE:ANCHOR:TRANSPARENCY:TRUST_POLICY:V1\0"
TRUST_POLICY_SIGNATURE_DOMAIN = b"KEE:ANCHOR:TRANSPARENCY:TRUST_POLICY:SIGNATURE:V1\0"
_POLICY_FIELDS = frozenset({
    "protocol", "policy_id", "sequence", "previous_policy_sha256",
    "issued_at", "expires_at", "approver_threshold", "log_keys",
})
_KEY_FIELDS = frozenset({
    "log_id", "key_id", "public_key", "not_before", "not_after", "revoked_at",
})
_SIGNATURE_FIELDS = frozenset({"approver_id", "signature"})


class TransparencyTrustPolicyError(ValueError):
    """Malformed, unauthorized, stale, or conflicting trust policy."""


def _identifier(value: object, field: str) -> str:
    if (not isinstance(value, str) or not value.strip() or len(value) > 256
            or any(ord(c) < 32 or ord(c) == 127 for c in value)):
        raise TransparencyTrustPolicyError(f"{field} must be a valid identifier")
    value.encode("utf-8", errors="strict")
    return value


def _positive(value: object, field: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise TransparencyTrustPolicyError(f"{field} must be an integer >= 1")
    return value


def _timestamp(value: object, field: str) -> datetime:
    if not isinstance(value, str) or not value.endswith("Z"):
        raise TransparencyTrustPolicyError(f"{field} must be an ISO-8601 UTC timestamp")
    try:
        parsed = datetime.fromisoformat(value[:-1] + "+00:00")
    except ValueError as exc:
        raise TransparencyTrustPolicyError(f"{field} must be a valid ISO-8601 timestamp") from exc
    if parsed.tzinfo is None or parsed.utcoffset() != timezone.utc.utcoffset(parsed):
        raise TransparencyTrustPolicyError(f"{field} must be UTC")
    return parsed


def _digest(value: object, field: str, *, nullable: bool = False) -> str | None:
    if nullable and value is None:
        return None
    if (not isinstance(value, str) or len(value) != 64
            or any(c not in "0123456789abcdef" for c in value)):
        raise TransparencyTrustPolicyError(f"{field} must be lowercase SHA-256 hex")
    return value


def trust_policy_digest(policy: Mapping[str, object]) -> str:
    """Return the domain-separated digest of a validated policy envelope."""
    _validate_envelope(policy)
    return sha256(TRUST_POLICY_DOMAIN + canonical_json(dict(policy))).hexdigest()


def trust_policy_signing_digest(policy: Mapping[str, object]) -> bytes:
    """Return the exact 32-byte digest approvers sign with Ed25519."""
    _validate_envelope(policy)
    return sha256(
        TRUST_POLICY_SIGNATURE_DOMAIN + canonical_json(dict(policy))
    ).digest()


def _validate_envelope(policy: Mapping[str, object]) -> dict[str, object]:
    if not isinstance(policy, Mapping) or set(policy) != _POLICY_FIELDS:
        raise TransparencyTrustPolicyError("trust policy has an invalid exact schema")
    value = dict(policy)
    if value["protocol"] != TRUST_POLICY_PROTOCOL:
        raise TransparencyTrustPolicyError("unsupported trust policy protocol")
    _identifier(value["policy_id"], "policy_id")
    _positive(value["sequence"], "sequence")
    _digest(value["previous_policy_sha256"], "previous_policy_sha256", nullable=True)
    issued = _timestamp(value["issued_at"], "issued_at")
    expires = _timestamp(value["expires_at"], "expires_at")
    if expires <= issued:
        raise TransparencyTrustPolicyError("expires_at must be later than issued_at")
    threshold = _positive(value["approver_threshold"], "approver_threshold")
    records = value["log_keys"]
    if not isinstance(records, list) or not records:
        raise TransparencyTrustPolicyError("log_keys must be a non-empty list")
    seen: set[tuple[str, str]] = set()
    normalized = []
    for record in records:
        if not isinstance(record, Mapping) or set(record) != _KEY_FIELDS:
            raise TransparencyTrustPolicyError("log key record has an invalid exact schema")
        item = dict(record)
        log_id = _identifier(item["log_id"], "log_id")
        key_id = _identifier(item["key_id"], "key_id")
        public_key = item["public_key"]
        if (not isinstance(public_key, str) or len(public_key) != 64
                or any(c not in "0123456789abcdef" for c in public_key)):
            raise TransparencyTrustPolicyError("public_key must be 32-byte lowercase hex")
        identity = (log_id, key_id)
        if identity in seen:
            raise TransparencyTrustPolicyError("duplicate log/key identity")
        seen.add(identity)
        _timestamp(item["not_before"], "not_before")
        if item["not_after"] is not None:
            _timestamp(item["not_after"], "not_after")
        if item["revoked_at"] is not None:
            _timestamp(item["revoked_at"], "revoked_at")
        normalized.append(item)
    if threshold > 32:
        raise TransparencyTrustPolicyError("approver_threshold exceeds supported maximum")
    return value


@dataclass(frozen=True, slots=True)
class VerifiedTransparencyTrustPolicy:
    policy_id: str
    sequence: int
    policy_sha256: str
    issued_at: str
    expires_at: str
    approver_ids: tuple[str, ...]
    log_key_registry: StaticTransparencyLogKeyRegistry


def verify_transparency_trust_policy(
    policy: Mapping[str, object], signatures: Sequence[Mapping[str, object]], *,
    expected_policy_id: str,
    pinned_approver_keys: Mapping[str, bytes],
    required_approver_threshold: int = 2,
    previous_sequence: int = 0,
    previous_policy_sha256: str | None = None,
    verification_time: str,
) -> VerifiedTransparencyTrustPolicy:
    """Verify threshold signatures and strict sequential policy-chain binding.

    Pinned approver keys and the previous policy high-water values must come
    from independently protected verifier configuration/state.
    """
    value = _validate_envelope(policy)
    expected_policy_id = _identifier(expected_policy_id, "expected_policy_id")
    if value["policy_id"] != expected_policy_id:
        raise TransparencyTrustPolicyError("unexpected trust policy identity")
    now = _timestamp(verification_time, "verification_time")
    issued = _timestamp(value["issued_at"], "issued_at")
    expires = _timestamp(value["expires_at"], "expires_at")
    if now < issued:
        raise TransparencyTrustPolicyError("trust policy is not yet valid")
    if now >= expires:
        raise TransparencyTrustPolicyError("trust policy has expired")
    if isinstance(previous_sequence, bool) or not isinstance(previous_sequence, int) or previous_sequence < 0:
        raise TransparencyTrustPolicyError("previous_sequence must be an integer >= 0")
    previous_digest = _digest(
        previous_policy_sha256, "previous_policy_sha256", nullable=True
    )
    if previous_sequence == 0:
        if previous_digest is not None or value["sequence"] != 1 or value["previous_policy_sha256"] is not None:
            raise TransparencyTrustPolicyError("initial policy must be sequence 1 with no predecessor")
    else:
        if previous_digest is None:
            raise TransparencyTrustPolicyError("previous policy digest is required")
        if value["sequence"] != previous_sequence + 1:
            raise TransparencyTrustPolicyError("trust policy sequence rollback or gap detected")
        if value["previous_policy_sha256"] != previous_digest:
            raise TransparencyTrustPolicyError("trust policy predecessor digest mismatch")

    if not isinstance(pinned_approver_keys, Mapping) or not pinned_approver_keys:
        raise TransparencyTrustPolicyError("pinned approver keys are required")
    normalized_keys: dict[str, bytes] = {}
    seen_material: set[bytes] = set()
    for approver_id, public_key in pinned_approver_keys.items():
        approver_id = _identifier(approver_id, "approver_id")
        if not isinstance(public_key, bytes) or len(public_key) != 32:
            raise TransparencyTrustPolicyError("pinned approver keys must be 32-byte Ed25519 keys")
        if public_key in seen_material:
            raise TransparencyTrustPolicyError("approver public key material must be unique")
        normalized_keys[approver_id] = public_key
        seen_material.add(public_key)
    if (isinstance(required_approver_threshold, bool)
            or not isinstance(required_approver_threshold, int)
            or required_approver_threshold < 1):
        raise TransparencyTrustPolicyError(
            "required_approver_threshold must be an integer >= 1"
        )
    threshold = max(value["approver_threshold"], required_approver_threshold)
    if threshold > len(normalized_keys):
        raise TransparencyTrustPolicyError("approver threshold exceeds pinned approver set")
    if not isinstance(signatures, Sequence) or isinstance(signatures, (str, bytes)):
        raise TransparencyTrustPolicyError("signatures must be a sequence")
    message = trust_policy_signing_digest(value)
    accepted: set[str] = set()
    for signature in signatures:
        if not isinstance(signature, Mapping) or set(signature) != _SIGNATURE_FIELDS:
            raise TransparencyTrustPolicyError("approver signature has an invalid exact schema")
        approver_id = _identifier(signature["approver_id"], "approver_id")
        raw = signature["signature"]
        if (not isinstance(raw, str) or len(raw) != 128
                or any(c not in "0123456789abcdef" for c in raw)):
            raise TransparencyTrustPolicyError("approver signature must be 64-byte lowercase hex")
        if approver_id in accepted:
            raise TransparencyTrustPolicyError("duplicate approver signature")
        public_key = normalized_keys.get(approver_id)
        if public_key is None:
            raise TransparencyTrustPolicyError("signature from unknown approver")
        try:
            Ed25519PublicKey.from_public_bytes(public_key).verify(bytes.fromhex(raw), message)
        except (InvalidSignature, ValueError) as exc:
            raise TransparencyTrustPolicyError("approver signature verification failed") from exc
        accepted.add(approver_id)
    if len(accepted) < threshold:
        raise TransparencyTrustPolicyError("insufficient distinct approver signatures")

    try:
        registry = StaticTransparencyLogKeyRegistry(tuple(
            TransparencyLogKeyRecord(
                log_id=item["log_id"], key_id=item["key_id"],
                public_key=bytes.fromhex(item["public_key"]),
                not_before=item["not_before"], not_after=item["not_after"],
                revoked_at=item["revoked_at"],
            )
            for item in value["log_keys"]
        ))
    except (TransparencyLogKeyError, ValueError) as exc:
        raise TransparencyTrustPolicyError(f"invalid log key policy: {exc}") from exc

    return VerifiedTransparencyTrustPolicy(
        policy_id=value["policy_id"], sequence=value["sequence"],
        policy_sha256=trust_policy_digest(value), issued_at=value["issued_at"],
        expires_at=value["expires_at"], approver_ids=tuple(sorted(accepted)),
        log_key_registry=registry,
    )


__all__ = [
    "TRUST_POLICY_PROTOCOL", "TransparencyTrustPolicyError",
    "VerifiedTransparencyTrustPolicy", "trust_policy_digest",
    "trust_policy_signing_digest", "verify_transparency_trust_policy",
]
