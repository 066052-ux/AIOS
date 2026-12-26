"""Dual-threshold, out-of-band approver-root rotation for M052 F7D."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from hashlib import sha256
from typing import Mapping, Sequence

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from kee.anchor_protocol import canonical_json

APPROVER_ROOT_ROTATION_PROTOCOL = "kee.anchor.transparency.approver_root_rotation.v1"
_ROOT_DOMAIN = b"KEE:ANCHOR:TRANSPARENCY:APPROVER_ROOT:V1\0"
_TRANSITION_DOMAIN = b"KEE:ANCHOR:TRANSPARENCY:APPROVER_ROOT:TRANSITION:V1\0"
_SIGNATURE_DOMAIN = b"KEE:ANCHOR:TRANSPARENCY:APPROVER_ROOT:SIGNATURE:V1\0"
_FIELDS = frozenset({
    "protocol", "policy_id", "sequence", "previous_transition_sha256",
    "issued_at", "expires_at", "old_root_sha256", "new_root_threshold",
    "new_approvers",
})
_APPROVER_FIELDS = frozenset({"approver_id", "public_key"})
_SIGNATURE_FIELDS = frozenset({"role", "approver_id", "signature"})


class ApproverRootRotationError(ValueError):
    """Invalid, unauthorized, stale, or conflicting approver-root transition."""


def _identifier(value: object, field: str) -> str:
    if (not isinstance(value, str) or not value.strip() or len(value) > 256
            or any(ord(c) < 32 or ord(c) == 127 for c in value)):
        raise ApproverRootRotationError(f"{field} must be a valid identifier")
    value.encode("utf-8", errors="strict")
    return value


def _timestamp(value: object, field: str) -> datetime:
    if not isinstance(value, str) or not value.endswith("Z"):
        raise ApproverRootRotationError(f"{field} must be an ISO-8601 UTC timestamp")
    try:
        parsed = datetime.fromisoformat(value[:-1] + "+00:00")
    except ValueError as exc:
        raise ApproverRootRotationError(f"{field} must be a valid ISO-8601 timestamp") from exc
    if parsed.tzinfo is None or parsed.utcoffset() != timezone.utc.utcoffset(parsed):
        raise ApproverRootRotationError(f"{field} must be UTC")
    return parsed


def _positive(value: object, field: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise ApproverRootRotationError(f"{field} must be an integer >= 1")
    return value


def _digest(value: object, field: str, *, nullable: bool = False) -> str | None:
    if nullable and value is None:
        return None
    if (not isinstance(value, str) or len(value) != 64
            or any(c not in "0123456789abcdef" for c in value)):
        raise ApproverRootRotationError(f"{field} must be lowercase SHA-256 hex")
    return value


def approver_root_digest(approver_keys: Mapping[str, bytes]) -> str:
    """Hash a canonical, identity-bound snapshot of pinned approver keys."""
    if not isinstance(approver_keys, Mapping) or not approver_keys:
        raise ApproverRootRotationError("approver root must be a non-empty mapping")
    records = []
    seen: set[bytes] = set()
    for approver_id, public_key in approver_keys.items():
        approver_id = _identifier(approver_id, "approver_id")
        if not isinstance(public_key, bytes) or len(public_key) != 32:
            raise ApproverRootRotationError("approver public keys must be 32-byte Ed25519 keys")
        if public_key in seen:
            raise ApproverRootRotationError("approver public key material must be unique")
        seen.add(public_key)
        records.append({"approver_id": approver_id, "public_key": public_key.hex()})
    records.sort(key=lambda item: item["approver_id"])
    return sha256(_ROOT_DOMAIN + canonical_json(records)).hexdigest()


def approver_root_transition_digest(transition: Mapping[str, object]) -> str:
    _validate_transition(transition)
    return sha256(_TRANSITION_DOMAIN + canonical_json(dict(transition))).hexdigest()


def approver_root_signing_digest(transition: Mapping[str, object]) -> bytes:
    _validate_transition(transition)
    return sha256(_SIGNATURE_DOMAIN + canonical_json(dict(transition))).digest()


def _validate_transition(transition: Mapping[str, object]) -> dict[str, object]:
    if not isinstance(transition, Mapping) or set(transition) != _FIELDS:
        raise ApproverRootRotationError("root transition has an invalid exact schema")
    value = dict(transition)
    if value["protocol"] != APPROVER_ROOT_ROTATION_PROTOCOL:
        raise ApproverRootRotationError("unsupported root rotation protocol")
    _identifier(value["policy_id"], "policy_id")
    _positive(value["sequence"], "sequence")
    _digest(value["previous_transition_sha256"], "previous_transition_sha256", nullable=True)
    issued = _timestamp(value["issued_at"], "issued_at")
    expires = _timestamp(value["expires_at"], "expires_at")
    if expires <= issued:
        raise ApproverRootRotationError("expires_at must be later than issued_at")
    _digest(value["old_root_sha256"], "old_root_sha256")
    threshold = _positive(value["new_root_threshold"], "new_root_threshold")
    records = value["new_approvers"]
    if not isinstance(records, list) or not records:
        raise ApproverRootRotationError("new_approvers must be a non-empty list")
    ids: set[str] = set()
    materials: set[bytes] = set()
    ordered_ids: list[str] = []
    for record in records:
        if not isinstance(record, Mapping) or set(record) != _APPROVER_FIELDS:
            raise ApproverRootRotationError("new approver record has an invalid exact schema")
        approver_id = _identifier(record["approver_id"], "approver_id")
        raw = record["public_key"]
        if (not isinstance(raw, str) or len(raw) != 64
                or any(c not in "0123456789abcdef" for c in raw)):
            raise ApproverRootRotationError("new public_key must be 32-byte lowercase hex")
        material = bytes.fromhex(raw)
        if approver_id in ids:
            raise ApproverRootRotationError("duplicate new approver identity")
        if material in materials:
            raise ApproverRootRotationError("duplicate new approver key material")
        ids.add(approver_id)
        materials.add(material)
        ordered_ids.append(approver_id)
    if ordered_ids != sorted(ordered_ids):
        raise ApproverRootRotationError("new approver records must be sorted by identity")
    if threshold > len(records):
        raise ApproverRootRotationError("new root threshold exceeds new approver set")
    return value


@dataclass(frozen=True, slots=True)
class VerifiedApproverRootTransition:
    policy_id: str
    sequence: int
    transition_sha256: str
    old_root_sha256: str
    new_root_sha256: str
    new_root_threshold: int
    new_approver_keys: tuple[tuple[str, bytes], ...]
    old_approver_ids: tuple[str, ...]
    new_approver_ids: tuple[str, ...]
    issued_at: str
    expires_at: str


def verify_approver_root_transition(
    transition: Mapping[str, object],
    signatures: Sequence[Mapping[str, object]], *,
    expected_policy_id: str,
    current_approver_keys: Mapping[str, bytes],
    current_root_threshold: int,
    previous_sequence: int = 0,
    previous_transition_sha256: str | None = None,
    verification_time: str,
) -> VerifiedApproverRootTransition:
    """Require both current-root approval and new-root acceptance signatures.

    The current root and its threshold must be pinned out of band. The caller
    must persist the returned transition high-water independently.
    """
    value = _validate_transition(transition)
    expected_policy_id = _identifier(expected_policy_id, "expected_policy_id")
    if value["policy_id"] != expected_policy_id:
        raise ApproverRootRotationError("unexpected policy identity")
    now = _timestamp(verification_time, "verification_time")
    issued = _timestamp(value["issued_at"], "issued_at")
    expires = _timestamp(value["expires_at"], "expires_at")
    if now < issued:
        raise ApproverRootRotationError("root transition is not yet valid")
    if now >= expires:
        raise ApproverRootRotationError("root transition has expired")
    if isinstance(previous_sequence, bool) or not isinstance(previous_sequence, int) or previous_sequence < 0:
        raise ApproverRootRotationError("previous_sequence must be an integer >= 0")
    previous = _digest(
        previous_transition_sha256, "previous_transition_sha256", nullable=True
    )
    if previous_sequence == 0:
        if previous is not None or value["sequence"] != 1 or value["previous_transition_sha256"] is not None:
            raise ApproverRootRotationError("initial root transition must be sequence 1")
    else:
        if previous is None:
            raise ApproverRootRotationError("previous transition digest is required")
        if value["sequence"] != previous_sequence + 1:
            raise ApproverRootRotationError("root transition rollback or sequence gap detected")
        if value["previous_transition_sha256"] != previous:
            raise ApproverRootRotationError("root transition predecessor digest mismatch")

    if (isinstance(current_root_threshold, bool)
            or not isinstance(current_root_threshold, int)
            or current_root_threshold < 1):
        raise ApproverRootRotationError("current_root_threshold must be an integer >= 1")
    current_digest = approver_root_digest(current_approver_keys)
    if value["old_root_sha256"] != current_digest:
        raise ApproverRootRotationError("old root digest does not match pinned current root")
    if current_root_threshold > len(current_approver_keys):
        raise ApproverRootRotationError("current root threshold exceeds pinned approver set")

    new_keys = {
        record["approver_id"]: bytes.fromhex(record["public_key"])
        for record in value["new_approvers"]
    }
    if set(new_keys.values()) & set(current_approver_keys.values()):
        raise ApproverRootRotationError(
            "new root must use key material distinct from the current root"
        )
    if not isinstance(signatures, Sequence) or isinstance(signatures, (str, bytes)):
        raise ApproverRootRotationError("signatures must be a sequence")
    message = approver_root_signing_digest(value)
    accepted_old: set[str] = set()
    accepted_new: set[str] = set()
    for item in signatures:
        if not isinstance(item, Mapping) or set(item) != _SIGNATURE_FIELDS:
            raise ApproverRootRotationError("root signature has an invalid exact schema")
        role = item["role"]
        if role not in ("old", "new"):
            raise ApproverRootRotationError("signature role must be old or new")
        approver_id = _identifier(item["approver_id"], "approver_id")
        raw = item["signature"]
        if (not isinstance(raw, str) or len(raw) != 128
                or any(c not in "0123456789abcdef" for c in raw)):
            raise ApproverRootRotationError("signature must be 64-byte lowercase hex")
        accepted = accepted_old if role == "old" else accepted_new
        if approver_id in accepted:
            raise ApproverRootRotationError("duplicate signature from same root identity")
        public_key = (
            current_approver_keys.get(approver_id) if role == "old"
            else new_keys.get(approver_id)
        )
        if public_key is None:
            raise ApproverRootRotationError("signature identity is not a member of claimed root")
        try:
            Ed25519PublicKey.from_public_bytes(public_key).verify(
                bytes.fromhex(raw), message
            )
        except (InvalidSignature, ValueError) as exc:
            raise ApproverRootRotationError("root transition signature verification failed") from exc
        accepted.add(approver_id)

    if len(accepted_old) < current_root_threshold:
        raise ApproverRootRotationError("insufficient old-root approval signatures")
    if len(accepted_new) < value["new_root_threshold"]:
        raise ApproverRootRotationError("insufficient new-root acceptance signatures")

    new_digest = approver_root_digest(new_keys)
    return VerifiedApproverRootTransition(
        policy_id=value["policy_id"], sequence=value["sequence"],
        transition_sha256=approver_root_transition_digest(value),
        old_root_sha256=current_digest, new_root_sha256=new_digest,
        new_root_threshold=value["new_root_threshold"],
        new_approver_keys=tuple(sorted(new_keys.items())),
        old_approver_ids=tuple(sorted(accepted_old)),
        new_approver_ids=tuple(sorted(accepted_new)),
        issued_at=value["issued_at"], expires_at=value["expires_at"],
    )


__all__ = [
    "APPROVER_ROOT_ROTATION_PROTOCOL", "ApproverRootRotationError",
    "VerifiedApproverRootTransition", "approver_root_digest",
    "approver_root_transition_digest", "approver_root_signing_digest",
    "verify_approver_root_transition",
]
