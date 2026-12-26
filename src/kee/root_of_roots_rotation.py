"""Dual-threshold Root-of-Roots rotation verification for M052 F7E-B."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from hashlib import sha256
from typing import Mapping, Sequence

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from kee.anchor_protocol import canonical_json

ROOT_OF_ROOTS_ROTATION_PROTOCOL = "kee.trust.root_of_roots.rotation.v1"
_ROOT_DOMAIN = b"KEE:TRUST:ROOT_OF_ROOTS:V1\0"
_TRANSITION_DOMAIN = b"KEE:TRUST:ROOT_OF_ROOTS:TRANSITION:V1\0"
_SIGNATURE_DOMAIN = b"KEE:TRUST:ROOT_OF_ROOTS:SIGNATURE:V1\0"
_FIELDS = frozenset({
    "protocol", "root_id", "sequence", "previous_transition_sha256",
    "issued_at", "expires_at", "old_root_sha256", "new_root_threshold",
    "new_signers",
})
_SIGNER_FIELDS = frozenset({"root_signer_id", "public_key"})
_SIGNATURE_FIELDS = frozenset({"role", "root_signer_id", "signature"})


class RootOfRootsRotationError(ValueError):
    """Invalid, unauthorized, stale, or conflicting Root-of-Roots transition."""


def _identifier(value: object, field: str) -> str:
    if (not isinstance(value, str) or not value.strip() or len(value) > 256
            or any(ord(c) < 32 or ord(c) == 127 for c in value)):
        raise RootOfRootsRotationError(f"{field} must be a valid identifier")
    try:
        value.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        raise RootOfRootsRotationError(f"{field} contains invalid Unicode") from exc
    return value


def _timestamp(value: object, field: str) -> datetime:
    if not isinstance(value, str) or not value.endswith("Z"):
        raise RootOfRootsRotationError(f"{field} must be an ISO-8601 UTC timestamp")
    try:
        parsed = datetime.fromisoformat(value[:-1] + "+00:00")
    except ValueError as exc:
        raise RootOfRootsRotationError(f"{field} must be a valid ISO-8601 timestamp") from exc
    if parsed.tzinfo is None or parsed.utcoffset() != timezone.utc.utcoffset(parsed):
        raise RootOfRootsRotationError(f"{field} must be UTC")
    return parsed


def _digest(value: object, field: str, *, nullable: bool = False) -> str | None:
    if nullable and value is None:
        return None
    if (not isinstance(value, str) or len(value) != 64
            or any(c not in "0123456789abcdef" for c in value)):
        raise RootOfRootsRotationError(f"{field} must be lowercase SHA-256 hex")
    return value


def _positive(value: object, field: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise RootOfRootsRotationError(f"{field} must be an integer >= 1")
    return value


def root_of_roots_keyset_digest(keys: Mapping[str, bytes]) -> str:
    if not isinstance(keys, Mapping) or not keys:
        raise RootOfRootsRotationError("Root-of-Roots key set must be non-empty")
    records = []
    materials: set[bytes] = set()
    for signer_id, public_key in keys.items():
        signer_id = _identifier(signer_id, "root_signer_id")
        if not isinstance(public_key, bytes) or len(public_key) != 32:
            raise RootOfRootsRotationError("Root-of-Roots Ed25519 public keys must be 32 bytes")
        if public_key in materials:
            raise RootOfRootsRotationError("Root-of-Roots public key material must be unique")
        materials.add(public_key)
        records.append({"root_signer_id": signer_id, "public_key": public_key.hex()})
    records.sort(key=lambda item: item["root_signer_id"])
    if len({item["root_signer_id"] for item in records}) != len(records):
        raise RootOfRootsRotationError("duplicate Root-of-Roots signer identity")
    return sha256(_ROOT_DOMAIN + canonical_json(records)).hexdigest()


def _validate_transition(transition: Mapping[str, object]) -> dict[str, object]:
    if not isinstance(transition, Mapping) or set(transition) != _FIELDS:
        raise RootOfRootsRotationError("Root-of-Roots transition has an invalid exact schema")
    value = dict(transition)
    if value["protocol"] != ROOT_OF_ROOTS_ROTATION_PROTOCOL:
        raise RootOfRootsRotationError("unsupported Root-of-Roots rotation protocol")
    _identifier(value["root_id"], "root_id")
    _positive(value["sequence"], "sequence")
    _digest(value["previous_transition_sha256"], "previous_transition_sha256", nullable=True)
    issued = _timestamp(value["issued_at"], "issued_at")
    expires = _timestamp(value["expires_at"], "expires_at")
    if expires <= issued:
        raise RootOfRootsRotationError("expires_at must be later than issued_at")
    _digest(value["old_root_sha256"], "old_root_sha256")
    threshold = _positive(value["new_root_threshold"], "new_root_threshold")
    signers = value["new_signers"]
    if not isinstance(signers, list) or not signers:
        raise RootOfRootsRotationError("new_signers must be a non-empty list")
    identities: set[str] = set()
    materials: set[bytes] = set()
    ordered: list[str] = []
    for record in signers:
        if not isinstance(record, Mapping) or set(record) != _SIGNER_FIELDS:
            raise RootOfRootsRotationError("new Root-of-Roots signer has an invalid exact schema")
        signer_id = _identifier(record["root_signer_id"], "root_signer_id")
        raw = record["public_key"]
        if not isinstance(raw, str) or len(raw) != 64 or any(c not in "0123456789abcdef" for c in raw):
            raise RootOfRootsRotationError("new Root-of-Roots public_key must be lowercase 32-byte hex")
        material = bytes.fromhex(raw)
        if signer_id in identities:
            raise RootOfRootsRotationError("duplicate new Root-of-Roots signer identity")
        if material in materials:
            raise RootOfRootsRotationError("duplicate new Root-of-Roots key material")
        identities.add(signer_id)
        materials.add(material)
        ordered.append(signer_id)
    if ordered != sorted(ordered):
        raise RootOfRootsRotationError("new Root-of-Roots signers must be sorted by identity")
    if threshold > len(signers):
        raise RootOfRootsRotationError("new Root-of-Roots threshold exceeds signer set")
    return value


def root_of_roots_transition_digest(transition: Mapping[str, object]) -> str:
    value = _validate_transition(transition)
    return sha256(_TRANSITION_DOMAIN + canonical_json(value)).hexdigest()


def root_of_roots_signing_digest(transition: Mapping[str, object]) -> bytes:
    value = _validate_transition(transition)
    return sha256(_SIGNATURE_DOMAIN + canonical_json(value)).digest()


@dataclass(frozen=True, slots=True)
class VerifiedRootOfRootsTransition:
    root_id: str
    sequence: int
    transition_sha256: str
    old_root_sha256: str
    new_root_sha256: str
    new_root_threshold: int
    new_signer_keys: tuple[tuple[str, bytes], ...]
    old_signer_ids: tuple[str, ...]
    new_signer_ids: tuple[str, ...]
    issued_at: str
    expires_at: str


def verify_root_of_roots_transition(
    transition: Mapping[str, object],
    signatures: Sequence[Mapping[str, object]],
    *,
    expected_root_id: str,
    current_signer_keys: Mapping[str, bytes],
    current_root_threshold: int,
    previous_sequence: int = 0,
    previous_transition_sha256: str | None = None,
    verification_time: str,
    minimum_threshold: int = 1,
) -> VerifiedRootOfRootsTransition:
    value = _validate_transition(transition)
    if value["root_id"] != _identifier(expected_root_id, "expected_root_id"):
        raise RootOfRootsRotationError("unexpected Root-of-Roots identity")
    now = _timestamp(verification_time, "verification_time")
    if now < _timestamp(value["issued_at"], "issued_at"):
        raise RootOfRootsRotationError("Root-of-Roots transition is not yet valid")
    if now >= _timestamp(value["expires_at"], "expires_at"):
        raise RootOfRootsRotationError("Root-of-Roots transition has expired")
    if (isinstance(previous_sequence, bool) or not isinstance(previous_sequence, int)
            or previous_sequence < 0):
        raise RootOfRootsRotationError("previous_sequence must be an integer >= 0")
    previous = _digest(previous_transition_sha256, "previous_transition_sha256", nullable=True)
    if previous_sequence == 0:
        if previous is not None or value["sequence"] != 1 or value["previous_transition_sha256"] is not None:
            raise RootOfRootsRotationError("initial Root-of-Roots transition must be sequence 1")
    elif previous is None or value["sequence"] != previous_sequence + 1 or value["previous_transition_sha256"] != previous:
        raise RootOfRootsRotationError("Root-of-Roots transition rollback, gap, or predecessor mismatch")

    if (isinstance(current_root_threshold, bool) or not isinstance(current_root_threshold, int)
            or current_root_threshold < 1 or current_root_threshold > len(current_signer_keys)):
        raise RootOfRootsRotationError("invalid current Root-of-Roots threshold")
    if (isinstance(minimum_threshold, bool) or not isinstance(minimum_threshold, int)
            or minimum_threshold < 1):
        raise RootOfRootsRotationError("minimum_threshold must be an integer >= 1")
    current_digest = root_of_roots_keyset_digest(current_signer_keys)
    if value["old_root_sha256"] != current_digest:
        raise RootOfRootsRotationError("old Root-of-Roots digest mismatch")
    new_keys = {item["root_signer_id"]: bytes.fromhex(item["public_key"]) for item in value["new_signers"]}
    if set(new_keys.values()) & set(current_signer_keys.values()):
        raise RootOfRootsRotationError("new Root-of-Roots must not reuse current key material")
    if value["new_root_threshold"] < minimum_threshold:
        raise RootOfRootsRotationError("new Root-of-Roots threshold is below verifier minimum")
    if not isinstance(signatures, Sequence) or isinstance(signatures, (str, bytes)):
        raise RootOfRootsRotationError("signatures must be a sequence")

    message = root_of_roots_signing_digest(value)
    old_accepted: set[str] = set()
    new_accepted: set[str] = set()
    for record in signatures:
        if not isinstance(record, Mapping) or set(record) != _SIGNATURE_FIELDS:
            raise RootOfRootsRotationError("Root-of-Roots signature has an invalid exact schema")
        role = record["role"]
        if role not in ("old", "new"):
            raise RootOfRootsRotationError("signature role must be old or new")
        signer_id = _identifier(record["root_signer_id"], "root_signer_id")
        signature = record["signature"]
        if not isinstance(signature, str) or len(signature) != 128 or any(c not in "0123456789abcdef" for c in signature):
            raise RootOfRootsRotationError("signature must be 64-byte lowercase hex")
        accepted = old_accepted if role == "old" else new_accepted
        if signer_id in accepted:
            raise RootOfRootsRotationError("duplicate signer signature")
        public_key = current_signer_keys.get(signer_id) if role == "old" else new_keys.get(signer_id)
        if public_key is None:
            raise RootOfRootsRotationError("signer is not a member of the claimed Root-of-Roots")
        try:
            Ed25519PublicKey.from_public_bytes(public_key).verify(bytes.fromhex(signature), message)
        except (InvalidSignature, ValueError) as exc:
            raise RootOfRootsRotationError("Root-of-Roots transition signature verification failed") from exc
        accepted.add(signer_id)

    if len(old_accepted) < current_root_threshold:
        raise RootOfRootsRotationError("insufficient old Root-of-Roots approval signatures")
    if len(new_accepted) < value["new_root_threshold"]:
        raise RootOfRootsRotationError("insufficient new Root-of-Roots acceptance signatures")
    return VerifiedRootOfRootsTransition(
        root_id=value["root_id"], sequence=value["sequence"],
        transition_sha256=root_of_roots_transition_digest(value),
        old_root_sha256=current_digest,
        new_root_sha256=root_of_roots_keyset_digest(new_keys),
        new_root_threshold=value["new_root_threshold"],
        new_signer_keys=tuple(sorted(new_keys.items())),
        old_signer_ids=tuple(sorted(old_accepted)),
        new_signer_ids=tuple(sorted(new_accepted)),
        issued_at=value["issued_at"], expires_at=value["expires_at"],
    )


@dataclass(frozen=True, slots=True)
class VerifiedRootOfRootsChain:
    root_id: str
    generation: int
    root_sha256: str
    root_threshold: int
    signer_keys: tuple[tuple[str, bytes], ...]
    transition_sha256s: tuple[str, ...]
    signer_ids: tuple[str, ...] = ()


def verify_root_of_roots_chain(
    transition_records: Sequence[tuple[Mapping[str, object], Sequence[Mapping[str, object]]]],
    *,
    root_id: str,
    initial_signer_keys: Mapping[str, bytes],
    initial_root_threshold: int,
    initial_generation: int,
    expected_generation: int,
    expected_root_sha256: str,
    verification_time: str,
    minimum_threshold: int = 1,
    transition_verification_times: Sequence[str] | None = None,
) -> VerifiedRootOfRootsChain:
    if not isinstance(transition_records, Sequence) or isinstance(transition_records, (str, bytes)):
        raise RootOfRootsRotationError("transition_records must be a sequence")
    _identifier(root_id, "root_id")
    if (isinstance(initial_generation, bool) or not isinstance(initial_generation, int)
            or initial_generation < 1):
        raise RootOfRootsRotationError("initial_generation must be an integer >= 1")
    if (isinstance(expected_generation, bool) or not isinstance(expected_generation, int)
            or expected_generation < 1):
        raise RootOfRootsRotationError("expected_generation must be an integer >= 1")
    if initial_root_threshold < minimum_threshold or initial_root_threshold > len(initial_signer_keys):
        raise RootOfRootsRotationError("invalid pinned initial Root-of-Roots threshold")
    current_keys = dict(initial_signer_keys)
    current_digest = root_of_roots_keyset_digest(current_keys)
    current_threshold = initial_root_threshold
    previous_sequence = 0
    previous_digest = None
    historical_material = set(current_keys.values())
    digests: list[str] = []
    historical_signer_ids = set(current_keys)
    if transition_verification_times is not None:
        if (not isinstance(transition_verification_times, Sequence)
                or isinstance(transition_verification_times, (str, bytes))
                or len(transition_verification_times) != len(transition_records)):
            raise RootOfRootsRotationError(
                "transition_verification_times must match the transition history length"
            )
        verification_times = tuple(transition_verification_times)
    else:
        verification_times = (verification_time,) * len(transition_records)

    for index, ((transition, signatures), accepted_at) in enumerate(
        zip(transition_records, verification_times), start=1
    ):
        try:
            verified = verify_root_of_roots_transition(
                transition, signatures,
                expected_root_id=root_id,
                current_signer_keys=current_keys,
                current_root_threshold=current_threshold,
                previous_sequence=previous_sequence,
                previous_transition_sha256=previous_digest,
                verification_time=accepted_at,
                minimum_threshold=minimum_threshold,
            )
        except (RootOfRootsRotationError, TypeError, ValueError) as exc:
            raise RootOfRootsRotationError(f"Root-of-Roots transition {index} rejected: {exc}") from exc
        new_keys = dict(verified.new_signer_keys)
        historical_signer_ids.update(verified.old_signer_ids)
        historical_signer_ids.update(verified.new_signer_ids)
        if set(new_keys.values()) & historical_material:
            raise RootOfRootsRotationError("Root-of-Roots rotation reuses historical key material")
        historical_material.update(new_keys.values())
        current_keys = new_keys
        current_digest = verified.new_root_sha256
        current_threshold = verified.new_root_threshold
        previous_sequence = verified.sequence
        previous_digest = verified.transition_sha256
        digests.append(previous_digest)
    generation = initial_generation + len(digests)
    if generation != expected_generation:
        raise RootOfRootsRotationError("Root-of-Roots generation does not match reconstructed chain")
    if current_digest != _digest(expected_root_sha256, "expected_root_sha256"):
        raise RootOfRootsRotationError("Root-of-Roots digest does not match reconstructed chain")
    return VerifiedRootOfRootsChain(
        root_id=root_id, generation=generation, root_sha256=current_digest,
        root_threshold=current_threshold, signer_keys=tuple(sorted(current_keys.items())),
        transition_sha256s=tuple(digests),
        signer_ids=tuple(sorted(historical_signer_ids)),
    )


__all__ = [
    "ROOT_OF_ROOTS_ROTATION_PROTOCOL", "RootOfRootsRotationError",
    "VerifiedRootOfRootsTransition", "VerifiedRootOfRootsChain",
    "root_of_roots_keyset_digest", "root_of_roots_transition_digest",
    "root_of_roots_signing_digest", "verify_root_of_roots_transition",
    "verify_root_of_roots_chain",
]
