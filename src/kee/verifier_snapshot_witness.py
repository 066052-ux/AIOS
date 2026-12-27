"""Signed witness attestations for independently verified KEE state snapshots.

This module defines offline evidence primitives only. It does not establish
operator independence, freshness, durable witness storage, or network quorum.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from hashlib import sha256
from typing import Mapping, Protocol, Sequence
from types import MappingProxyType

from kee.anchor_protocol import canonical_json, strict_json_loads

ATTESTATION_PROTOCOL = "kee.m052.f7e.c.snapshot-witness-attestation.v2"
ATTESTATION_DOMAIN = b"KEE:M052:F7E:C:SNAPSHOT:WITNESS:ATTESTATION:V2\0"
QUORUM_PROTOCOL = "kee.m052.f7e.c.snapshot-witness-quorum.v3"
QUORUM_DOMAIN = b"KEE:M052:F7E:C:SNAPSHOT:WITNESS:QUORUM:V3\0"


class SnapshotWitnessError(ValueError):
    """Malformed or unverifiable snapshot witness evidence."""


class SnapshotWitnessConflict(SnapshotWitnessError):
    """Witnesses attest conflicting snapshot state."""


class SnapshotWitnessSigner(Protocol):
    @property
    def key_id(self) -> str: ...
    def sign_digest(self, digest: bytes) -> bytes: ...


@dataclass(frozen=True, slots=True)
class SnapshotWitnessPolicy:
    policy_id: str
    threshold: int
    trusted_keys: Mapping[str, Mapping[str, bytes]]
    revoked_keys: Mapping[str, Mapping[str, str]] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not isinstance(self.policy_id, str) or not self.policy_id.strip():
            raise ValueError("policy_id is required")
        if not isinstance(self.trusted_keys, Mapping) or not self.trusted_keys:
            raise ValueError("trusted_keys must not be empty")
        if isinstance(self.threshold, bool) or not isinstance(self.threshold, int):
            raise ValueError("threshold must be an integer")
        if not 1 <= self.threshold <= len(self.trusted_keys):
            raise ValueError("threshold is outside witness count")
        seen: set[bytes] = set()
        for witness_id, versions in self.trusted_keys.items():
            if not isinstance(witness_id, str) or not witness_id.strip():
                raise ValueError("witness identity is invalid")
            if not isinstance(versions, Mapping) or not versions:
                raise ValueError("witness key versions must not be empty")
            for key_id, key in versions.items():
                if not isinstance(key_id, str) or not key_id.strip():
                    raise ValueError("witness key id is invalid")
                if not isinstance(key, bytes) or len(key) != 32:
                    raise ValueError("witness public key must be 32 bytes")
                if key in seen:
                    raise ValueError("one public key cannot represent multiple witnesses")
                seen.add(key)
        if not isinstance(self.revoked_keys, Mapping):
            raise ValueError("revoked_keys must be a mapping")
        for witness_id, revoked_versions in self.revoked_keys.items():
            if witness_id not in self.trusted_keys or not isinstance(revoked_versions, Mapping):
                raise ValueError("revocation references an unknown witness")
            for key_id, revoked_at in revoked_versions.items():
                if key_id not in self.trusted_keys[witness_id]:
                    raise ValueError("revocation references an unknown key version")
                _timestamp(revoked_at, "revoked_at")
        # frozen=True is shallow: copy and freeze both mapping levels so callers
        # cannot mutate trusted keys or revocation cutoffs after validation.
        trusted_copy = {
            witness_id: MappingProxyType(dict(versions))
            for witness_id, versions in self.trusted_keys.items()
        }
        revoked_copy = {
            witness_id: MappingProxyType(dict(versions))
            for witness_id, versions in self.revoked_keys.items()
        }
        object.__setattr__(self, "trusted_keys", MappingProxyType(trusted_copy))
        object.__setattr__(self, "revoked_keys", MappingProxyType(revoked_copy))


def snapshot_witness_policy_digest(policy: SnapshotWitnessPolicy) -> str:
    """Return a content-addressed fingerprint for an immutable witness policy."""
    if not isinstance(policy, SnapshotWitnessPolicy):
        raise SnapshotWitnessError("policy must be a SnapshotWitnessPolicy")
    canonical_policy = {
        "format": "kee.m052.f7e.c.snapshot-witness-policy.v1",
        "policy_id": policy.policy_id,
        "threshold": policy.threshold,
        "trusted_keys": {
            witness_id: {
                key_id: public_key.hex()
                for key_id, public_key in sorted(versions.items())
            }
            for witness_id, versions in sorted(policy.trusted_keys.items())
        },
        "revoked_keys": {
            witness_id: dict(sorted(versions.items()))
            for witness_id, versions in sorted(policy.revoked_keys.items())
        },
    }
    return sha256(
        b"KEE:M052:F7E:C:SNAPSHOT:WITNESS:POLICY:V1\0"
        + canonical_json(canonical_policy)
    ).hexdigest()


def _digest(value: object, field: str, *, nullable: bool = False) -> None:
    if nullable and value is None:
        return
    if (not isinstance(value, str) or len(value) != 64
            or any(char not in "0123456789abcdef" for char in value)):
        raise SnapshotWitnessError(f"{field} must be lowercase SHA-256 hex")


def _identifier(value: object, field: str) -> None:
    if (not isinstance(value, str) or not value.strip() or len(value) > 256
            or any(ord(char) < 32 or ord(char) == 127 for char in value)):
        raise SnapshotWitnessError(f"{field} must be a valid identifier")


def _timestamp(value: object, field: str) -> None:
    if not isinstance(value, str) or not value.endswith("Z"):
        raise SnapshotWitnessError(f"{field} must be UTC with Z suffix")
    try:
        parsed = datetime.fromisoformat(value[:-1] + "+00:00")
    except ValueError as exc:
        raise SnapshotWitnessError(f"{field} is invalid") from exc
    if parsed.utcoffset().total_seconds() != 0:
        raise SnapshotWitnessError(f"{field} must be UTC")


def snapshot_digest(snapshot: bytes) -> str:
    if not isinstance(snapshot, bytes) or not snapshot:
        raise SnapshotWitnessError("snapshot must be non-empty bytes")
    try:
        envelope = strict_json_loads(snapshot)
        if canonical_json(envelope) != snapshot:
            raise ValueError("snapshot is not canonical JSON")
        if not isinstance(envelope, dict) or set(envelope) != {"payload", "snapshot_sha256"}:
            raise ValueError("snapshot envelope fields mismatch")
        payload = envelope["payload"]
        if not isinstance(payload, dict):
            raise ValueError("snapshot payload must be an object")
        expected = sha256(
            b"KEE:M052:F7E:C:VERIFIER_STATE_SNAPSHOT:V1\0" + canonical_json(payload)
        ).hexdigest()
        if envelope["snapshot_sha256"] != expected:
            raise ValueError("snapshot checksum mismatch")
        return expected
    except (TypeError, ValueError) as exc:
        if isinstance(exc, SnapshotWitnessError):
            raise
        raise SnapshotWitnessError(f"invalid snapshot: {exc}") from exc


def verified_heads_digest(verified_heads: Sequence[object]) -> str:
    from kee.unified_verifier_state import VerifierStateHead

    if not isinstance(verified_heads, Sequence) or isinstance(verified_heads, (str, bytes)):
        raise SnapshotWitnessError("verified_heads must be a sequence")
    if any(not isinstance(head, VerifierStateHead) for head in verified_heads):
        raise SnapshotWitnessError("verified_heads contains an invalid head")
    ordered = sorted(verified_heads, key=lambda h: (h.domain, h.subject_id))
    if len({(h.domain, h.subject_id) for h in ordered}) != len(ordered):
        raise SnapshotWitnessError("verified_heads contains duplicate identities")
    return sha256(
        b"KEE:M052:F7E:C:VERIFIED:HEADS:V1\0" + canonical_json([
            {
                "domain": h.domain, "subject_id": h.subject_id, "sequence": h.sequence,
                "object_sha256": h.object_sha256,
                "predecessor_sha256": h.predecessor_sha256, "scope": h.scope,
                "accepted_at": h.accepted_at,
                "verification_profile": h.verification_profile,
            }
            for h in ordered
        ])
    ).hexdigest()


def _snapshot_declared_heads_digest(snapshot: bytes) -> str:
    from kee.unified_verifier_state import VerifierStateHead

    try:
        envelope = strict_json_loads(snapshot)
        payload = envelope["payload"]
        declared = payload["heads"]
        if not isinstance(declared, list):
            raise ValueError("snapshot heads must be a list")
        heads = tuple(VerifierStateHead(**item) for item in declared)
        return verified_heads_digest(heads)
    except (KeyError, TypeError, ValueError) as exc:
        raise SnapshotWitnessError("snapshot declared heads are invalid") from exc


def attestation_digest(statement: Mapping[str, object]) -> bytes:
    required = {
        "protocol", "scope_id", "policy_id", "policy_sha256", "witness_id", "witness_key_id",
        "snapshot_sha256", "verified_heads_sha256", "generation",
        "previous_attestation_sha256", "issued_at",
    }
    if not isinstance(statement, Mapping) or set(statement) != required:
        raise SnapshotWitnessError("attestation statement fields mismatch")
    if statement["protocol"] != ATTESTATION_PROTOCOL:
        raise SnapshotWitnessError("unsupported attestation protocol")
    for field in ("scope_id", "policy_id", "witness_id", "witness_key_id"):
        _identifier(statement[field], field)
    for field in ("policy_sha256", "snapshot_sha256", "verified_heads_sha256"):
        _digest(statement[field], field)
    _digest(statement["previous_attestation_sha256"], "previous_attestation_sha256", nullable=True)
    generation = statement["generation"]
    if isinstance(generation, bool) or not isinstance(generation, int) or generation < 1:
        raise SnapshotWitnessError("generation must be a positive integer")
    if (generation == 1) != (statement["previous_attestation_sha256"] is None):
        raise SnapshotWitnessError("previous attestation does not match generation")
    _timestamp(statement["issued_at"], "issued_at")
    return sha256(ATTESTATION_DOMAIN + canonical_json(dict(statement))).digest()


def create_snapshot_attestation(
    snapshot: bytes, verified_heads: Sequence[object], *,
    scope_id: str, policy_id: str, policy_sha256: str, witness_id: str, signer: SnapshotWitnessSigner,
    generation: int, previous_attestation_sha256: str | None,
    issued_at: str,
) -> dict[str, object]:
    key_id = getattr(signer, "key_id", None)
    if not isinstance(key_id, str):
        raise SnapshotWitnessError("signer must expose a key_id")
    snapshot_hash = snapshot_digest(snapshot)
    heads_hash = verified_heads_digest(verified_heads)
    if _snapshot_declared_heads_digest(snapshot) != heads_hash:
        raise SnapshotWitnessConflict("verified heads do not match snapshot-declared heads")
    statement = {
        "protocol": ATTESTATION_PROTOCOL,
        "scope_id": scope_id,
        "policy_id": policy_id,
        "policy_sha256": policy_sha256,
        "witness_id": witness_id,
        "witness_key_id": key_id,
        "snapshot_sha256": snapshot_hash,
        "verified_heads_sha256": heads_hash,
        "generation": generation,
        "previous_attestation_sha256": previous_attestation_sha256,
        "issued_at": issued_at,
    }
    digest = attestation_digest(statement)
    signature = signer.sign_digest(digest)
    if not isinstance(signature, bytes) or len(signature) != 64:
        raise SnapshotWitnessError("signer must return a 64-byte Ed25519 signature")
    return {"statement": statement, "signature_hex": signature.hex()}


def verify_snapshot_attestation(
    signed: Mapping[str, object], *, policy: SnapshotWitnessPolicy,
    expected_snapshot_sha256: str, expected_verified_heads_sha256: str,
    expected_scope_id: str,
) -> dict[str, object]:
    if not isinstance(signed, Mapping) or set(signed) != {"statement", "signature_hex"}:
        raise SnapshotWitnessError("signed attestation fields mismatch")
    statement = signed["statement"]
    if not isinstance(statement, Mapping):
        raise SnapshotWitnessError("statement must be an object")
    digest = attestation_digest(statement)
    if statement["scope_id"] != expected_scope_id:
        raise SnapshotWitnessConflict("witness attests a different scope")
    if statement["policy_id"] != policy.policy_id:
        raise SnapshotWitnessError("attestation policy mismatch")
    if statement["policy_sha256"] != snapshot_witness_policy_digest(policy):
        raise SnapshotWitnessError("attestation policy fingerprint mismatch")
    if statement["snapshot_sha256"] != expected_snapshot_sha256:
        raise SnapshotWitnessConflict("witness attests a different snapshot")
    if statement["verified_heads_sha256"] != expected_verified_heads_sha256:
        raise SnapshotWitnessConflict("witness attests different verified heads")
    witness_id, key_id = statement["witness_id"], statement["witness_key_id"]
    versions = policy.trusted_keys.get(str(witness_id))
    if versions is None or key_id not in versions:
        raise SnapshotWitnessError("witness identity or key version is not trusted")
    revoked_at = policy.revoked_keys.get(str(witness_id), {}).get(str(key_id))
    if revoked_at is not None:
        issued_at = datetime.fromisoformat(str(statement["issued_at"])[:-1] + "+00:00")
        revoked_time = datetime.fromisoformat(revoked_at[:-1] + "+00:00")
        if issued_at >= revoked_time:
            raise SnapshotWitnessError("witness key was revoked at or before attestation issuance")
    signature_hex = signed["signature_hex"]
    if not isinstance(signature_hex, str) or len(signature_hex) != 128:
        raise SnapshotWitnessError("signature must be canonical 64-byte hex")
    try:
        signature = bytes.fromhex(signature_hex)
        if signature.hex() != signature_hex:
            raise ValueError("non-canonical signature")
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        Ed25519PublicKey.from_public_bytes(versions[key_id]).verify(signature, digest)
    except (InvalidSignature, TypeError, ValueError) as exc:
        raise SnapshotWitnessError("witness signature verification failed") from exc
    return dict(statement)


def verify_snapshot_witness_quorum(
    attestations: Sequence[Mapping[str, object]], *,
    policy: SnapshotWitnessPolicy, expected_snapshot_sha256: str,
    expected_verified_heads_sha256: str, expected_scope_id: str,
) -> dict[str, object]:
    if not isinstance(attestations, Sequence) or isinstance(attestations, (str, bytes)):
        raise SnapshotWitnessError("attestations must be a sequence")
    accepted = []
    identities: set[str] = set()
    public_keys: set[bytes] = set()
    generations: set[int] = set()
    predecessors: set[str | None] = set()
    for signed in attestations:
        statement = verify_snapshot_attestation(
            signed, policy=policy,
            expected_snapshot_sha256=expected_snapshot_sha256,
            expected_verified_heads_sha256=expected_verified_heads_sha256,
            expected_scope_id=expected_scope_id,
        )
        witness_id, key_id = str(statement["witness_id"]), str(statement["witness_key_id"])
        public_key = policy.trusted_keys[witness_id][key_id]
        if witness_id in identities:
            raise SnapshotWitnessError("duplicate witness identity")
        if public_key in public_keys:
            raise SnapshotWitnessError("duplicate witness key")
        identities.add(witness_id)
        public_keys.add(public_key)
        generations.add(int(statement["generation"]))
        predecessors.add(statement["previous_attestation_sha256"])
        accepted.append({"statement": statement, "signature_hex": signed["signature_hex"]})
    if len(generations) > 1 or len(predecessors) > 1:
        raise SnapshotWitnessConflict("witnesses disagree on attestation generation or predecessor")
    if len(accepted) < policy.threshold:
        raise SnapshotWitnessError(
            f"witness quorum not reached: required {policy.threshold}, verified {len(accepted)}"
        )
    accepted.sort(key=lambda item: str(item["statement"]["witness_id"]))
    unsigned = {
        "protocol": QUORUM_PROTOCOL, "scope_id": expected_scope_id,
        "policy_id": policy.policy_id,
        "policy_sha256": snapshot_witness_policy_digest(policy),
        "snapshot_sha256": expected_snapshot_sha256,
        "verified_heads_sha256": expected_verified_heads_sha256,
        "generation": next(iter(generations)),
        "previous_attestation_sha256": next(iter(predecessors)),
        "threshold": policy.threshold, "witness_count": len(accepted),
        "attestations": accepted,
    }
    return {
        **unsigned,
        "quorum_sha256": sha256(QUORUM_DOMAIN + canonical_json(unsigned)).hexdigest(),
    }


__all__ = [
    "ATTESTATION_PROTOCOL", "SnapshotWitnessError", "SnapshotWitnessConflict",
    "SnapshotWitnessPolicy", "snapshot_witness_policy_digest",
    "snapshot_digest", "verified_heads_digest",
    "create_snapshot_attestation", "verify_snapshot_attestation",
    "verify_snapshot_witness_quorum",
]
