"""Fail-closed verifier for independently signed M052 witness acknowledgements.

This module verifies evidence against an out-of-band witness trust policy. It
does not operate witnesses, establish their administrative independence, or
sign/store a production quorum certificate.
"""
from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
from typing import Mapping, Sequence

from kee.anchor_protocol import canonical_json
from kee.witness_store import (
    WitnessAuthenticationError,
    WitnessError,
    witness_record_digest,
    verify_witness_record,
)

QUORUM_DOMAIN = b"KEE:ANCHOR:WITNESS:QUORUM:V1\\0"


class WitnessQuorumError(ValueError):
    """The supplied witness evidence does not satisfy the configured policy."""


class WitnessQuorumConflictError(WitnessQuorumError):
    """Witnesses attest conflicting receipts for the same stream position."""


@dataclass(frozen=True, slots=True)
class WitnessQuorumPolicy:
    """Pinned witness identities and public-key versions supplied out of band.

    trusted_keys maps witness_id -> key_id -> raw 32-byte Ed25519 public key.
    Each public key may belong to only one witness identity in a policy.
    """

    policy_id: str
    threshold: int
    trusted_keys: Mapping[str, Mapping[str, bytes]]

    def __post_init__(self) -> None:
        if not isinstance(self.policy_id, str) or not self.policy_id.strip():
            raise ValueError("policy_id is required")
        if not isinstance(self.trusted_keys, Mapping) or not self.trusted_keys:
            raise ValueError("trusted_keys must contain at least one witness")
        if isinstance(self.threshold, bool) or not isinstance(self.threshold, int):
            raise ValueError("threshold must be an integer")
        if not 1 <= self.threshold <= len(self.trusted_keys):
            raise ValueError("threshold must be between 1 and witness count")
        seen_keys: set[bytes] = set()
        for witness_id, versions in self.trusted_keys.items():
            if not isinstance(witness_id, str) or not witness_id.strip():
                raise ValueError("witness identities must be non-empty strings")
            if not isinstance(versions, Mapping) or not versions:
                raise ValueError("each witness must have at least one trusted key version")
            for key_id, public_key in versions.items():
                if not isinstance(key_id, str) or not key_id.strip():
                    raise ValueError("witness key identifiers must be non-empty strings")
                if not isinstance(public_key, bytes) or len(public_key) != 32:
                    raise ValueError("witness public keys must be 32-byte Ed25519 keys")
                if public_key in seen_keys:
                    raise ValueError("one public key cannot count as multiple witnesses")
                seen_keys.add(public_key)


def verify_witness_quorum(
    acknowledgements: Sequence[Mapping[str, object]],
    *,
    policy: WitnessQuorumPolicy,
    tenant_id: str,
    stream_id: str,
    sequence: int,
    anchor_receipt_sha256: str,
) -> dict[str, object]:
    """Verify M-of-N signatures and return a deterministic quorum evidence object.

    Every supplied acknowledgement must be valid. Duplicate identities, reused
    public keys, wrong scope, wrong sequence, or conflicting receipt digests fail
    closed. The policy itself must come from an independently trusted source.
    """
    if not isinstance(acknowledgements, Sequence) or isinstance(acknowledgements, (str, bytes)):
        raise WitnessQuorumError("acknowledgements must be a sequence")
    if not isinstance(tenant_id, str) or not tenant_id:
        raise WitnessQuorumError("tenant_id is required")
    if not isinstance(stream_id, str) or not stream_id:
        raise WitnessQuorumError("stream_id is required")
    if isinstance(sequence, bool) or not isinstance(sequence, int) or sequence < 1:
        raise WitnessQuorumError("sequence must be a positive integer")
    if (
        not isinstance(anchor_receipt_sha256, str)
        or len(anchor_receipt_sha256) != 64
        or any(c not in "0123456789abcdef" for c in anchor_receipt_sha256)
    ):
        raise WitnessQuorumError("anchor_receipt_sha256 must be lowercase SHA-256 hex")

    accepted: list[dict[str, object]] = []
    seen_witnesses: set[str] = set()
    seen_public_keys: set[bytes] = set()
    receipt_digests: set[str] = set()

    for acknowledgement in acknowledgements:
        if not isinstance(acknowledgement, Mapping) or set(acknowledgement) != {"record", "signature_hex"}:
            raise WitnessQuorumError("acknowledgement fields mismatch")
        record = acknowledgement["record"]
        signature_hex = acknowledgement["signature_hex"]
        if not isinstance(record, Mapping):
            raise WitnessQuorumError("witness record must be an object")
        witness_id = record.get("witness_id")
        key_id = record.get("witness_key_id")
        if not isinstance(witness_id, str) or witness_id not in policy.trusted_keys:
            raise WitnessAuthenticationError("witness identity is not trusted by policy")
        if witness_id in seen_witnesses:
            raise WitnessQuorumError("duplicate witness identity does not increase quorum")
        if not isinstance(key_id, str) or key_id not in policy.trusted_keys[witness_id]:
            raise WitnessAuthenticationError("witness key version is not trusted by policy")
        public_key = policy.trusted_keys[witness_id][key_id]
        if public_key in seen_public_keys:
            raise WitnessQuorumError("duplicate public key does not increase quorum")
        if (
            record.get("tenant_id") != tenant_id
            or record.get("stream_id") != stream_id
            or record.get("sequence") != sequence
        ):
            raise WitnessQuorumError("witness acknowledgement scope or receipt binding mismatch")
        if not isinstance(signature_hex, str) or len(signature_hex) != 128:
            raise WitnessAuthenticationError("witness signature encoding is invalid")
        try:
            signature = bytes.fromhex(signature_hex)
            if signature.hex() != signature_hex:
                raise ValueError("non-canonical signature hex")
            digest = witness_record_digest(record)
            verify_witness_record(record, signature, public_key)
        except (ValueError, WitnessError) as exc:
            raise WitnessAuthenticationError("witness acknowledgement verification failed") from exc

        receipt_digest = str(record["anchor_receipt_sha256"])
        receipt_digests.add(receipt_digest)
        seen_witnesses.add(witness_id)
        seen_public_keys.add(public_key)
        accepted.append({
            "witness_id": witness_id,
            "witness_key_id": key_id,
            "record": dict(record),
            "signature_hex": signature_hex,
            "witness_record_sha256": sha256(digest).hexdigest(),
        })

    if len(receipt_digests) > 1:
        raise WitnessQuorumConflictError("witnesses disagree on anchor receipt at the same stream position")
    if receipt_digests and receipt_digests != {anchor_receipt_sha256}:
        raise WitnessQuorumError("witness acknowledgement does not bind the expected anchor receipt")
    if len(accepted) < policy.threshold:
        raise WitnessQuorumError(
            f"quorum not reached: required {policy.threshold}, verified {len(accepted)}"
        )

    accepted.sort(key=lambda item: str(item["witness_id"]))
    unsigned = {
        "protocol": "kee.anchor.witness.quorum.v1",
        "policy_id": policy.policy_id,
        "tenant_id": tenant_id,
        "stream_id": stream_id,
        "sequence": sequence,
        "anchor_receipt_sha256": anchor_receipt_sha256,
        "threshold": policy.threshold,
        "witness_count": len(accepted),
        "acknowledgements": accepted,
    }
    quorum_digest = sha256(QUORUM_DOMAIN + canonical_json(unsigned)).hexdigest()
    return {**unsigned, "quorum_sha256": quorum_digest}


__all__ = [
    "QUORUM_DOMAIN", "WitnessQuorumError", "WitnessQuorumConflictError",
    "WitnessQuorumPolicy", "verify_witness_quorum",
]
