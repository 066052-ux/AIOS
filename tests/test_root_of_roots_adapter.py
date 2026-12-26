from __future__ import annotations

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from kee.anchor_protocol import canonical_json
from kee.root_of_roots_rotation import (
    ROOT_OF_ROOTS_ROTATION_PROTOCOL,
    root_of_roots_keyset_digest,
    root_of_roots_signing_digest,
)
from kee.unified_verifier_state import VerifierStateCandidate, VerifierValidationContext
from kee.verifier_registry import VerifierRegistryError
from kee.root_of_roots_adapter import (
    ROOT_OF_ROOTS_EVIDENCE_PROTOCOL,
    ROOT_OF_ROOTS_PROFILE,
    verify_root_of_roots_candidate,
)


def _key(seed: int):
    private = Ed25519PrivateKey.from_private_bytes(bytes([seed]) * 32)
    public = private.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return private, public


def _fixture():
    old_a, pub_a = _key(0x31)
    old_b, pub_b = _key(0x32)
    new_a, pub_new_a = _key(0x33)
    new_b, pub_new_b = _key(0x34)
    pinned = {"root-a": pub_a, "root-b": pub_b}
    transition = {
        "protocol": ROOT_OF_ROOTS_ROTATION_PROTOCOL,
        "root_id": "root-prod",
        "sequence": 1,
        "previous_transition_sha256": None,
        "issued_at": "2026-12-26T10:00:00Z",
        "expires_at": "2027-01-26T00:00:00Z",
        "old_root_sha256": root_of_roots_keyset_digest(pinned),
        "new_root_threshold": 2,
        "new_signers": [
            {"root_signer_id": "root-c", "public_key": pub_new_a.hex()},
            {"root_signer_id": "root-d", "public_key": pub_new_b.hex()},
        ],
    }
    message = root_of_roots_signing_digest(transition)
    signatures = [
        {"role": "old", "root_signer_id": "root-a", "signature": old_a.sign(message).hex()},
        {"role": "old", "root_signer_id": "root-b", "signature": old_b.sign(message).hex()},
        {"role": "new", "root_signer_id": "root-c", "signature": new_a.sign(message).hex()},
        {"role": "new", "root_signer_id": "root-d", "signature": new_b.sign(message).hex()},
    ]
    candidate = VerifierStateCandidate(
        domain="root_of_roots",
        subject_id="root-prod",
        sequence=1,
        predecessor_sha256=None,
        scope="global",
        canonical_object=canonical_json(transition),
        canonical_evidence=canonical_json({
            "protocol": ROOT_OF_ROOTS_EVIDENCE_PROTOCOL,
            "signatures": signatures,
            "history": [],
        }),
        verification_profile=ROOT_OF_ROOTS_PROFILE,
    )
    trust_inputs = {
        "root_id": "root-prod",
        "scope": "global",
        "initial_signer_keys": pinned,
        "initial_root_threshold": 2,
        "initial_generation": 1,
        "minimum_threshold": 2,
    }
    return candidate, trust_inputs


def test_root_of_roots_adapter_verifies_dual_threshold_genesis_rotation():
    candidate, trust_inputs = _fixture()
    result = verify_root_of_roots_candidate(
        candidate,
        VerifierValidationContext(heads={}, batch=(candidate,)),
        trust_inputs,
        "2026-12-26T12:00:00Z",
    )
    assert result.domain == "root_of_roots"
    assert result.object_sha256 == candidate.object_sha256


def test_root_of_roots_adapter_rejects_candidate_subject_not_matching_external_pin():
    candidate, trust_inputs = _fixture()
    trust_inputs["root_id"] = "attacker-selected-root"
    try:
        verify_root_of_roots_candidate(
            candidate,
            VerifierValidationContext(heads={}, batch=(candidate,)),
            trust_inputs,
            "2026-12-26T12:00:00Z",
        )
    except VerifierRegistryError as exc:
        assert "subject" in str(exc)
    else:
        raise AssertionError("untrusted root identity was accepted")
