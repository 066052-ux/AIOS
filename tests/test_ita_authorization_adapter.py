from __future__ import annotations

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from kee.anchor_protocol import canonical_json
from kee.root_of_roots_rotation import (
    ROOT_OF_ROOTS_ROTATION_PROTOCOL,
    root_of_roots_keyset_digest,
    root_of_roots_signing_digest,
)
from kee.trust_chain import (
    ITA_AUTHORIZATION_V2_PROTOCOL,
    ita_authorization_signing_digest,
)
from kee.unified_verifier_state import (
    VerifierStateCandidate,
    VerifierStateRecord,
    VerifierValidationContext,
)
from kee.verifier_registry import VerifierRegistryError
from kee.ita_authorization_adapter import (
    ITA_AUTHORIZATION_EVIDENCE_PROTOCOL,
    ITA_AUTHORIZATION_PROFILE,
    verify_ita_authorization_candidate,
    verify_ita_authorization_candidate_context,
    verify_accepted_ita_authorization_context,
)


def _key(seed: int):
    private = Ed25519PrivateKey.from_private_bytes(bytes([seed]) * 32)
    public = private.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return private, public


def _fixtures():
    old_a, old_pub_a = _key(0x41)
    old_b, old_pub_b = _key(0x42)
    ita_a, ita_pub_a = _key(0x51)
    ita_b, ita_pub_b = _key(0x52)
    pinned = {"genesis-a": old_pub_a, "genesis-b": old_pub_b}
    active = {"ita-root-a": ita_pub_a, "ita-root-b": ita_pub_b}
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
            {"root_signer_id": "ita-root-a", "public_key": ita_pub_a.hex()},
            {"root_signer_id": "ita-root-b", "public_key": ita_pub_b.hex()},
        ],
    }
    transition_digest = root_of_roots_signing_digest(transition)
    root_signatures = [
        {"role": "old", "root_signer_id": "genesis-a", "signature": old_a.sign(transition_digest).hex()},
        {"role": "old", "root_signer_id": "genesis-b", "signature": old_b.sign(transition_digest).hex()},
        {"role": "new", "root_signer_id": "ita-root-a", "signature": ita_a.sign(transition_digest).hex()},
        {"role": "new", "root_signer_id": "ita-root-b", "signature": ita_b.sign(transition_digest).hex()},
    ]
    root_candidate = VerifierStateCandidate(
        domain="root_of_roots", subject_id="root-prod", sequence=1,
        predecessor_sha256=None, scope="global",
        canonical_object=canonical_json(transition),
        canonical_evidence=canonical_json({
            "protocol": "kee.trust.root_of_roots.evidence.v1",
            "signatures": root_signatures, "history": [],
        }),
        verification_profile="root-of-roots-v1",
    )
    authorization = {
        "protocol": ITA_AUTHORIZATION_V2_PROTOCOL,
        "ita_id": "ita-prod",
        "authority_key_id": "ita-key-v1",
        "public_key": _key(0x53)[1].hex(),
        "not_before": "2026-01-01T00:00:00Z",
        "not_after": "2027-01-01T00:00:00Z",
        "revoked_at": None,
        "scope_id": "production",
        "root_generation": 2,
        "root_sha256": root_of_roots_keyset_digest(active),
        "authorization_generation": 1,
        "previous_authorization_sha256": None,
    }
    ita_message = ita_authorization_signing_digest(authorization)
    signatures = [
        {"root_signer_id": "ita-root-a", "signature": ita_a.sign(ita_message).hex()},
        {"root_signer_id": "ita-root-b", "signature": ita_b.sign(ita_message).hex()},
    ]
    candidate = VerifierStateCandidate(
        domain="ita_authorization", subject_id="ita-prod", sequence=1,
        predecessor_sha256=None, scope="production",
        canonical_object=canonical_json(authorization),
        canonical_evidence=canonical_json({
            "protocol": ITA_AUTHORIZATION_EVIDENCE_PROTOCOL,
            "signatures": signatures,
        }),
        verification_profile=ITA_AUTHORIZATION_PROFILE,
    )
    context = VerifierValidationContext(
        heads={},
        batch=(root_candidate, candidate),
        records={
            ("root_of_roots", "root-prod"): VerifierStateRecord(
                candidate=root_candidate, accepted_at="2026-12-26T12:00:00Z"
            )
        },
    )
    trust_inputs = {
        "ita_id": "ita-prod",
        "authority_key_id": "ita-key-v1",
        "scope_id": "production",
        "root_of_roots_trust_inputs": {
            "root_id": "root-prod",
            "scope": "global",
            "initial_signer_keys": pinned,
            "initial_root_threshold": 2,
            "initial_generation": 1,
            "minimum_threshold": 2,
        },
    }
    return candidate, context, trust_inputs, authorization, signatures


def test_ita_adapter_verifies_v2_authorization_against_accepted_root_record():
    candidate, context, trust_inputs, _, _ = _fixtures()
    result = verify_ita_authorization_candidate(
        candidate, context, trust_inputs, "2026-12-26T12:30:00Z"
    )
    assert result.domain == "ita_authorization"
    assert result.object_sha256 == candidate.object_sha256


def test_ita_context_exposes_verified_authority_and_active_root_anchor():
    candidate, context, trust_inputs, authorization, _ = _fixtures()
    result = verify_ita_authorization_candidate_context(
        candidate, context, trust_inputs, "2026-12-26T12:30:00Z"
    )
    assert result.state.object_sha256 == candidate.object_sha256
    assert result.authority.ita_id == "ita-prod"
    assert result.authority.authority_key_id == "ita-key-v1"
    assert result.authority.authorization_sha256
    assert result.authority.public_key == bytes.fromhex(authorization["public_key"])
    assert result.root_anchor.root_id == "root-prod"
    assert result.root_anchor.generation == 2
    assert result.root_anchor.pinned_sha256 == authorization["root_sha256"]
    assert result.root_anchor.threshold == 2


def test_accepted_ita_context_reverifies_current_record_without_new_candidate():
    candidate, base_context, trust_inputs, authorization, _ = _fixtures()
    record = VerifierStateRecord(
        candidate=candidate, accepted_at="2026-12-26T12:00:00Z"
    )
    accepted_context = VerifierValidationContext(
        heads=base_context.heads,
        batch=(),
        records={
            **base_context.records,
            ("ita_authorization", "ita-prod"): record,
        },
    )
    result = verify_accepted_ita_authorization_context(
        record, accepted_context, trust_inputs, "2026-12-26T12:30:00Z"
    )
    assert result.state.object_sha256 == candidate.object_sha256
    assert result.authority.ita_id == "ita-prod"
    assert result.root_anchor.generation == 2


def test_accepted_ita_context_rejects_record_not_in_current_snapshot():
    candidate, context, trust_inputs, _, _ = _fixtures()
    record = VerifierStateRecord(
        candidate=candidate, accepted_at="2026-12-26T12:00:00Z"
    )
    try:
        verify_accepted_ita_authorization_context(
            record, context, trust_inputs, "2026-12-26T12:30:00Z"
        )
    except VerifierRegistryError as exc:
        assert "current accepted transaction snapshot" in str(exc)
    else:
        raise AssertionError("unaccepted ITA record was treated as accepted")


def test_ita_adapter_rejects_candidate_sequence_not_bound_by_signed_generation():
    candidate, context, trust_inputs, authorization, _ = _fixtures()
    altered = VerifierStateCandidate(
        domain=candidate.domain, subject_id=candidate.subject_id, sequence=2,
        predecessor_sha256=None, scope=candidate.scope,
        canonical_object=candidate.canonical_object,
        canonical_evidence=candidate.canonical_evidence,
        verification_profile=candidate.verification_profile,
    )
    try:
        verify_ita_authorization_candidate(
            altered, context, trust_inputs, "2026-12-26T12:30:00Z"
        )
    except VerifierRegistryError as exc:
        assert "sequence" in str(exc)
    else:
        raise AssertionError("candidate sequence not covered by signed generation was accepted")


def test_ita_adapter_rejects_unavailable_or_unaccepted_root_record():
    candidate, context, trust_inputs, _, _ = _fixtures()
    context_without_root = VerifierValidationContext(heads={}, batch=(candidate,), records={})
    try:
        verify_ita_authorization_candidate(
            candidate, context_without_root, trust_inputs, "2026-12-26T12:30:00Z"
        )
    except VerifierRegistryError as exc:
        assert "accepted Root-of-Roots" in str(exc)
    else:
        raise AssertionError("ITA authorization without accepted root state was accepted")
