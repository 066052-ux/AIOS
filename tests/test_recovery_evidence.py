from __future__ import annotations

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import pytest

from kee.anchor_signer import Ed25519SeedSigner
from kee.anti_rollback import create_manifest, sign_manifest
from kee.recovery_evidence import (
    RecoveryEvidencePending,
    RecoveryEvidenceRejected,
    RecoveryEvidenceVerifier,
)


SEED = bytes(range(32))
PRIVATE = Ed25519PrivateKey.from_private_bytes(SEED)
PUBLIC = PRIVATE.public_key().public_bytes(
    encoding=serialization.Encoding.Raw,
    format=serialization.PublicFormat.Raw,
)


def snapshot_entry():
    return {
        "tenant_ref": "tenant/a",
        "stream_ref": "audit/main",
        "anchor_sequence": 4,
        "witness_sequence": 4,
        "checkpoint_sha256": "a" * 64,
        "anchor_receipt_sha256": "b" * 64,
        "witness_record_sha256": "c" * 64,
        "peer_head_sequence": 4,
        "peer_head_sha256": "d" * 64,
        "quorum_verified": True,
        "unresolved_conflict_count": 0,
        "conflict_set_sha256": None,
        "observation_generation": 2,
        "observation_ledger_sha256": "e" * 64,
        "last_reconciliation_epoch": 1,
    }


def build_signed_manifest():
    item = snapshot_entry()
    manifest = create_manifest(
        checkpoint_authority_id="arca-primary",
        authority_key_id="arca-key-v1",
        epoch=3,
        previous_manifest_sha256="f" * 64,
        created_at="2026-12-26T00:00:00Z",
        policy_id="policy-v1",
        scope={
            "scope_id": "production-full",
            "complete": True,
            "tenant_streams": [
                {"tenant_ref": item["tenant_ref"], "stream_ref": item["stream_ref"]}
            ],
        },
        entries=[item],
        witness_membership_digest="1" * 64,
        verifier_set_digest="2" * 64,
        software_protocol_versions={"anchor": "v1", "witness": "v1"},
    )
    return sign_manifest(
        manifest,
        Ed25519SeedSigner(key_id="arca-key-v1", private_key=SEED),
    )


def make_verifier(**overrides):
    callbacks = {
        "verify_manifest_chain": lambda **_kwargs: True,
        "verify_publication": lambda **_kwargs: True,
        "verify_gossip": lambda **_kwargs: True,
        "verify_quorum": lambda **_kwargs: True,
    }
    callbacks.update(overrides)
    return RecoveryEvidenceVerifier(
        trusted_authority_keys={"arca-primary": {"arca-key-v1": PUBLIC}},
        **callbacks,
    )


def verify(verifier, *, recovered=None, quorum=None, high_water=None):
    entry = snapshot_entry()
    return verifier.verify(
        signed_manifest=build_signed_manifest(),
        external_entries=[entry],
        recovered_entries=[recovered or entry],
        manifest_chain=[{"epoch": 1}, {"epoch": 2}, {"epoch": 3}],
        publication_evidence={"receipt": "external-proof"},
        gossip_evidence={"peer_observations": ["signed-peer-head"]},
        quorum_evidence=(
            {"tenant/a": {"audit/main": {"quorum_certificate": "verified"}}}
            if quorum is None else quorum
        ),
        verifier_high_water=high_water,
    )


def test_recovery_verifier_returns_read_only_safe_decision():
    result = verify(make_verifier())
    assert result["classification"] == "recovery_consistent"
    assert result["safe_to_restore"] is True
    assert result["persistent_state_mutated"] is False


def test_recovered_rollback_is_detected_and_not_authorized():
    recovered = snapshot_entry()
    recovered["anchor_sequence"] = 3
    recovered["witness_sequence"] = 3
    recovered["peer_head_sequence"] = 3
    result = verify(make_verifier(), recovered=recovered)
    assert result["classification"] == "rollback_detected"
    assert result["safe_to_restore"] is False
    assert result["requires_operator_review"] is True


def test_manifest_signature_and_scope_are_verified_before_callbacks():
    signed = build_signed_manifest()
    signed["manifest_sha256"] = "0" * 64
    verifier = make_verifier()
    with pytest.raises(RecoveryEvidenceRejected, match="signature invalid"):
        verifier.verify(
            signed_manifest=signed,
            external_entries=[snapshot_entry()],
            recovered_entries=[snapshot_entry()],
            manifest_chain=[],
            publication_evidence={},
            gossip_evidence={},
            quorum_evidence={"tenant/a": {"audit/main": {}}},
            verifier_high_water=None,
        )


def test_missing_quorum_scope_fails_closed():
    with pytest.raises(RecoveryEvidenceRejected, match="cover every manifest stream"):
        verify(make_verifier(), quorum={})


def test_quorum_verification_failure_blocks_recovery():
    verifier = make_verifier(
        verify_quorum=lambda **_kwargs: False
    )
    with pytest.raises(RecoveryEvidenceRejected, match="witness quorum evidence verification failed"):
        verify(verifier)


def test_external_publication_unavailable_is_pending_not_safe():
    verifier = make_verifier(
        verify_publication=lambda **_kwargs: (_ for _ in ()).throw(OSError("offline"))
    )
    with pytest.raises(RecoveryEvidencePending, match="external publication evidence provider unavailable"):
        verify(verifier)


def test_invalid_gossip_evidence_blocks_recovery():
    verifier = make_verifier(verify_gossip=lambda **_kwargs: False)
    with pytest.raises(RecoveryEvidenceRejected, match="witness gossip evidence verification failed"):
        verify(verifier)


def test_lower_manifest_than_verifier_high_water_is_not_safe():
    result = verify(
        make_verifier(),
        high_water={"epoch": 4, "manifest_sha256": "9" * 64},
    )
    assert result["classification"] == "authority_rollback_suspected"
    assert result["safe_to_restore"] is False
