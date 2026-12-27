from __future__ import annotations

from hashlib import sha256

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from kee.anchor_protocol import canonical_json
from kee.unified_verifier_state import VerifierStateHead
from kee.verifier_snapshot_witness import (
    SnapshotWitnessConflict,
    SnapshotWitnessError,
    SnapshotWitnessPolicy,
    create_snapshot_attestation,
    snapshot_digest,
    snapshot_witness_policy_digest,
    verified_heads_digest,
    verify_snapshot_attestation,
    verify_snapshot_witness_quorum,
)

SNAPSHOT_DOMAIN = b"KEE:M052:F7E:C:VERIFIER_STATE_SNAPSHOT:V1\0"
NOW = "2026-12-27T00:00:00Z"


class Signer:
    def __init__(self, key_id, private_key):
        self.key_id = key_id
        self.private_key = private_key

    def sign_digest(self, digest):
        return self.private_key.sign(digest)


def make_snapshot(heads=None):
    selected = make_heads() if heads is None else heads
    payload = {
        "format": "kee.m052.f7e.c.verifier-state-snapshot.v1",
        "created_at": NOW,
        "records": [],
        "heads": [
            {
                "domain": head.domain, "subject_id": head.subject_id,
                "sequence": head.sequence, "object_sha256": head.object_sha256,
                "predecessor_sha256": head.predecessor_sha256, "scope": head.scope,
                "accepted_at": head.accepted_at,
                "verification_profile": head.verification_profile,
            }
            for head in selected
        ],
    }
    return canonical_json({
        "payload": payload,
        "snapshot_sha256": sha256(SNAPSHOT_DOMAIN + canonical_json(payload)).hexdigest(),
    })


def make_heads():
    return (
        VerifierStateHead(
            domain="arca_epoch", subject_id="production", sequence=1,
            object_sha256="1" * 64, predecessor_sha256=None,
            scope="test", accepted_at=NOW, verification_profile="test-v1",
        ),
        VerifierStateHead(
            domain="transparency_tree_head", subject_id="production", sequence=1,
            object_sha256="2" * 64, predecessor_sha256=None,
            scope="test", accepted_at=NOW, verification_profile="test-v1",
        ),
    )


def make_policy_and_signers():
    private = {
        witness_id: Ed25519PrivateKey.generate()
        for witness_id in ("witness-a", "witness-b", "witness-c")
    }
    public = {
        witness_id: {
            "key-v1": key.public_key().public_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PublicFormat.Raw,
            )
        }
        for witness_id, key in private.items()
    }
    return SnapshotWitnessPolicy("snapshot-policy-v1", 2, public), {
        witness_id: Signer("key-v1", key)
        for witness_id, key in private.items()
    }


def attest(snapshot, heads, policy, signers):
    return [
        create_snapshot_attestation(
            snapshot, heads, scope_id="test-cluster", policy_id=policy.policy_id,
            policy_sha256=snapshot_witness_policy_digest(policy), witness_id=witness_id, signer=signer,
            generation=1, previous_attestation_sha256=None, issued_at=NOW,
        )
        for witness_id, signer in signers.items()
    ]


def test_two_of_three_independent_witness_signatures_form_snapshot_quorum():
    snapshot, heads = make_snapshot(), make_heads()
    policy, signers = make_policy_and_signers()
    signed = attest(snapshot, heads, policy, signers)

    result = verify_snapshot_witness_quorum(
        signed[:2], policy=policy,
        expected_snapshot_sha256=snapshot_digest(snapshot),
        expected_verified_heads_sha256=verified_heads_digest(heads),
        expected_scope_id="test-cluster",
    )

    assert result["threshold"] == 2
    assert result["witness_count"] == 2
    assert [item["statement"]["witness_id"] for item in result["attestations"]] == [
        "witness-a", "witness-b"
    ]


def test_snapshot_tampering_invalidates_attestation_binding():
    snapshot, heads = make_snapshot(), make_heads()
    policy, signers = make_policy_and_signers()
    signed = attest(snapshot, heads, policy, signers)[0]
    tampered = snapshot.replace(b'"records":[]', b'"records":[{"tampered":true}]')

    with pytest.raises(SnapshotWitnessConflict, match="different snapshot"):
        verify_snapshot_attestation(
            signed, policy=policy,
            expected_snapshot_sha256=sha256(tampered).hexdigest(),
            expected_verified_heads_sha256=verified_heads_digest(heads),
        expected_scope_id="test-cluster",
        )


def test_snapshot_checksum_is_revalidated_before_attestation():
    snapshot, heads = make_snapshot(), make_heads()
    policy, signers = make_policy_and_signers()
    signed = attest(snapshot, heads, policy, signers)[0]
    with pytest.raises(SnapshotWitnessError, match="snapshot checksum mismatch"):
        create_snapshot_attestation(
            snapshot.replace(b'"records":[]', b'"records":[1]'), heads,
            scope_id="test-cluster", policy_id=policy.policy_id,
            policy_sha256=snapshot_witness_policy_digest(policy), witness_id="witness-a",
            signer=signers["witness-a"], generation=1,
            previous_attestation_sha256=None, issued_at=NOW,
        )


def test_duplicate_witness_cannot_increase_quorum():
    snapshot, heads = make_snapshot(), make_heads()
    policy, signers = make_policy_and_signers()
    signed = attest(snapshot, heads, policy, signers)[0]
    with pytest.raises(SnapshotWitnessError, match="duplicate witness identity"):
        verify_snapshot_witness_quorum(
            [signed, signed], policy=policy,
            expected_snapshot_sha256=snapshot_digest(snapshot),
            expected_verified_heads_sha256=verified_heads_digest(heads),
        expected_scope_id="test-cluster",
        )


def test_witnesses_disagreeing_on_verified_state_are_rejected():
    snapshot, heads = make_snapshot(), make_heads()
    policy, signers = make_policy_and_signers()
    signed = attest(snapshot, heads, policy, signers)
    divergent_heads = (heads[0],)
    divergent_snapshot = make_snapshot(divergent_heads)
    divergent = create_snapshot_attestation(
        divergent_snapshot, divergent_heads, scope_id="test-cluster", policy_id=policy.policy_id,
        policy_sha256=snapshot_witness_policy_digest(policy), witness_id="witness-c", signer=signers["witness-c"],
        generation=1, previous_attestation_sha256=None, issued_at=NOW,
    )
    with pytest.raises(SnapshotWitnessConflict, match="different snapshot"):
        verify_snapshot_witness_quorum(
            [signed[0], divergent], policy=policy,
            expected_snapshot_sha256=snapshot_digest(snapshot),
            expected_verified_heads_sha256=verified_heads_digest(heads),
        expected_scope_id="test-cluster",
        )


def test_invalid_signature_and_untrusted_identity_fail_closed():
    snapshot, heads = make_snapshot(), make_heads()
    policy, signers = make_policy_and_signers()
    signed = attest(snapshot, heads, policy, signers)[0]
    signed["signature_hex"] = "00" * 64
    with pytest.raises(SnapshotWitnessError, match="signature verification failed"):
        verify_snapshot_attestation(
            signed, policy=policy,
            expected_snapshot_sha256=snapshot_digest(snapshot),
            expected_verified_heads_sha256=verified_heads_digest(heads),
        expected_scope_id="test-cluster",
        )


def test_quorum_threshold_is_enforced():
    snapshot, heads = make_snapshot(), make_heads()
    policy, signers = make_policy_and_signers()
    signed = attest(snapshot, heads, policy, signers)
    with pytest.raises(SnapshotWitnessError, match="quorum not reached"):
        verify_snapshot_witness_quorum(
            signed[:1], policy=policy,
            expected_snapshot_sha256=snapshot_digest(snapshot),
            expected_verified_heads_sha256=verified_heads_digest(heads),
        expected_scope_id="test-cluster",
        )


def test_witness_refuses_heads_not_declared_by_the_snapshot():
    snapshot = make_snapshot(heads=())
    heads = make_heads()
    policy, signers = make_policy_and_signers()
    with pytest.raises(SnapshotWitnessConflict, match="do not match snapshot-declared"):
        create_snapshot_attestation(
            snapshot, heads, scope_id="test-cluster", policy_id=policy.policy_id,
            policy_sha256=snapshot_witness_policy_digest(policy), witness_id="witness-a", signer=signers["witness-a"],
            generation=1, previous_attestation_sha256=None, issued_at=NOW,
        )


def test_key_rotation_keeps_old_signatures_verifiable_but_revokes_future_use():
    snapshot, heads = make_snapshot(), make_heads()
    policy, signers = make_policy_and_signers()
    witness_id = "witness-a"
    old_signed = create_snapshot_attestation(
        snapshot, heads, scope_id="test-cluster", policy_id=policy.policy_id,
        policy_sha256=snapshot_witness_policy_digest(policy), witness_id=witness_id, signer=signers[witness_id],
        generation=1, previous_attestation_sha256=None, issued_at=NOW,
    )

    rotated_private = Ed25519PrivateKey.generate()
    rotated_public = rotated_private.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    trusted_keys = {
        name: dict(versions) for name, versions in policy.trusted_keys.items()
    }
    trusted_keys[witness_id]["key-v2"] = rotated_public
    rotated_policy = SnapshotWitnessPolicy(
        policy.policy_id, policy.threshold, trusted_keys,
        revoked_keys={witness_id: {"key-v1": "2026-12-27T00:00:01Z"}},
    )

    # A historical signature issued before revocation remains verifiable.
    assert verify_snapshot_attestation(
        old_signed, policy=policy,
        expected_snapshot_sha256=snapshot_digest(snapshot),
        expected_verified_heads_sha256=verified_heads_digest(heads),
        expected_scope_id="test-cluster",
    )["witness_key_id"] == "key-v1"

    # The retired private key cannot produce an accepted post-revocation attestation.
    late_old_signed = create_snapshot_attestation(
        snapshot, heads, scope_id="test-cluster", policy_id=policy.policy_id,
        policy_sha256=snapshot_witness_policy_digest(rotated_policy),
        witness_id=witness_id, signer=signers[witness_id],
        generation=1, previous_attestation_sha256=None,
        issued_at="2026-12-27T00:00:02Z",
    )
    with pytest.raises(SnapshotWitnessError, match="key was revoked"):
        verify_snapshot_attestation(
            late_old_signed, policy=rotated_policy,
            expected_snapshot_sha256=snapshot_digest(snapshot),
            expected_verified_heads_sha256=verified_heads_digest(heads),
            expected_scope_id="test-cluster",
        )

    # The replacement key remains valid after the old key's revocation cutoff.
    replacement_signer = Signer("key-v2", rotated_private)
    replacement_signed = create_snapshot_attestation(
        snapshot, heads, scope_id="test-cluster", policy_id=policy.policy_id,
        policy_sha256=snapshot_witness_policy_digest(rotated_policy),
        witness_id=witness_id, signer=replacement_signer,
        generation=1, previous_attestation_sha256=None,
        issued_at="2026-12-27T00:00:02Z",
    )
    assert verify_snapshot_attestation(
        replacement_signed, policy=rotated_policy,
        expected_snapshot_sha256=snapshot_digest(snapshot),
        expected_verified_heads_sha256=verified_heads_digest(heads),
        expected_scope_id="test-cluster",
    )["witness_key_id"] == "key-v2"


def test_policy_rejects_revocation_for_unknown_key_or_invalid_timestamp():
    policy, _ = make_policy_and_signers()
    with pytest.raises(ValueError, match="unknown key version"):
        SnapshotWitnessPolicy(
            policy.policy_id, policy.threshold, policy.trusted_keys,
            revoked_keys={"witness-a": {"missing-key": NOW}},
        )
    with pytest.raises(SnapshotWitnessError, match="revoked_at"):
        SnapshotWitnessPolicy(
            policy.policy_id, policy.threshold, policy.trusted_keys,
            revoked_keys={"witness-a": {"key-v1": "not-a-time"}},
        )


def test_policy_defensively_copies_and_freezes_trust_and_revocation_mappings():
    policy, _ = make_policy_and_signers()
    witness_id = "witness-a"
    source_keys = {name: dict(versions) for name, versions in policy.trusted_keys.items()}
    source_revocations = {witness_id: {"key-v1": "2026-12-27T00:00:01Z"}}
    frozen = SnapshotWitnessPolicy(
        policy.policy_id, policy.threshold, source_keys,
        revoked_keys=source_revocations,
    )

    # Mutating caller-owned dictionaries after construction cannot change policy.
    source_keys[witness_id].clear()
    source_revocations[witness_id].clear()
    assert "key-v1" in frozen.trusted_keys[witness_id]
    assert frozen.revoked_keys[witness_id]["key-v1"] == "2026-12-27T00:00:01Z"

    # Neither outer nor nested policy mappings can be changed in place.
    with pytest.raises(TypeError):
        frozen.trusted_keys[witness_id]["key-v2"] = b"x" * 32
    with pytest.raises(TypeError):
        frozen.revoked_keys[witness_id]["key-v1"] = NOW
    with pytest.raises(TypeError):
        frozen.trusted_keys["witness-z"] = {"key-v1": b"z" * 32}
    with pytest.raises(TypeError):
        frozen.revoked_keys[witness_id] = {}



def test_policy_fingerprint_is_canonical_and_tracks_trust_semantics():
    from kee.verifier_snapshot_witness import snapshot_witness_policy_digest

    policy, _ = make_policy_and_signers()
    reversed_keys = {
        witness_id: dict(reversed(list(versions.items())))
        for witness_id, versions in reversed(list(policy.trusted_keys.items()))
    }
    same_policy = SnapshotWitnessPolicy(
        policy.policy_id, policy.threshold, reversed_keys,
        revoked_keys={
            witness_id: dict(reversed(list(versions.items())))
            for witness_id, versions in reversed(list(policy.revoked_keys.items()))
        },
    )
    changed_policy = SnapshotWitnessPolicy(
        policy.policy_id, policy.threshold, policy.trusted_keys,
        revoked_keys={"witness-a": {"key-v1": "2026-12-27T00:00:01Z"}},
    )

    assert snapshot_witness_policy_digest(policy) == snapshot_witness_policy_digest(same_policy)
    assert snapshot_witness_policy_digest(policy) != snapshot_witness_policy_digest(changed_policy)

def test_attestation_signature_is_bound_to_exact_policy_fingerprint():
    snapshot, heads = make_snapshot(), make_heads()
    policy, signers = make_policy_and_signers()
    signed = attest(snapshot, heads, policy, signers)[0]
    changed_policy = SnapshotWitnessPolicy(
        policy.policy_id, 1, policy.trusted_keys,
        revoked_keys=policy.revoked_keys,
    )

    # Reusing the same human-readable policy ID cannot reinterpret a signature
    # under a different threshold or other trust semantics.
    with pytest.raises(SnapshotWitnessError, match="policy fingerprint mismatch"):
        verify_snapshot_attestation(
            signed,
            policy=changed_policy,
            expected_snapshot_sha256=snapshot_digest(snapshot),
            expected_verified_heads_sha256=verified_heads_digest(heads),
            expected_scope_id="test-cluster",
        )

