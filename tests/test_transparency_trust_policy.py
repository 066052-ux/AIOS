from __future__ import annotations

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import pytest

from kee.transparency_trust_policy import (
    TRUST_POLICY_PROTOCOL,
    TransparencyTrustPolicyError,
    trust_policy_digest,
    trust_policy_signing_digest,
    verify_transparency_trust_policy,
)


def key(seed: bytes):
    private = Ed25519PrivateKey.from_private_bytes(seed * 32)
    public = private.public_key().public_bytes(
        encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
    )
    return private, public


def policy(sequence=1, previous=None):
    return {
        "protocol": TRUST_POLICY_PROTOCOL,
        "policy_id": "prod-transparency-policy",
        "sequence": sequence,
        "previous_policy_sha256": previous,
        "issued_at": "2026-12-26T10:00:00Z",
        "expires_at": "2027-01-26T10:00:00Z",
        "approver_threshold": 2,
        "log_keys": [{
            "log_id": "log-prod", "key_id": "log-key-v1",
            "public_key": "11" * 32,
            "not_before": "2026-01-01T00:00:00Z",
            "not_after": "2027-01-01T00:00:00Z",
            "revoked_at": None,
        }],
    }


def signed(policy_value, private_keys):
    digest = trust_policy_signing_digest(policy_value)
    return [
        {"approver_id": name, "signature": private.sign(digest).hex()}
        for name, private in private_keys
    ]


def approvers():
    a, ap = key(b"a")
    b, bp = key(b"b")
    c, cp = key(b"c")
    return [("approver-a", a), ("approver-b", b), ("approver-c", c)], {
        "approver-a": ap, "approver-b": bp, "approver-c": cp
    }


def test_threshold_signed_policy_verifies_and_builds_pinned_log_registry():
    signers, pinned = approvers()
    item = policy()
    verified = verify_transparency_trust_policy(
        item, signed(item, signers[:2]), expected_policy_id="prod-transparency-policy",
        pinned_approver_keys=pinned, verification_time="2026-12-26T11:00:00Z",
    )
    assert verified.sequence == 1
    assert verified.policy_sha256 == trust_policy_digest(item)
    assert verified.approver_ids == ("approver-a", "approver-b")
    assert verified.log_key_registry.resolve(
        log_id="log-prod", key_id="log-key-v1",
        issued_at="2026-12-26T11:00:00Z",
    ) == bytes.fromhex("11" * 32)


def test_policy_requires_threshold_of_distinct_pinned_approvers():
    signers, pinned = approvers()
    item = policy()
    with pytest.raises(TransparencyTrustPolicyError, match="insufficient"):
        verify_transparency_trust_policy(
            item, signed(item, signers[:1]), expected_policy_id="prod-transparency-policy",
            pinned_approver_keys=pinned, verification_time="2026-12-26T11:00:00Z",
        )
    duplicate = signed(item, [signers[0], signers[0]])
    with pytest.raises(TransparencyTrustPolicyError, match="duplicate"):
        verify_transparency_trust_policy(
            item, duplicate, expected_policy_id="prod-transparency-policy",
            pinned_approver_keys=pinned, verification_time="2026-12-26T11:00:00Z",
        )



def test_policy_cannot_lower_verifier_pinned_minimum_threshold():
    signers, pinned = approvers()
    item = policy()
    item["approver_threshold"] = 1
    with pytest.raises(TransparencyTrustPolicyError, match="insufficient"):
        verify_transparency_trust_policy(
            item, signed(item, signers[:1]), expected_policy_id="prod-transparency-policy",
            pinned_approver_keys=pinned, required_approver_threshold=2,
            verification_time="2026-12-26T11:00:00Z",
        )

def test_unknown_approver_and_tampered_signature_fail_closed():
    signers, pinned = approvers()
    item = policy()
    bad = signed(item, signers[:2])
    bad[0]["signature"] = "00" * 64
    with pytest.raises(TransparencyTrustPolicyError, match="verification failed"):
        verify_transparency_trust_policy(
            item, bad, expected_policy_id="prod-transparency-policy",
            pinned_approver_keys=pinned, verification_time="2026-12-26T11:00:00Z",
        )
    unknown_private, _ = key(b"z")
    with pytest.raises(TransparencyTrustPolicyError, match="unknown approver"):
        verify_transparency_trust_policy(
            item, signed(item, [("intruder", unknown_private)]),
            expected_policy_id="prod-transparency-policy",
            pinned_approver_keys=pinned, verification_time="2026-12-26T11:00:00Z",
        )


def test_policy_chain_requires_exact_next_sequence_and_predecessor_digest():
    signers, pinned = approvers()
    first = policy()
    first_digest = trust_policy_digest(first)
    second = policy(sequence=2, previous=first_digest)
    verify_transparency_trust_policy(
        second, signed(second, signers[:2]), expected_policy_id="prod-transparency-policy",
        pinned_approver_keys=pinned, previous_sequence=1,
        previous_policy_sha256=first_digest, verification_time="2026-12-26T11:00:00Z",
    )
    with pytest.raises(TransparencyTrustPolicyError, match="sequence"):
        verify_transparency_trust_policy(
            second, signed(second, signers[:2]), expected_policy_id="prod-transparency-policy",
            pinned_approver_keys=pinned, previous_sequence=0,
            verification_time="2026-12-26T11:00:00Z",
        )
    with pytest.raises(TransparencyTrustPolicyError, match="predecessor"):
        verify_transparency_trust_policy(
            second, signed(second, signers[:2]), expected_policy_id="prod-transparency-policy",
            pinned_approver_keys=pinned, previous_sequence=1,
            previous_policy_sha256="ff" * 32, verification_time="2026-12-26T11:00:00Z",
        )


@pytest.mark.parametrize("now,match", [
    ("2026-12-25T00:00:00Z", "not yet valid"),
    ("2027-01-26T00:00:00Z", "expired"),
])
def test_expired_or_not_yet_valid_policy_is_rejected(now, match):
    signers, pinned = approvers()
    item = policy()
    with pytest.raises(TransparencyTrustPolicyError, match=match):
        verify_transparency_trust_policy(
            item, signed(item, signers[:2]), expected_policy_id="prod-transparency-policy",
            pinned_approver_keys=pinned, verification_time=now,
        )


def test_exact_schema_and_key_record_validation_fail_closed():
    signers, pinned = approvers()
    item = policy()
    item["unexpected"] = True
    with pytest.raises(TransparencyTrustPolicyError, match="exact schema"):
        verify_transparency_trust_policy(
            item, signed(policy(), signers[:2]), expected_policy_id="prod-transparency-policy",
            pinned_approver_keys=pinned, verification_time="2026-12-26T11:00:00Z",
        )
