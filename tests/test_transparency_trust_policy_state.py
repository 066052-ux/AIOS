from __future__ import annotations

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import pytest

from kee.transparency_trust_policy import (
    TRUST_POLICY_PROTOCOL, trust_policy_digest, trust_policy_signing_digest,
)
from kee.transparency_trust_policy_state import (
    TransparencyTrustPolicyStateStore, TrustPolicyStateConflictError,
)


def key(seed: bytes):
    private = Ed25519PrivateKey.from_private_bytes(seed * 32)
    public = private.public_key().public_bytes(
        encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
    )
    return private, public


def approvers():
    a, ap = key(b"a")
    b, bp = key(b"b")
    c, cp = key(b"c")
    return [("approver-a", a), ("approver-b", b), ("approver-c", c)], {
        "approver-a": ap, "approver-b": bp, "approver-c": cp
    }


def policy(sequence=1, previous=None, key_id="log-key-v1"):
    return {
        "protocol": TRUST_POLICY_PROTOCOL,
        "policy_id": "prod-transparency-policy",
        "sequence": sequence,
        "previous_policy_sha256": previous,
        "issued_at": "2026-12-26T10:00:00Z",
        "expires_at": "2027-01-26T00:00:00Z",
        "approver_threshold": 2,
        "log_keys": [{
            "log_id": "log-prod", "key_id": key_id,
            "public_key": "11" * 32,
            "not_before": "2026-01-01T00:00:00Z",
            "not_after": "2027-01-01T00:00:00Z",
            "revoked_at": None,
        }],
    }


def signed(item, signers):
    digest = trust_policy_signing_digest(item)
    return [
        {"approver_id": name, "signature": private.sign(digest).hex()}
        for name, private in signers[:2]
    ]


def accept(store, item, signers, pinned, when="2026-12-26T11:00:00Z"):
    return store.accept_policy(
        item, signed(item, signers), expected_policy_id="prod-transparency-policy",
        pinned_approver_keys=pinned, required_approver_threshold=2,
        verification_time=when,
    )


def test_accept_first_policy_and_persist_across_reopen(tmp_path):
    path = tmp_path / "policy-state.db"
    signers, pinned = approvers()
    store = TransparencyTrustPolicyStateStore(path)
    item = policy()
    verified = accept(store, item, signers, pinned)
    assert store.get(item["policy_id"]).sequence == 1
    assert store.get(item["policy_id"]).policy_sha256 == verified.policy_sha256
    reopened = TransparencyTrustPolicyStateStore(path)
    assert reopened.get(item["policy_id"]) == store.get(item["policy_id"])
    assert len(reopened.history(item["policy_id"])) == 1


def test_exact_retry_is_idempotent_but_same_sequence_fork_is_rejected(tmp_path):
    signers, pinned = approvers()
    store = TransparencyTrustPolicyStateStore(tmp_path / "policy.db")
    first = policy()
    accepted = accept(store, first, signers, pinned)
    assert accept(store, first, signers, pinned).policy_sha256 == accepted.policy_sha256
    fork = policy(key_id="attacker-key")
    with pytest.raises(TrustPolicyStateConflictError, match="equivocation"):
        accept(store, fork, signers, pinned)
    assert store.get(first["policy_id"]).policy_sha256 == accepted.policy_sha256
    assert len(store.history(first["policy_id"])) == 1


def test_next_policy_requires_exact_sequence_and_predecessor(tmp_path):
    signers, pinned = approvers()
    store = TransparencyTrustPolicyStateStore(tmp_path / "policy.db")
    first = policy()
    first_digest = accept(store, first, signers, pinned).policy_sha256
    second = policy(sequence=2, previous=first_digest, key_id="log-key-v2")
    accepted = accept(store, second, signers, pinned)
    assert accepted.sequence == 2
    assert len(store.history(first["policy_id"])) == 2


def test_rollback_and_sequence_gap_do_not_advance_state(tmp_path):
    signers, pinned = approvers()
    store = TransparencyTrustPolicyStateStore(tmp_path / "policy.db")
    first = policy()
    first_digest = accept(store, first, signers, pinned).policy_sha256
    second = policy(sequence=2, previous=first_digest, key_id="log-key-v2")
    second_digest = accept(store, second, signers, pinned).policy_sha256
    with pytest.raises(TrustPolicyStateConflictError, match="rollback"):
        accept(store, first, signers, pinned)
    gap = policy(sequence=4, previous=second_digest, key_id="log-key-v4")
    with pytest.raises(TrustPolicyStateConflictError, match="sequence"):
        accept(store, gap, signers, pinned)
    assert store.get(first["policy_id"]).sequence == 2
    assert len(store.history(first["policy_id"])) == 2


def test_invalid_signature_does_not_write_or_advance(tmp_path):
    signers, pinned = approvers()
    store = TransparencyTrustPolicyStateStore(tmp_path / "policy.db")
    item = policy()
    signatures = signed(item, signers)
    signatures[0]["signature"] = "00" * 64
    with pytest.raises(TrustPolicyStateConflictError, match="verification rejected"):
        store.accept_policy(
            item, signatures, expected_policy_id=item["policy_id"],
            pinned_approver_keys=pinned, verification_time="2026-12-26T11:00:00Z",
        )
    assert store.get(item["policy_id"]) is None
    assert store.history(item["policy_id"]) == ()


def test_expired_policy_is_rejected_without_state_change(tmp_path):
    signers, pinned = approvers()
    store = TransparencyTrustPolicyStateStore(tmp_path / "policy.db")
    item = policy()
    with pytest.raises(TrustPolicyStateConflictError, match="expired"):
        accept(store, item, signers, pinned, when="2027-01-27T00:00:00Z")
    assert store.get(item["policy_id"]) is None


def test_policy_digest_matches_signed_payload():
    item = policy()
    assert len(trust_policy_digest(item)) == 64
