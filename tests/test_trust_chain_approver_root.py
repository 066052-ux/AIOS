from __future__ import annotations

from hashlib import sha256

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import pytest

from kee.anchor_protocol import canonical_json
from kee.approver_root_rotation import (
    APPROVER_ROOT_ROTATION_PROTOCOL,
    approver_root_digest,
    approver_root_signing_digest,
    approver_root_transition_digest,
)
from kee.trust_chain import TrustChainError, verify_approver_root_chain


def key(seed: str):
    private = Ed25519PrivateKey.from_private_bytes(sha256(seed.encode("utf-8")).digest())
    public = private.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return private, public


def make_root(prefix: str):
    result = {}
    private = {}
    for suffix in ("a", "b", "c"):
        identity = f"{prefix}-{suffix}"
        signer, public = key(identity)
        result[identity] = public
        private[identity] = signer
    return result, private


def make_transition(old_root, new_root, sequence, previous_digest, policy_id="policy-prod", threshold=2):
    return {
        "protocol": APPROVER_ROOT_ROTATION_PROTOCOL,
        "policy_id": policy_id,
        "sequence": sequence,
        "previous_transition_sha256": previous_digest,
        "issued_at": "2026-12-26T10:00:00Z",
        "expires_at": "2027-01-26T00:00:00Z",
        "old_root_sha256": approver_root_digest(old_root),
        "new_root_threshold": threshold,
        "new_approvers": [
            {"approver_id": identity, "public_key": public.hex()}
            for identity, public in sorted(new_root.items())
        ],
    }


def make_record(transition, old_private, new_private, old_ids=None, new_ids=None):
    old_ids = old_ids or sorted(old_private)[:2]
    new_ids = new_ids or sorted(new_private)[:2]
    digest = approver_root_signing_digest(transition)
    signatures = [
        {
            "role": "old",
            "approver_id": identity,
            "signature": old_private[identity].sign(digest).hex(),
        }
        for identity in old_ids
    ] + [
        {
            "role": "new",
            "approver_id": identity,
            "signature": new_private[identity].sign(digest).hex(),
        }
        for identity in new_ids
    ]
    return canonical_json(transition), canonical_json(signatures)


def test_reconstructs_multi_generation_approver_root_from_external_genesis():
    initial, initial_private = make_root("initial")
    second, second_private = make_root("second")
    third, third_private = make_root("third")

    first = make_transition(initial, second, 1, None)
    first_record = make_record(first, initial_private, second_private)
    first_digest = approver_root_transition_digest(first)
    second_transition = make_transition(second, third, 2, first_digest)
    second_record = make_record(second_transition, second_private, third_private)

    verified = verify_approver_root_chain(
        [first_record, second_record],
        expected_policy_id="policy-prod",
        initial_approver_keys=initial,
        initial_root_threshold=2,
        initial_generation=1,
        expected_generation=3,
        expected_root_sha256=approver_root_digest(third),
        verification_time="2026-12-26T12:00:00Z",
        minimum_threshold=2,
    )

    assert verified.policy_id == "policy-prod"
    assert verified.generation == 3
    assert verified.root_sha256 == approver_root_digest(third)
    assert verified.root_threshold == 2
    assert dict(verified.approver_keys) == third
    assert len(verified.transition_sha256s) == 2


def test_accepts_pinned_genesis_without_rotation_when_bundle_matches():
    initial, _ = make_root("initial")
    verified = verify_approver_root_chain(
        [],
        expected_policy_id="policy-prod",
        initial_approver_keys=initial,
        initial_root_threshold=2,
        initial_generation=1,
        expected_generation=1,
        expected_root_sha256=approver_root_digest(initial),
        verification_time="2026-12-26T12:00:00Z",
        minimum_threshold=2,
    )
    assert verified.generation == 1
    assert dict(verified.approver_keys) == initial


def test_rejects_bundle_generation_or_digest_not_reconstructed_from_chain():
    initial, initial_private = make_root("initial")
    second, second_private = make_root("second")
    transition = make_transition(initial, second, 1, None)
    record = make_record(transition, initial_private, second_private)

    with pytest.raises(TrustChainError, match="generation"):
        verify_approver_root_chain(
            [record],
            expected_policy_id="policy-prod",
            initial_approver_keys=initial,
            initial_root_threshold=2,
            initial_generation=1,
            expected_generation=1,
            expected_root_sha256=approver_root_digest(second),
            verification_time="2026-12-26T12:00:00Z",
        )
    with pytest.raises(TrustChainError, match="digest"):
        verify_approver_root_chain(
            [record],
            expected_policy_id="policy-prod",
            initial_approver_keys=initial,
            initial_root_threshold=2,
            initial_generation=1,
            expected_generation=2,
            expected_root_sha256="ff" * 32,
            verification_time="2026-12-26T12:00:00Z",
        )


def test_rejects_key_material_reused_from_any_historical_root():
    initial, initial_private = make_root("initial")
    second, second_private = make_root("second")
    # The third root reintroduces a key from the genesis root. It is not
    # present in the immediately preceding root, so adjacent-only checks miss it.
    third = {
        "initial-a": initial["initial-a"],
        "third-b": key("third-b")[1],
        "third-c": key("third-c")[1],
    }
    third_private = {
        "initial-a": initial_private["initial-a"],
        "third-b": key("third-b")[0],
        "third-c": key("third-c")[0],
    }
    first = make_transition(initial, second, 1, None)
    first_record = make_record(first, initial_private, second_private)
    second_transition = make_transition(
        second, third, 2, approver_root_transition_digest(first)
    )
    second_record = make_record(second_transition, second_private, third_private)

    with pytest.raises(TrustChainError, match="reuses key material"):
        verify_approver_root_chain(
            [first_record, second_record],
            expected_policy_id="policy-prod",
            initial_approver_keys=initial,
            initial_root_threshold=2,
            initial_generation=1,
            expected_generation=3,
            expected_root_sha256=approver_root_digest(third),
            verification_time="2026-12-26T12:00:00Z",
        )


def test_rejects_threshold_downgrade_below_verifier_minimum():
    initial, initial_private = make_root("initial")
    second, second_private = make_root("second")
    transition = make_transition(initial, second, 1, None, threshold=1)
    record = make_record(
        transition, initial_private, second_private,
        old_ids=sorted(initial_private)[:2], new_ids=sorted(second_private)[:1],
    )

    with pytest.raises(TrustChainError, match="lowers threshold"):
        verify_approver_root_chain(
            [record],
            expected_policy_id="policy-prod",
            initial_approver_keys=initial,
            initial_root_threshold=2,
            initial_generation=1,
            expected_generation=2,
            expected_root_sha256=approver_root_digest(second),
            verification_time="2026-12-26T12:00:00Z",
            minimum_threshold=2,
        )


def test_rejects_noncanonical_transition_or_signature_bytes():
    initial, initial_private = make_root("initial")
    second, second_private = make_root("second")
    transition = make_transition(initial, second, 1, None)
    payload, signatures = make_record(transition, initial_private, second_private)

    with pytest.raises(TrustChainError, match="not canonical"):
        verify_approver_root_chain(
            [(payload + b" ", signatures)],
            expected_policy_id="policy-prod",
            initial_approver_keys=initial,
            initial_root_threshold=2,
            initial_generation=1,
            expected_generation=2,
            expected_root_sha256=approver_root_digest(second),
            verification_time="2026-12-26T12:00:00Z",
        )
    with pytest.raises(TrustChainError, match="not canonical"):
        verify_approver_root_chain(
            [(payload, signatures + b" ")],
            expected_policy_id="policy-prod",
            initial_approver_keys=initial,
            initial_root_threshold=2,
            initial_generation=1,
            expected_generation=2,
            expected_root_sha256=approver_root_digest(second),
            verification_time="2026-12-26T12:00:00Z",
        )


def test_rejects_wrong_policy_and_insufficient_dual_control_signatures():
    initial, initial_private = make_root("initial")
    second, second_private = make_root("second")
    transition = make_transition(initial, second, 1, None, policy_id="other-policy")
    record = make_record(transition, initial_private, second_private)

    with pytest.raises(TrustChainError, match="unexpected policy"):
        verify_approver_root_chain(
            [record],
            expected_policy_id="policy-prod",
            initial_approver_keys=initial,
            initial_root_threshold=2,
            initial_generation=1,
            expected_generation=2,
            expected_root_sha256=approver_root_digest(second),
            verification_time="2026-12-26T12:00:00Z",
        )

    transition = make_transition(initial, second, 1, None)
    record = make_record(
        transition, initial_private, second_private,
        old_ids=sorted(initial_private)[:1], new_ids=sorted(second_private)[:2],
    )
    with pytest.raises(TrustChainError, match="insufficient old-root"):
        verify_approver_root_chain(
            [record],
            expected_policy_id="policy-prod",
            initial_approver_keys=initial,
            initial_root_threshold=2,
            initial_generation=1,
            expected_generation=2,
            expected_root_sha256=approver_root_digest(second),
            verification_time="2026-12-26T12:00:00Z",
        )
