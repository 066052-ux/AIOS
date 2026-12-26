from __future__ import annotations

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import pytest

from kee.approver_root_rotation import (
    APPROVER_ROOT_ROTATION_PROTOCOL, ApproverRootRotationError,
    approver_root_digest, approver_root_signing_digest,
    verify_approver_root_transition,
)


def key(seed: bytes):
    private = Ed25519PrivateKey.from_private_bytes(seed * 32)
    public = private.public_key().public_bytes(
        encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
    )
    return private, public


def roots():
    a, ap = key(b"a")
    b, bp = key(b"b")
    c, cp = key(b"c")
    x, xp = key(b"x")
    y, yp = key(b"y")
    z, zp = key(b"z")
    old = {"old-a": ap, "old-b": bp, "old-c": cp}
    new = {"new-x": xp, "new-y": yp, "new-z": zp}
    return old, new, {
        "old-a": a, "old-b": b, "old-c": c,
        "new-x": x, "new-y": y, "new-z": z,
    }


def transition(old, new, sequence=1, previous=None, new_threshold=2):
    return {
        "protocol": APPROVER_ROOT_ROTATION_PROTOCOL,
        "policy_id": "prod-transparency-policy",
        "sequence": sequence,
        "previous_transition_sha256": previous,
        "issued_at": "2026-12-26T10:00:00Z",
        "expires_at": "2027-01-26T00:00:00Z",
        "old_root_sha256": approver_root_digest(old),
        "new_root_threshold": new_threshold,
        "new_approvers": [
            {"approver_id": name, "public_key": public.hex()}
            for name, public in new.items()
        ],
    }


def signed(item, private_keys, role, identities):
    digest = approver_root_signing_digest(item)
    return [
        {"role": role, "approver_id": name,
         "signature": private_keys[name].sign(digest).hex()}
        for name in identities
    ]


def verify(item, sigs, old, when="2026-12-26T11:00:00Z", **kwargs):
    _, _, private = roots()
    return verify_approver_root_transition(
        item, sigs, expected_policy_id="prod-transparency-policy",
        current_approver_keys=old, current_root_threshold=2,
        verification_time=when, **kwargs,
    )


def test_rotation_requires_old_quorum_and_new_root_acceptance():
    old, new, private = roots()
    item = transition(old, new)
    sigs = signed(item, private, "old", ["old-a", "old-b"])
    sigs += signed(item, private, "new", ["new-x", "new-y"])
    verified = verify(item, sigs, old)
    assert verified.new_root_sha256 == approver_root_digest(new)
    assert verified.new_root_threshold == 2
    assert verified.old_approver_ids == ("old-a", "old-b")
    assert verified.new_approver_ids == ("new-x", "new-y")
    assert dict(verified.new_approver_keys) == new


def test_old_root_approval_alone_or_new_root_acceptance_alone_is_insufficient():
    old, new, private = roots()
    item = transition(old, new)
    old_only = signed(item, private, "old", ["old-a", "old-b"])
    with pytest.raises(ApproverRootRotationError, match="new-root"):
        verify(item, old_only, old)
    new_only = signed(item, private, "new", ["new-x", "new-y"])
    with pytest.raises(ApproverRootRotationError, match="old-root"):
        verify(item, new_only, old)


def test_transition_must_bind_exact_pinned_old_root():
    old, new, private = roots()
    item = transition(old, new)
    item["old_root_sha256"] = "ff" * 32
    sigs = signed(item, private, "old", ["old-a", "old-b"])
    sigs += signed(item, private, "new", ["new-x", "new-y"])
    with pytest.raises(ApproverRootRotationError, match="old root digest"):
        verify(item, sigs, old)


def test_sequence_and_predecessor_high_water_are_enforced():
    old, new, private = roots()
    first = transition(old, new)
    first_sigs = signed(first, private, "old", ["old-a", "old-b"])
    first_sigs += signed(first, private, "new", ["new-x", "new-y"])
    verified = verify(first, first_sigs, old)
    second = transition(old, new, sequence=2, previous=verified.transition_sha256)
    second_sigs = signed(second, private, "old", ["old-a", "old-b"])
    second_sigs += signed(second, private, "new", ["new-x", "new-y"])
    verify(second, second_sigs, old, previous_sequence=1,
           previous_transition_sha256=verified.transition_sha256)
    with pytest.raises(ApproverRootRotationError, match="sequence"):
        verify(second, second_sigs, old)
    with pytest.raises(ApproverRootRotationError, match="predecessor"):
        verify(second, second_sigs, old, previous_sequence=1,
               previous_transition_sha256="ee" * 32)


def test_duplicate_signatures_unknown_signers_and_tampering_fail_closed():
    old, new, private = roots()
    item = transition(old, new)
    sigs = signed(item, private, "old", ["old-a", "old-a"])
    sigs += signed(item, private, "new", ["new-x", "new-y"])
    with pytest.raises(ApproverRootRotationError, match="duplicate"):
        verify(item, sigs, old)
    sigs = signed(item, private, "old", ["old-a", "old-b"])
    sigs += signed(item, private, "new", ["new-x", "new-y"])
    sigs[0]["signature"] = "00" * 64
    with pytest.raises(ApproverRootRotationError, match="verification failed"):
        verify(item, sigs, old)



def test_new_root_must_have_disjoint_key_material_and_canonical_order():
    old, new, private = roots()
    overlapping = dict(new)
    overlapping = {"new-a": old["old-a"], **new}
    item = transition(old, overlapping)
    with pytest.raises(ApproverRootRotationError, match="distinct from the current root"):
        verify(item, [], old)
    unsorted = transition(old, new)
    unsorted["new_approvers"].reverse()
    with pytest.raises(ApproverRootRotationError, match="sorted by identity"):
        verify(unsorted, [], old)

def test_expired_transition_and_duplicate_new_key_material_are_rejected():
    old, new, private = roots()
    item = transition(old, new)
    sigs = signed(item, private, "old", ["old-a", "old-b"])
    sigs += signed(item, private, "new", ["new-x", "new-y"])
    with pytest.raises(ApproverRootRotationError, match="expired"):
        verify(item, sigs, old, when="2027-01-27T00:00:00Z")
    duplicate = transition(old, new)
    duplicate["new_approvers"][1]["public_key"] = duplicate["new_approvers"][0]["public_key"]
    with pytest.raises(ApproverRootRotationError, match="duplicate new approver key"):
        verify(duplicate, [], old)
