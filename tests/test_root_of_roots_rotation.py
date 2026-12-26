from __future__ import annotations

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import pytest

from kee.root_of_roots_rotation import (
    ROOT_OF_ROOTS_ROTATION_PROTOCOL,
    RootOfRootsRotationError,
    root_of_roots_keyset_digest,
    root_of_roots_signing_digest, root_of_roots_transition_digest,
    verify_root_of_roots_chain,
)


def key(seed: bytes):
    private = Ed25519PrivateKey.from_private_bytes(seed * 32)
    public = private.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return private, public


def roots():
    old_private = {name: key(seed)[0] for name, seed in (
        ("root-a", b"a"), ("root-b", b"b"), ("root-c", b"c")
    )}
    old_public = {name: private.public_key().public_bytes(
        encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
    ) for name, private in old_private.items()}
    new_private = {name: key(seed)[0] for name, seed in (
        ("root-x", b"x"), ("root-y", b"y"), ("root-z", b"z")
    )}
    new_public = {name: private.public_key().public_bytes(
        encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
    ) for name, private in new_private.items()}
    return old_private, old_public, new_private, new_public


def transition(old, new, sequence=1, previous=None, threshold=2):
    return {
        "protocol": ROOT_OF_ROOTS_ROTATION_PROTOCOL,
        "root_id": "kee-global-root",
        "sequence": sequence,
        "previous_transition_sha256": previous,
        "issued_at": "2026-12-26T10:00:00Z",
        "expires_at": "2027-01-26T00:00:00Z",
        "old_root_sha256": root_of_roots_keyset_digest(old),
        "new_root_threshold": threshold,
        "new_signers": [
            {"root_signer_id": name, "public_key": public.hex()}
            for name, public in sorted(new.items())
        ],
    }


def signatures(item, old_private, new_private):
    digest = root_of_roots_signing_digest(item)
    return (
        [{"role": "old", "root_signer_id": name,
          "signature": old_private[name].sign(digest).hex()}
         for name in sorted(old_private)[:2]]
        + [{"role": "new", "root_signer_id": name,
            "signature": new_private[name].sign(digest).hex()}
           for name in sorted(new_private)[:2]]
    )


def test_root_of_roots_rotation_requires_dual_threshold_and_reconstructs_generation():
    old_private, old_public, new_private, new_public = roots()
    item = transition(old_public, new_public)
    sigs = signatures(item, old_private, new_private)
    verified = verify_root_of_roots_chain(
        [(item, sigs)],
        root_id="kee-global-root",
        initial_signer_keys=old_public,
        initial_root_threshold=2,
        initial_generation=1,
        expected_generation=2,
        expected_root_sha256=root_of_roots_keyset_digest(new_public),
        verification_time="2026-12-26T12:00:00Z",
        minimum_threshold=2,
    )
    assert verified.generation == 2
    assert verified.root_sha256 == root_of_roots_keyset_digest(new_public)
    assert dict(verified.signer_keys) == new_public
    assert verified.root_threshold == 2


def test_root_of_roots_rejects_missing_old_or_new_quorum():
    old_private, old_public, new_private, new_public = roots()
    item = transition(old_public, new_public)
    digest = root_of_roots_signing_digest(item)
    old_only = [
        {"role": "old", "root_signer_id": name,
         "signature": old_private[name].sign(digest).hex()}
        for name in ("root-a", "root-b")
    ]
    with pytest.raises(RootOfRootsRotationError, match="new Root-of-Roots acceptance"):
        verify_root_of_roots_chain(
            [(item, old_only)], root_id="kee-global-root",
            initial_signer_keys=old_public, initial_root_threshold=2,
            initial_generation=1, expected_generation=2,
            expected_root_sha256=root_of_roots_keyset_digest(new_public),
            verification_time="2026-12-26T12:00:00Z", minimum_threshold=2,
        )
    new_only = [
        {"role": "new", "root_signer_id": name,
         "signature": new_private[name].sign(digest).hex()}
        for name in ("root-x", "root-y")
    ]
    with pytest.raises(RootOfRootsRotationError, match="old Root-of-Roots approval"):
        verify_root_of_roots_chain(
            [(item, new_only)], root_id="kee-global-root",
            initial_signer_keys=old_public, initial_root_threshold=2,
            initial_generation=1, expected_generation=2,
            expected_root_sha256=root_of_roots_keyset_digest(new_public),
            verification_time="2026-12-26T12:00:00Z", minimum_threshold=2,
        )


def test_root_of_roots_rejects_wrong_pin_gap_and_predecessor():
    old_private, old_public, new_private, new_public = roots()
    item = transition(old_public, new_public, sequence=2)
    sigs = signatures(item, old_private, new_private)
    with pytest.raises(RootOfRootsRotationError, match="initial Root-of-Roots transition"):
        verify_root_of_roots_chain(
            [(item, sigs)], root_id="kee-global-root",
            initial_signer_keys=old_public, initial_root_threshold=2,
            initial_generation=1, expected_generation=2,
            expected_root_sha256=root_of_roots_keyset_digest(new_public),
            verification_time="2026-12-26T12:00:00Z",
        )
    item = transition(old_public, new_public)
    sigs = signatures(item, old_private, new_private)
    with pytest.raises(RootOfRootsRotationError, match="digest does not match"):
        verify_root_of_roots_chain(
            [(item, sigs)], root_id="kee-global-root",
            initial_signer_keys=old_public, initial_root_threshold=2,
            initial_generation=1, expected_generation=2,
            expected_root_sha256="ff" * 32,
            verification_time="2026-12-26T12:00:00Z",
        )


def test_root_of_roots_rejects_key_reuse_across_generations():
    old_private, old_public, new_private, new_public = roots()
    first = transition(old_public, new_public)
    first_signatures = signatures(first, old_private, new_private)
    third_private = {name: key(seed)[0] for name, seed in (
        ("third-a", b"1"), ("third-b", b"2"), ("third-c", b"3")
    )}
    third_public = {name: private.public_key().public_bytes(
        encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
    ) for name, private in third_private.items()}
    # Re-introduce a key from the first generation under a new identity.
    third_private["third-c"] = old_private["root-c"]
    third_public["third-c"] = old_public["root-c"]
    third = transition(new_public, third_public, sequence=2,
                       previous=root_of_roots_transition_digest(first))
    third_signatures = signatures(third, new_private, third_private)
    with pytest.raises(RootOfRootsRotationError, match="historical key material"):
        verify_root_of_roots_chain(
            [(first, first_signatures), (third, third_signatures)],
            root_id="kee-global-root",
            initial_signer_keys=old_public, initial_root_threshold=2,
            initial_generation=1, expected_generation=3,
            expected_root_sha256=root_of_roots_keyset_digest(third_public),
            verification_time="2026-12-26T12:00:00Z", minimum_threshold=2,
        )


def test_root_of_roots_rejects_expired_and_threshold_downgrade():
    old_private, old_public, new_private, new_public = roots()
    expired = transition(old_public, new_public)
    expired["expires_at"] = "2026-12-26T11:00:00Z"
    expired_signatures = signatures(expired, old_private, new_private)
    with pytest.raises(RootOfRootsRotationError, match="expired"):
        verify_root_of_roots_chain(
            [(expired, expired_signatures)], root_id="kee-global-root",
            initial_signer_keys=old_public, initial_root_threshold=2,
            initial_generation=1, expected_generation=2,
            expected_root_sha256=root_of_roots_keyset_digest(new_public),
            verification_time="2026-12-26T12:00:00Z", minimum_threshold=2,
        )
    downgrade = transition(old_public, new_public, threshold=1)
    downgrade_signatures = signatures(downgrade, old_private, new_private)
    with pytest.raises(RootOfRootsRotationError, match="below verifier minimum"):
        verify_root_of_roots_chain(
            [(downgrade, downgrade_signatures)], root_id="kee-global-root",
            initial_signer_keys=old_public, initial_root_threshold=2,
            initial_generation=1, expected_generation=2,
            expected_root_sha256=root_of_roots_keyset_digest(new_public),
            verification_time="2026-12-26T12:00:00Z", minimum_threshold=2,
        )


def test_root_of_roots_chain_revalidates_historical_transition_at_acceptance_time():
    old_private, old_public, new_private, new_public = roots()
    historical = transition(old_public, new_public)
    historical["expires_at"] = "2026-12-26T11:00:00Z"
    historical_signatures = signatures(historical, old_private, new_private)

    verified = verify_root_of_roots_chain(
        [(historical, historical_signatures)],
        root_id="kee-global-root",
        initial_signer_keys=old_public,
        initial_root_threshold=2,
        initial_generation=1,
        expected_generation=2,
        expected_root_sha256=root_of_roots_keyset_digest(new_public),
        verification_time="2026-12-26T12:00:00Z",
        minimum_threshold=2,
        transition_verification_times=("2026-12-26T10:30:00Z",),
    )
    assert verified.generation == 2
    assert verified.root_sha256 == root_of_roots_keyset_digest(new_public)
