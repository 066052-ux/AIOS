from __future__ import annotations

import sqlite3

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import pytest

from kee.root_of_roots_rotation import (
    ROOT_OF_ROOTS_ROTATION_PROTOCOL,
    root_of_roots_keyset_digest,
    root_of_roots_signing_digest, root_of_roots_transition_digest,
)
from kee.root_of_roots_state import (
    RootOfRootsStateConflictError,
    RootOfRootsStateError,
    RootOfRootsStateStore,
)


def key(seed: bytes):
    private = Ed25519PrivateKey.from_private_bytes(seed * 32)
    public = private.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return private, public


def root_set(prefix: str, seeds: tuple[bytes, bytes, bytes]):
    private = {}
    public = {}
    for suffix, seed in zip(("a", "b", "c"), seeds):
        signer_id = f"{prefix}-{suffix}"
        private[signer_id], public[signer_id] = key(seed)
    return private, public


def make_transition(old_keys, new_keys, *, sequence=1, previous=None, threshold=2):
    return {
        "protocol": ROOT_OF_ROOTS_ROTATION_PROTOCOL,
        "root_id": "root-prod",
        "sequence": sequence,
        "previous_transition_sha256": previous,
        "issued_at": "2026-12-26T10:00:00Z",
        "expires_at": "2027-01-26T00:00:00Z",
        "old_root_sha256": root_of_roots_keyset_digest(old_keys),
        "new_root_threshold": threshold,
        "new_signers": [
            {"root_signer_id": signer_id, "public_key": public_key.hex()}
            for signer_id, public_key in sorted(new_keys.items())
        ],
    }


def make_signatures(transition, old_private, new_private):
    message = root_of_roots_signing_digest(transition)
    return (
        [{"role": "old", "root_signer_id": signer_id,
          "signature": old_private[signer_id].sign(message).hex()}
         for signer_id in sorted(old_private)[:2]]
        + [{"role": "new", "root_signer_id": signer_id,
            "signature": new_private[signer_id].sign(message).hex()}
           for signer_id in sorted(new_private)[:2]]
    )


def setup_roots():
    old_private, old_keys = root_set("old", (b"a", b"b", b"c"))
    new_private, new_keys = root_set("new", (b"x", b"y", b"z"))
    transition = make_transition(old_keys, new_keys)
    signatures = make_signatures(transition, old_private, new_private)
    return old_private, old_keys, new_private, new_keys, transition, signatures


def test_bootstrap_then_accept_transition_persists_root_and_history(tmp_path):
    store = RootOfRootsStateStore(tmp_path / "root-state.db")
    old_private, old_keys, _, new_keys, transition, signatures = setup_roots()
    digest = root_of_roots_keyset_digest(old_keys)

    assert store.bootstrap(
        root_id="root-prod", signer_keys=old_keys, threshold=2,
        generation=7, pinned_sha256=digest,
        accepted_at="2026-12-26T09:00:00Z",
    ) == "bootstrapped"
    assert store.bootstrap(
        root_id="root-prod", signer_keys=old_keys, threshold=2,
        generation=7, pinned_sha256=digest,
        accepted_at="2026-12-26T09:00:00Z",
    ) == "already_bootstrapped"

    verified = store.accept_transition(
        transition, signatures,
        expected_root_id="root-prod",
        verification_time="2026-12-26T12:00:00Z",
        minimum_threshold=2,
    )
    state = store.get("root-prod")
    assert verified.new_root_sha256 == root_of_roots_keyset_digest(new_keys)
    assert state.sequence == 1
    assert state.generation == 8
    assert state.root_sha256 == verified.new_root_sha256
    assert state.root_threshold == 2
    assert len(store.history("root-prod")) == 1


def test_first_transition_requires_external_genesis_pin_and_persists_it(tmp_path):
    store = RootOfRootsStateStore(tmp_path / "root-state.db")
    _, old_keys, _, new_keys, transition, signatures = setup_roots()

    with pytest.raises(RootOfRootsStateError, match="out-of-band genesis"):
        store.accept_transition(
            transition, signatures, expected_root_id="root-prod",
            verification_time="2026-12-26T12:00:00Z",
        )

    verified = store.accept_transition(
        transition, signatures,
        expected_root_id="root-prod",
        verification_time="2026-12-26T12:00:00Z",
        initial_signer_keys=old_keys,
        initial_root_threshold=2,
        initial_generation=4,
        minimum_threshold=2,
    )
    assert verified.new_root_sha256 == root_of_roots_keyset_digest(new_keys)
    assert store.get("root-prod").generation == 5


def test_exact_transition_retry_is_reverified_and_idempotent(tmp_path):
    store = RootOfRootsStateStore(tmp_path / "root-state.db")
    _, old_keys, _, _, transition, signatures = setup_roots()
    store.accept_transition(
        transition, signatures, expected_root_id="root-prod",
        verification_time="2026-12-26T12:00:00Z",
        initial_signer_keys=old_keys, initial_root_threshold=2,
        initial_generation=1, minimum_threshold=2,
    )
    first_state = store.get("root-prod")
    first_history = store.history("root-prod")

    retried = store.accept_transition(
        transition, signatures, expected_root_id="root-prod",
        verification_time="2026-12-26T12:01:00Z",
        minimum_threshold=2,
    )
    assert retried.transition_sha256 == first_state.transition_sha256
    assert store.get("root-prod").root_sha256 == first_state.root_sha256
    assert store.history("root-prod") == first_history


def test_same_sequence_fork_and_rollback_are_rejected_without_mutation(tmp_path):
    store = RootOfRootsStateStore(tmp_path / "root-state.db")
    old_private, old_keys, new_private, new_keys, first, first_signatures = setup_roots()
    store.accept_transition(
        first, first_signatures, expected_root_id="root-prod",
        verification_time="2026-12-26T12:00:00Z",
        initial_signer_keys=old_keys, initial_root_threshold=2,
        initial_generation=1, minimum_threshold=2,
    )
    accepted = store.get("root-prod")

    fork_private, fork_keys = root_set("fork", (b"1", b"2", b"3"))
    fork = make_transition(old_keys, fork_keys)
    fork_signatures = make_signatures(fork, old_private, fork_private)
    with pytest.raises(RootOfRootsStateConflictError, match="equivocation"):
        store.accept_transition(
            fork, fork_signatures, expected_root_id="root-prod",
            verification_time="2026-12-26T12:00:00Z",
            minimum_threshold=2,
        )
    assert store.get("root-prod") == accepted
    assert len(store.history("root-prod")) == 1

    third_private, third_keys = root_set("third", (b"4", b"5", b"6"))
    second = make_transition(
        new_keys, third_keys, sequence=2,
        previous=root_of_roots_transition_digest(first),
    )
    second_signatures = make_signatures(second, new_private, third_private)
    store.accept_transition(
        second, second_signatures, expected_root_id="root-prod",
        verification_time="2026-12-26T12:00:00Z",
        minimum_threshold=2,
    )
    advanced = store.get("root-prod")
    with pytest.raises(RootOfRootsStateConflictError, match="rollback"):
        store.accept_transition(
            first, first_signatures, expected_root_id="root-prod",
            verification_time="2026-12-26T12:00:00Z",
            minimum_threshold=2,
        )
    assert store.get("root-prod") == advanced
    assert len(store.history("root-prod")) == 2


def test_invalid_signature_and_sequence_gap_do_not_advance_state(tmp_path):
    store = RootOfRootsStateStore(tmp_path / "root-state.db")
    _, old_keys, _, _, first, signatures = setup_roots()
    invalid = [dict(item) for item in signatures]
    invalid[0]["signature"] = "00" * 64
    with pytest.raises(RootOfRootsStateConflictError, match="rejected"):
        store.accept_transition(
            first, invalid, expected_root_id="root-prod",
            verification_time="2026-12-26T12:00:00Z",
            initial_signer_keys=old_keys, initial_root_threshold=2,
            initial_generation=1, minimum_threshold=2,
        )
    assert store.get("root-prod") is None
    assert store.history("root-prod") == ()

    gap = make_transition(old_keys, root_set("gap", (b"4", b"5", b"6"))[1], sequence=2)
    gap_signatures = make_signatures(
        gap, setup_roots()[0], root_set("gap", (b"4", b"5", b"6"))[0]
    )
    with pytest.raises(RootOfRootsStateConflictError, match="rejected"):
        store.accept_transition(
            gap, gap_signatures, expected_root_id="root-prod",
            verification_time="2026-12-26T12:00:00Z",
            initial_signer_keys=old_keys, initial_root_threshold=2,
            initial_generation=1, minimum_threshold=2,
        )
    assert store.get("root-prod") is None


def test_store_rejects_historical_key_reuse_even_if_not_in_current_root(tmp_path):
    store = RootOfRootsStateStore(tmp_path / "root-state.db")
    old_private, old_keys, new_private, new_keys, first, first_signatures = setup_roots()
    store.accept_transition(
        first, first_signatures, expected_root_id="root-prod",
        verification_time="2026-12-26T12:00:00Z",
        initial_signer_keys=old_keys, initial_root_threshold=2,
        initial_generation=1, minimum_threshold=2,
    )

    third_private, third_keys = root_set("third", (b"7", b"8", b"9"))
    third_private["third-c"] = old_private["old-c"]
    third_keys["third-c"] = old_keys["old-c"]
    second = make_transition(
        new_keys, third_keys, sequence=2,
        previous=first["old_root_sha256"],
    )
    # Use the actual first transition digest as the predecessor.
    from kee.root_of_roots_rotation import root_of_roots_transition_digest
    second["previous_transition_sha256"] = root_of_roots_transition_digest(first)
    second_signatures = make_signatures(second, new_private, third_private)

    with pytest.raises(RootOfRootsStateConflictError, match="historical key material"):
        store.accept_transition(
            second, second_signatures, expected_root_id="root-prod",
            verification_time="2026-12-26T12:00:00Z",
            minimum_threshold=2,
        )
    assert store.get("root-prod").sequence == 1
    assert len(store.history("root-prod")) == 1


def test_bootstrap_rejects_conflicting_reinitialization(tmp_path):
    store = RootOfRootsStateStore(tmp_path / "root-state.db")
    _, old_keys, _, _, _, _ = setup_roots()
    store.bootstrap(
        root_id="root-prod", signer_keys=old_keys, threshold=2,
        generation=1, pinned_sha256=root_of_roots_keyset_digest(old_keys),
        accepted_at="2026-12-26T09:00:00Z",
    )
    other_private, other_keys = root_set("other", (b"q", b"r", b"s"))
    with pytest.raises(RootOfRootsStateConflictError, match="different state"):
        store.bootstrap(
            root_id="root-prod", signer_keys=other_keys, threshold=2,
            generation=1, pinned_sha256=root_of_roots_keyset_digest(other_keys),
            accepted_at="2026-12-26T09:00:00Z",
        )
    assert store.get("root-prod").root_sha256 == root_of_roots_keyset_digest(old_keys)


def test_corrupt_persisted_root_fails_closed(tmp_path):
    path = tmp_path / "root-state.db"
    store = RootOfRootsStateStore(path)
    _, old_keys, _, _, transition, signatures = setup_roots()
    store.accept_transition(
        transition, signatures, expected_root_id="root-prod",
        verification_time="2026-12-26T12:00:00Z",
        initial_signer_keys=old_keys, initial_root_threshold=2,
        initial_generation=1, minimum_threshold=2,
    )
    with sqlite3.connect(path) as db:
        db.execute(
            "UPDATE root_of_roots_heads SET root_json=? WHERE root_id=?",
            (b'{"corrupt":"00"}', "root-prod"),
        )
        db.commit()
    with pytest.raises(RootOfRootsStateError, match="corrupt"):
        store.accept_transition(
            transition, signatures, expected_root_id="root-prod",
            verification_time="2026-12-26T12:00:00Z",
            minimum_threshold=2,
        )
