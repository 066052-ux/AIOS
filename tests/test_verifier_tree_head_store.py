from __future__ import annotations

from hashlib import sha256

import pytest

from kee.transparency_log import TransparencyLogError
from kee.verifier_tree_head_store import (
    SQLiteVerifierTreeHeadStore,
    VerifierTreeHeadConflictError,
    VerifierTreeHeadStateError,
)


def node(left: bytes, right: bytes) -> bytes:
    return sha256(b"\x01" + left + right).digest()


def leaf(label: str) -> bytes:
    return sha256(b"\x00" + label.encode()).digest()


def tree_root(leaves: list[bytes]) -> bytes:
    if len(leaves) == 1:
        return leaves[0]
    split = 1 << ((len(leaves) - 1).bit_length() - 1)
    return node(tree_root(leaves[:split]), tree_root(leaves[split:]))


def consistency_proof(old_size: int, leaves: list[bytes]) -> list[bytes]:
    def subproof(m: int, part: list[bytes], complete: bool) -> list[bytes]:
        n = len(part)
        if m == n:
            return [] if complete else [tree_root(part)]
        k = 1 << ((n - 1).bit_length() - 1)
        if m <= k:
            return subproof(m, part[:k], complete) + [tree_root(part[k:])]
        return subproof(m - k, part[k:], False) + [tree_root(part[:k])]
    return subproof(old_size, leaves, True)


def kwargs_for(size: int, root: bytes, *, key="log-key-v1", epoch=1,
              receipt="a" * 64, accepted="2026-12-26T10:00:00Z"):
    return {
        "log_id": "log-main", "tree_size": size, "tree_root_sha256": root.hex(),
        "log_key_id": key, "manifest_epoch": epoch, "receipt_sha256": receipt,
        "accepted_at": accepted,
    }


def test_bootstrap_requires_explicit_out_of_band_authorization(tmp_path):
    store = SQLiteVerifierTreeHeadStore(tmp_path / "heads.db")
    args = kwargs_for(1, leaf("one"))
    with pytest.raises(VerifierTreeHeadConflictError, match="bootstrap authorization"):
        store.accept_verified_tree_head(**args)
    assert store.get("log-main") is None
    assert store.accept_verified_tree_head(**args, bootstrap_authorized=True) == "bootstrapped"


def test_same_head_is_idempotent_but_equivocation_and_rollback_fail(tmp_path):
    store = SQLiteVerifierTreeHeadStore(tmp_path / "heads.db")
    first = kwargs_for(2, tree_root([leaf("one"), leaf("two")]))
    store.accept_verified_tree_head(**first, bootstrap_authorized=True)
    assert store.accept_verified_tree_head(**first) == "already_accepted"
    with pytest.raises(VerifierTreeHeadConflictError, match="same-size"):
        store.accept_verified_tree_head(**kwargs_for(2, leaf("fork")))
    with pytest.raises(VerifierTreeHeadConflictError, match="rollback"):
        store.accept_verified_tree_head(**kwargs_for(1, leaf("one")))


@pytest.mark.parametrize("new_size", [2, 3, 4, 5, 7, 8, 9, 12])
def test_valid_consistency_proofs_advance_and_persist(tmp_path, new_size):
    leaves = [leaf(f"leaf-{i}") for i in range(new_size)]
    old_size = 1
    store = SQLiteVerifierTreeHeadStore(tmp_path / f"heads-{new_size}.db")
    old = kwargs_for(old_size, tree_root(leaves[:old_size]))
    store.accept_verified_tree_head(**old, bootstrap_authorized=True)
    proof = [item.hex() for item in consistency_proof(old_size, leaves)]
    new = kwargs_for(new_size, tree_root(leaves), key="log-key-v2", epoch=2,
                     receipt="b" * 64, accepted="2026-12-26T10:01:00Z")
    assert store.accept_verified_tree_head(**new, consistency_proof=proof) == "advanced"
    assert store.get("log-main")["tree_size"] == new_size
    assert store.get("log-main")["tree_root_sha256"] == new["tree_root_sha256"]


def test_invalid_or_missing_consistency_proof_does_not_advance(tmp_path):
    store = SQLiteVerifierTreeHeadStore(tmp_path / "heads.db")
    leaves = [leaf("one"), leaf("two"), leaf("three")]
    old = kwargs_for(1, tree_root(leaves[:1]))
    store.accept_verified_tree_head(**old, bootstrap_authorized=True)
    new = kwargs_for(3, tree_root(leaves), epoch=2, receipt="b" * 64)
    with pytest.raises(VerifierTreeHeadConflictError, match="invalid"):
        store.accept_verified_tree_head(**new, consistency_proof=[])
    assert store.get("log-main")["tree_size"] == 1
    with pytest.raises(VerifierTreeHeadConflictError, match="invalid"):
        store.accept_verified_tree_head(**new, consistency_proof=["0" * 64])
    assert store.get("log-main")["tree_size"] == 1


def test_same_size_root_conflict_and_metadata_mutation_fail_closed(tmp_path):
    store = SQLiteVerifierTreeHeadStore(tmp_path / "heads.db")
    first = kwargs_for(1, leaf("one"))
    store.accept_verified_tree_head(**first, bootstrap_authorized=True)
    changed_key = kwargs_for(1, leaf("one"), key="log-key-v2")
    with pytest.raises(VerifierTreeHeadConflictError, match="metadata changed"):
        store.accept_verified_tree_head(**changed_key)


def test_malformed_state_inputs_and_proof_type_are_rejected(tmp_path):
    store = SQLiteVerifierTreeHeadStore(tmp_path / "heads.db")
    args = kwargs_for(1, leaf("one"))
    with pytest.raises(VerifierTreeHeadStateError, match="timestamp"):
        store.accept_verified_tree_head(**{**args, "accepted_at": "yesterday"},
                                        bootstrap_authorized=True)
    with pytest.raises(VerifierTreeHeadStateError, match="sequence"):
        store.accept_verified_tree_head(**args, consistency_proof="bad",
                                        bootstrap_authorized=True)
