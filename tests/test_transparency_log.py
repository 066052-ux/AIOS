from __future__ import annotations

from hashlib import sha256

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from kee.transparency_log import (
    RECEIPT_DOMAIN,
    RECEIPT_PROTOCOL,
    TransparencyLogConflictError,
    TransparencyLogError,
    log_leaf_hash,
    publication_receipt_digest,
    verify_consistency_proof,
    verify_inclusion_proof,
    verify_publication_receipt,
)
from kee.anchor_protocol import canonical_json
from kee.transparency_keys import (
    StaticTransparencyLogKeyRegistry,
    TransparencyLogKeyRecord,
)


def node(left, right):
    return sha256(b"\x01" + left + right).digest()


def test_inclusion_proof_single_leaf_and_manifest_binding():
    leaf = {"protocol": RECEIPT_PROTOCOL, "log_id": "log-a",
            "manifest_sha256": "a" * 64, "epoch": 1}
    root = log_leaf_hash(leaf)
    assert verify_inclusion_proof(root, 0, 1, [], root.hex())
    assert not verify_inclusion_proof(b"\x01" * 32, 0, 1, [], root.hex())
    with pytest.raises(TransparencyLogError, match="leaf_index"):
        verify_inclusion_proof(root, 1, 1, [], root.hex())


def test_inclusion_proof_two_leaf_tree():
    first = log_leaf_hash({"protocol": RECEIPT_PROTOCOL, "log_id": "log-a",
                           "manifest_sha256": "a" * 64, "epoch": 1})
    second = log_leaf_hash({"protocol": RECEIPT_PROTOCOL, "log_id": "log-a",
                            "manifest_sha256": "b" * 64, "epoch": 2})
    root = node(first, second).hex()
    assert verify_inclusion_proof(first, 0, 2, [second.hex()], root)
    assert verify_inclusion_proof(second, 1, 2, [first.hex()], root)
    assert not verify_inclusion_proof(first, 0, 2, [], root)


def _tree_hash(leaves):
    if not leaves:
        return sha256(b"").digest()
    if len(leaves) == 1:
        return leaves[0]
    split = 1 << ((len(leaves) - 1).bit_length() - 1)
    return node(_tree_hash(leaves[:split]), _tree_hash(leaves[split:]))


def _consistency_subproof(old_size, leaves, complete):
    size = len(leaves)
    if old_size == size:
        return [] if complete else [_tree_hash(leaves)]
    split = 1 << ((size - 1).bit_length() - 1)
    if old_size <= split:
        return (_consistency_subproof(old_size, leaves[:split], complete)
                + [_tree_hash(leaves[split:])])
    return (_consistency_subproof(old_size - split, leaves[split:], False)
            + [_tree_hash(leaves[:split])])


def _consistency_proof(old_size, leaves):
    return _consistency_subproof(old_size, leaves, True)


def test_consistency_proof_rfc6962_shapes_across_odd_and_power_of_two_sizes():
    leaves = [sha256(f"leaf-{i}".encode()).digest() for i in range(12)]
    for new_size in range(2, len(leaves) + 1):
        for old_size in range(1, new_size):
            proof = _consistency_proof(old_size, leaves[:new_size])
            assert verify_consistency_proof(
                old_size, new_size,
                _tree_hash(leaves[:old_size]).hex(),
                _tree_hash(leaves[:new_size]).hex(),
                [item.hex() for item in proof],
            ), (old_size, new_size)


def test_consistency_proof_rejects_non_sequence_even_for_empty_tree():
    with pytest.raises(TransparencyLogError, match="sequence"):
        verify_consistency_proof(0, 3, "0" * 64, "1" * 64, "")


def test_consistency_proof_growth_and_rollback_detection():
    old = b"\x11" * 32
    added = b"\x22" * 32
    new = node(old, added)
    assert verify_consistency_proof(1, 2, old.hex(), new.hex(), [added.hex()])
    assert verify_consistency_proof(1, 1, old.hex(), old.hex(), [])
    with pytest.raises(TransparencyLogConflictError, match="rollback"):
        verify_consistency_proof(2, 1, old.hex(), new.hex(), [])
    with pytest.raises(TransparencyLogConflictError, match="equivocation"):
        verify_consistency_proof(2, 2, old.hex(), new.hex(), [])


def signed_receipt():
    private = Ed25519PrivateKey.from_private_bytes(b"\x31" * 32)
    leaf = {"protocol": RECEIPT_PROTOCOL, "log_id": "log-prod",
            "manifest_sha256": "c" * 64, "epoch": 7}
    root = log_leaf_hash(leaf).hex()
    receipt = {
        "protocol": RECEIPT_PROTOCOL, "log_id": "log-prod",
        "manifest_sha256": "c" * 64, "epoch": 7, "leaf_index": 0,
        "tree_size": 1, "tree_root_sha256": root,
        "issued_at": "2026-12-26T10:00:00Z", "log_key_id": "log-key-v1",
        "inclusion_proof": [], "signature": "0" * 128,
    }
    signature = private.sign(publication_receipt_digest(receipt)).hex()
    receipt["signature"] = signature
    public = private.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return receipt, public


def test_signed_publication_receipt_verifies_identity_binding_and_inclusion():
    receipt, public = signed_receipt()
    verified = verify_publication_receipt(
        receipt, trusted_log_keys={"log-prod": {"log-key-v1": public}},
        expected_log_id="log-prod", expected_manifest_sha256="c" * 64,
        expected_epoch=7,
    )
    assert verified["tree_size"] == 1
    with pytest.raises(TransparencyLogError, match="digest mismatch"):
        verify_publication_receipt(
            receipt, trusted_log_keys={"log-prod": {"log-key-v1": public}},
            expected_log_id="log-prod", expected_manifest_sha256="d" * 64,
            expected_epoch=7,
        )
    with pytest.raises(TransparencyLogError, match="not pinned"):
        verify_publication_receipt(
            receipt, trusted_log_keys={"log-prod": {}},
            expected_log_id="log-prod", expected_manifest_sha256="c" * 64,
            expected_epoch=7,
        )


def test_receipt_timestamp_must_be_parseable_utc():
    receipt, _ = signed_receipt()
    receipt["issued_at"] = "not-a-timestampZ"
    with pytest.raises(TransparencyLogError, match="ISO-8601"):
        publication_receipt_digest(receipt)


def test_receipt_expected_binding_inputs_are_validated():
    receipt, public = signed_receipt()
    trusted = {"log-prod": {"log-key-v1": public}}
    with pytest.raises(TransparencyLogError, match="expected_manifest"):
        verify_publication_receipt(
            receipt, trusted_log_keys=trusted, expected_log_id="log-prod",
            expected_manifest_sha256="NOT-A-DIGEST", expected_epoch=7,
        )


def test_receipt_verification_uses_pinned_key_lifecycle_registry():
    receipt, public = signed_receipt()
    registry = StaticTransparencyLogKeyRegistry([
        TransparencyLogKeyRecord(
            log_id="log-prod", key_id="log-key-v1", public_key=public,
            not_before="2026-01-01T00:00:00Z",
            not_after="2027-01-01T00:00:00Z",
        )
    ])
    verified = verify_publication_receipt(
        receipt, trusted_key_registry=registry,
        expected_log_id="log-prod", expected_manifest_sha256="c" * 64,
        expected_epoch=7,
    )
    assert verified["log_key_id"] == "log-key-v1"


def test_receipt_verification_rejects_revoked_or_unpinned_key_registry():
    receipt, public = signed_receipt()
    revoked = StaticTransparencyLogKeyRegistry([
        TransparencyLogKeyRecord(
            log_id="log-prod", key_id="log-key-v1", public_key=public,
            not_before="2026-01-01T00:00:00Z",
            revoked_at="2026-12-20T00:00:00Z",
        )
    ])
    with pytest.raises(TransparencyLogError, match="revoked"):
        verify_publication_receipt(
            receipt, trusted_key_registry=revoked,
            expected_log_id="log-prod", expected_manifest_sha256="c" * 64,
            expected_epoch=7,
        )


def test_receipt_verification_requires_exactly_one_trust_source():
    receipt, public = signed_receipt()
    with pytest.raises(TransparencyLogError, match="exactly one"):
        verify_publication_receipt(
            receipt, trusted_log_keys={"log-prod": {"log-key-v1": public}},
            trusted_key_registry=StaticTransparencyLogKeyRegistry([]),
            expected_log_id="log-prod", expected_manifest_sha256="c" * 64,
            expected_epoch=7,
        )


def test_receipt_signature_tampering_and_unknown_fields_fail_closed():
    receipt, public = signed_receipt()
    tampered = dict(receipt, tree_size=2)
    with pytest.raises(TransparencyLogError):
        verify_publication_receipt(
            tampered, trusted_log_keys={"log-prod": {"log-key-v1": public}},
            expected_log_id="log-prod", expected_manifest_sha256="c" * 64,
            expected_epoch=7,
        )
    malformed = dict(receipt, extra="not-allowed")
    with pytest.raises(TransparencyLogError, match="schema"):
        verify_publication_receipt(
            malformed, trusted_log_keys={"log-prod": {"log-key-v1": public}},
            expected_log_id="log-prod", expected_manifest_sha256="c" * 64,
            expected_epoch=7,
        )


def test_consistency_proofs_exhaustive_prefix_pairs_through_64_leaves():
    """Exercise every old/new prefix pair, including odd and power-of-two sizes."""
    leaves = [
        sha256(f"property-leaf-{index}".encode()).digest()
        for index in range(64)
    ]
    roots = [_tree_hash(leaves[:size]).hex() for size in range(1, 65)]
    for new_size in range(2, 65):
        for old_size in range(1, new_size):
            proof = _consistency_proof(old_size, leaves[:new_size])
            assert verify_consistency_proof(
                old_size,
                new_size,
                roots[old_size - 1],
                roots[new_size - 1],
                [item.hex() for item in proof],
            ), (old_size, new_size, len(proof))


def test_consistency_proof_rejects_each_mutated_node_across_tree_shapes():
    leaves = [
        sha256(f"mutation-leaf-{index}".encode()).digest()
        for index in range(17)
    ]
    cases = [(1, 2), (1, 3), (2, 3), (3, 5), (4, 8), (5, 9), (7, 16), (8, 17)]
    for old_size, new_size in cases:
        proof = _consistency_proof(old_size, leaves[:new_size])
        old_root = _tree_hash(leaves[:old_size]).hex()
        new_root = _tree_hash(leaves[:new_size]).hex()
        assert proof, (old_size, new_size)
        for index, original in enumerate(proof):
            mutated = bytearray(original)
            mutated[index % len(mutated)] ^= 0x01
            tampered = list(proof)
            tampered[index] = bytes(mutated)
            assert not verify_consistency_proof(
                old_size, new_size, old_root, new_root,
                [item.hex() for item in tampered],
            ), (old_size, new_size, index)


def test_consistency_proof_rejects_truncated_and_excess_paths():
    leaves = [
        sha256(f"path-shape-leaf-{index}".encode()).digest()
        for index in range(9)
    ]
    for old_size, new_size in [(1, 9), (3, 8), (5, 9), (7, 9)]:
        proof = _consistency_proof(old_size, leaves[:new_size])
        old_root = _tree_hash(leaves[:old_size]).hex()
        new_root = _tree_hash(leaves[:new_size]).hex()
        if len(proof) > 1:
            assert not verify_consistency_proof(
                old_size, new_size, old_root, new_root,
                [item.hex() for item in proof[:-1]],
            )
        with pytest.raises(TransparencyLogError):
            verify_consistency_proof(
                old_size, new_size, old_root, new_root,
                [item.hex() for item in proof] + ["ff" * 32],
            )


def _inclusion_proof(index, leaves):
    """Build an RFC 6962 inclusion path for the test tree definition above."""
    if not 0 <= index < len(leaves):
        raise ValueError("leaf index is outside the tree")
    if len(leaves) == 1:
        return []
    split = 1 << ((len(leaves) - 1).bit_length() - 1)
    if index < split:
        return _inclusion_proof(index, leaves[:split]) + [_tree_hash(leaves[split:])]
    return _inclusion_proof(index - split, leaves[split:]) + [_tree_hash(leaves[:split])]


def test_inclusion_proofs_exhaustive_leaf_positions_through_64_leaves():
    leaves = [
        sha256(f"inclusion-property-leaf-{index}".encode()).digest()
        for index in range(64)
    ]
    for tree_size in range(1, 65):
        prefix = leaves[:tree_size]
        root = _tree_hash(prefix).hex()
        for leaf_index, leaf_hash in enumerate(prefix):
            proof = _inclusion_proof(leaf_index, prefix)
            assert verify_inclusion_proof(
                leaf_hash, leaf_index, tree_size,
                [item.hex() for item in proof], root,
            ), (tree_size, leaf_index, len(proof))


def test_inclusion_proofs_reject_mutated_and_truncated_paths():
    leaves = [
        sha256(f"inclusion-mutation-leaf-{index}".encode()).digest()
        for index in range(33)
    ]
    for tree_size in [2, 3, 4, 5, 7, 8, 9, 15, 16, 17, 31, 32, 33]:
        prefix = leaves[:tree_size]
        root = _tree_hash(prefix).hex()
        for leaf_index in sorted({0, tree_size // 2, tree_size - 1}):
            proof = _inclusion_proof(leaf_index, prefix)
            assert proof, (tree_size, leaf_index)
            for node_index, original in enumerate(proof):
                changed = bytearray(original)
                changed[node_index % len(changed)] ^= 0x80
                tampered = list(proof)
                tampered[node_index] = bytes(changed)
                assert not verify_inclusion_proof(
                    prefix[leaf_index], leaf_index, tree_size,
                    [item.hex() for item in tampered], root,
                ), (tree_size, leaf_index, node_index)
            assert not verify_inclusion_proof(
                prefix[leaf_index], leaf_index, tree_size,
                [item.hex() for item in proof[:-1]], root,
            ), (tree_size, leaf_index, "truncated")
