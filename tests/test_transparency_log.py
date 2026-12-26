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


def node(left, right):
    return sha256(b"\\x01" + left + right).digest()


def test_inclusion_proof_single_leaf_and_manifest_binding():
    leaf = {"protocol": RECEIPT_PROTOCOL, "log_id": "log-a",
            "manifest_sha256": "a" * 64, "epoch": 1}
    root = log_leaf_hash(leaf)
    assert verify_inclusion_proof(root, 0, 1, [], root.hex())
    assert not verify_inclusion_proof(b"\\x01" * 32, 0, 1, [], root.hex())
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


def test_consistency_proof_growth_and_rollback_detection():
    old = b"\\x11" * 32
    added = b"\\x22" * 32
    new = node(old, added)
    assert verify_consistency_proof(1, 2, old.hex(), new.hex(), [added.hex()])
    assert verify_consistency_proof(1, 1, old.hex(), old.hex(), [])
    with pytest.raises(TransparencyLogConflictError, match="rollback"):
        verify_consistency_proof(2, 1, old.hex(), new.hex(), [])
    with pytest.raises(TransparencyLogConflictError, match="equivocation"):
        verify_consistency_proof(2, 2, old.hex(), new.hex(), [])


def signed_receipt():
    private = Ed25519PrivateKey.from_private_bytes(b"\\x31" * 32)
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
