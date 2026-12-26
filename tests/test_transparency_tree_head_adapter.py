from __future__ import annotations

from dataclasses import replace
from hashlib import sha256
from types import MappingProxyType

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import pytest

from kee.anchor_protocol import canonical_json
from kee.approver_root_rotation import (
    APPROVER_ROOT_ROTATION_PROTOCOL,
    approver_root_digest,
    approver_root_signing_digest,
)
from kee.transparency_log import (
    RECEIPT_PROTOCOL,
    log_leaf_hash,
    publication_receipt_digest,
)
from kee.transparency_trust_policy import (
    TRUST_POLICY_PROTOCOL,
    trust_policy_digest,
    trust_policy_signing_digest,
)
from kee.trust_policy_adapter import TRUST_POLICY_EVIDENCE_PROTOCOL, TRUST_POLICY_PROFILE
from kee.transparency_tree_head_adapter import (
    TREE_HEAD_EVIDENCE_PROTOCOL,
    TREE_HEAD_PROFILE,
    TREE_HEAD_PROTOCOL,
    tree_head_receipt_digest,
    verify_transparency_tree_head_candidate,
)
from kee.unified_verifier_state import (
    VerifierStateCandidate,
    VerifierStateRecord,
    VerifierValidationContext,
)
from kee.verifier_registry import VerifierRegistryError


def key(seed: int):
    private = Ed25519PrivateKey.from_private_bytes(bytes([seed]) * 32)
    public = private.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return private, public


def keys(prefix: str, seeds: tuple[int, ...]):
    pairs = [key(seed) for seed in seeds]
    return ({f"{prefix}-{i}": pair[1] for i, pair in enumerate(pairs)},
            {f"{prefix}-{i}": pair[0] for i, pair in enumerate(pairs)})


def root_record():
    genesis, genesis_private = keys("g", (0x11, 0x12, 0x13))
    current, current_private = keys("c", (0x21, 0x22, 0x23))
    transition = {
        "protocol": APPROVER_ROOT_ROTATION_PROTOCOL,
        "policy_id": "policy-prod",
        "sequence": 1,
        "previous_transition_sha256": None,
        "issued_at": "2026-12-26T09:00:00Z",
        "expires_at": "2027-01-26T00:00:00Z",
        "old_root_sha256": approver_root_digest(genesis),
        "new_root_threshold": 2,
        "new_approvers": [
            {"approver_id": name, "public_key": public.hex()}
            for name, public in sorted(current.items())
        ],
    }
    digest = approver_root_signing_digest(transition)
    signatures = (
        [{"role": "old", "approver_id": name,
          "signature": genesis_private[name].sign(digest).hex()}
         for name in sorted(genesis_private)[:2]]
        + [{"role": "new", "approver_id": name,
            "signature": current_private[name].sign(digest).hex()}
           for name in sorted(current_private)[:2]]
    )
    root_candidate = VerifierStateCandidate(
        domain="approver_root", subject_id="policy-prod", sequence=1,
        predecessor_sha256=None, scope="production",
        canonical_object=canonical_json(transition),
        canonical_evidence=canonical_json({
            "protocol": "kee.trust.approver_root.evidence.v1",
            "signatures": signatures, "history": [],
        }),
        verification_profile="approver-root-dual-control-v1",
    )
    record = VerifierStateRecord(root_candidate, "2026-12-26T09:30:00Z")
    pins = {
        "policy_id": "policy-prod",
        "initial_approver_keys": genesis,
        "initial_root_threshold": 2,
        "initial_generation": 1,
        "minimum_threshold": 2,
    }
    return record, current_private, pins


def policy_and_record(root, current_private):
    _log_private, log_public = key(0x01)
    policy = {
        "protocol": TRUST_POLICY_PROTOCOL,
        "policy_id": "policy-prod",
        "sequence": 1,
        "previous_policy_sha256": None,
        "issued_at": "2026-12-26T10:00:00Z",
        "expires_at": "2027-01-26T00:00:00Z",
        "approver_threshold": 2,
        "log_keys": [{
            "log_id": "log-prod", "key_id": "log-key-1",
            "public_key": (b"\x01" * 32).hex(),
            "not_before": "2026-01-01T00:00:00Z",
            "not_after": "2027-01-01T00:00:00Z",
            "revoked_at": None,
        }],
    }
    signatures = [
        {"approver_id": name,
         "signature": current_private[name].sign(trust_policy_signing_digest(policy)).hex()}
        for name in sorted(current_private)[:2]
    ]
    transition = __import__(
        "kee.anchor_protocol", fromlist=["strict_json_loads"]
    ).strict_json_loads(root.candidate.canonical_object)
    root_keys = {
        item["approver_id"]: bytes.fromhex(item["public_key"])
        for item in transition["new_approvers"]
    }
    root_sha = approver_root_digest(root_keys)
    evidence = {
        "protocol": TRUST_POLICY_EVIDENCE_PROTOCOL,
        "signatures": signatures, "history": [],
        "approver_root_generation": 2, "approver_root_sha256": root_sha,
    }
    candidate = VerifierStateCandidate(
        domain="trust_policy", subject_id="policy-prod", sequence=1,
        predecessor_sha256=None, scope="production",
        canonical_object=canonical_json(policy),
        canonical_evidence=canonical_json(evidence),
        verification_profile=TRUST_POLICY_PROFILE,
    )
    return VerifierStateRecord(candidate, "2026-12-26T10:30:00Z"), policy


def context(records, batch=()):
    return VerifierValidationContext(
        heads=MappingProxyType({}),
        batch=tuple(batch),
        records=MappingProxyType(records),
    )


def leaf(manifest_sha: str, epoch: int) -> bytes:
    return log_leaf_hash({
        "protocol": RECEIPT_PROTOCOL,
        "log_id": "log-prod",
        "manifest_sha256": manifest_sha,
        "epoch": epoch,
    })


def make_receipt(log_private, *, epoch=1, manifest="a" * 64,
                 tree_size=1, tree_root=None, leaf_index=0, inclusion=None):
    leaf_hash = leaf(manifest, epoch)
    if tree_root is None:
        tree_root = leaf_hash.hex()
    receipt = {
        "protocol": RECEIPT_PROTOCOL,
        "log_id": "log-prod",
        "manifest_sha256": manifest,
        "epoch": epoch,
        "leaf_index": leaf_index,
        "tree_size": tree_size,
        "tree_root_sha256": tree_root,
        "inclusion_proof": list(inclusion or []),
        "log_key_id": "log-key-1",
        "issued_at": "2026-12-26T10:45:00Z",
        "signature": "00" * 64,
    }
    receipt["signature"] = log_private.sign(publication_receipt_digest(receipt)).hex()
    return receipt


def tree_candidate(receipt, *, sequence=1, previous=None, policy=None,
                   consistency=(), scope="production"):
    if policy is None:
        policy = {
            "policy_id": "policy-prod",
            "policy_sha256": "0" * 64,
        }
    obj = {
        "protocol": TREE_HEAD_PROTOCOL,
        "log_id": "log-prod",
        "sequence": sequence,
        "previous_tree_head_sha256": previous,
        "tree_size": receipt["tree_size"],
        "tree_root_sha256": receipt["tree_root_sha256"],
        "log_key_id": receipt["log_key_id"],
        "manifest_epoch": receipt["epoch"],
        "manifest_sha256": receipt["manifest_sha256"],
        "receipt_sha256": tree_head_receipt_digest(receipt),
        "policy_id": policy["policy_id"],
        "policy_sha256": policy["policy_sha256"],
        "scope": scope,
    }
    evidence = {
        "protocol": TREE_HEAD_EVIDENCE_PROTOCOL,
        "receipt": receipt,
        "consistency_proof": list(consistency),
    }
    return VerifierStateCandidate(
        domain="transparency_tree_head", subject_id="log-prod",
        sequence=sequence, predecessor_sha256=previous, scope=scope,
        canonical_object=canonical_json(obj),
        canonical_evidence=canonical_json(evidence),
        verification_profile=TREE_HEAD_PROFILE,
    )


def inputs(pins, *, bootstrap=True):
    return {
        "expected_log_id": "log-prod",
        "bootstrap_authorized": bootstrap,
        "policy_trust_inputs": {
            "policy_id": "policy-prod",
            "scope": "production",
            "minimum_policy_approver_threshold": 2,
            "approver_root": pins,
        },
    }


def test_genesis_tree_head_uses_policy_derived_log_key_and_verified_receipt():
    root, current_private, pins = root_record()
    policy_record, policy = policy_and_record(root, current_private)
    log_private, _ = key(0x01)
    receipt = make_receipt(log_private)
    candidate = tree_candidate(receipt, policy={
        "policy_id": "policy-prod", "policy_sha256": trust_policy_digest(policy),
    })
    records = {
        ("approver_root", "policy-prod"): root,
        ("trust_policy", "policy-prod"): policy_record,
    }
    verified = verify_transparency_tree_head_candidate(
        candidate, context(records), inputs(pins), "2026-12-26T11:00:00Z"
    )
    assert verified.object_sha256 == candidate.object_sha256
    assert verified.evidence_sha256 == candidate.evidence_sha256


def test_receipt_signed_by_untrusted_log_key_is_rejected():
    root, current_private, pins = root_record()
    policy_record, policy = policy_and_record(root, current_private)
    wrong_private, _ = key(0x02)
    receipt = make_receipt(wrong_private)
    candidate = tree_candidate(receipt, policy={
        "policy_id": "policy-prod", "policy_sha256": trust_policy_digest(policy),
    })
    with pytest.raises(VerifierRegistryError, match="publication receipt verification failed"):
        verify_transparency_tree_head_candidate(
            candidate,
            context({
                ("approver_root", "policy-prod"): root,
                ("trust_policy", "policy-prod"): policy_record,
            }),
            inputs(pins), "2026-12-26T11:00:00Z",
        )


def test_receipt_tampering_and_wrong_policy_digest_fail_closed():
    root, current_private, pins = root_record()
    policy_record, policy = policy_and_record(root, current_private)
    log_private, _ = key(0x01)
    receipt = make_receipt(log_private)
    tampered = dict(receipt, manifest_sha256="b" * 64)
    bad = tree_candidate(tampered, policy={
        "policy_id": "policy-prod", "policy_sha256": trust_policy_digest(policy),
    })
    records = {
        ("approver_root", "policy-prod"): root,
        ("trust_policy", "policy-prod"): policy_record,
    }
    with pytest.raises(VerifierRegistryError, match="receipt verification failed"):
        verify_transparency_tree_head_candidate(
            bad, context(records), inputs(pins), "2026-12-26T11:00:00Z"
        )

    wrong_policy = tree_candidate(receipt, policy={
        "policy_id": "policy-prod", "policy_sha256": "f" * 64,
    })
    with pytest.raises(VerifierRegistryError, match="Trust Policy digest"):
        verify_transparency_tree_head_candidate(
            wrong_policy, context(records), inputs(pins), "2026-12-26T11:00:00Z"
        )


def test_genesis_requires_out_of_band_bootstrap_and_exact_inclusion_proof():
    root, current_private, pins = root_record()
    policy_record, policy = policy_and_record(root, current_private)
    log_private, _ = key(0x01)
    receipt = make_receipt(log_private)
    candidate = tree_candidate(receipt, policy={
        "policy_id": "policy-prod", "policy_sha256": trust_policy_digest(policy),
    })
    records = {
        ("approver_root", "policy-prod"): root,
        ("trust_policy", "policy-prod"): policy_record,
    }
    with pytest.raises(VerifierRegistryError, match="bootstrap authorization"):
        verify_transparency_tree_head_candidate(
            candidate, context(records), inputs(pins, bootstrap=False),
            "2026-12-26T11:00:00Z",
        )
    bad_receipt = dict(receipt, inclusion_proof=["f" * 64])
    bad_candidate = tree_candidate(bad_receipt, policy={
        "policy_id": "policy-prod", "policy_sha256": trust_policy_digest(policy),
    })
    with pytest.raises(VerifierRegistryError, match="receipt verification failed"):
        verify_transparency_tree_head_candidate(
            bad_candidate, context(records), inputs(pins),
            "2026-12-26T11:00:00Z",
        )


def test_tree_head_advancement_requires_previous_digest_and_consistency_proof():
    root, current_private, pins = root_record()
    policy_record, policy = policy_and_record(root, current_private)
    log_private, _ = key(0x01)
    first_receipt = make_receipt(log_private, epoch=1, manifest="a" * 64)
    first = tree_candidate(first_receipt, policy={
        "policy_id": "policy-prod", "policy_sha256": trust_policy_digest(policy),
    })
    first_record = VerifierStateRecord(first, "2026-12-26T11:00:00Z")

    second_leaf = leaf("b" * 64, 2)
    first_leaf = leaf("a" * 64, 1)
    second_root = sha256(b"\x01" + first_leaf + second_leaf).hexdigest()
    second_receipt = make_receipt(
        log_private, epoch=2, manifest="b" * 64, tree_size=2,
        tree_root=second_root, leaf_index=0, inclusion=[second_leaf.hex()],
    )
    second = tree_candidate(
        second_receipt, sequence=2, previous=first.object_sha256,
        policy={"policy_id": "policy-prod", "policy_sha256": trust_policy_digest(policy)},
        consistency=[second_leaf.hex()],
    )
    records = {
        ("approver_root", "policy-prod"): root,
        ("trust_policy", "policy-prod"): policy_record,
        ("transparency_tree_head", "log-prod"): first_record,
    }
    verified = verify_transparency_tree_head_candidate(
        second, context(records), inputs(pins), "2026-12-26T11:01:00Z"
    )
    assert verified.sequence == 2

    wrong_previous = replace(second, predecessor_sha256="f" * 64)
    with pytest.raises(VerifierRegistryError, match="predecessor"):
        verify_transparency_tree_head_candidate(
            wrong_previous, context(records), inputs(pins), "2026-12-26T11:01:00Z"
        )

    no_proof = tree_candidate(
        second_receipt, sequence=2, previous=first.object_sha256,
        policy={"policy_id": "policy-prod", "policy_sha256": trust_policy_digest(policy)},
    )
    with pytest.raises(VerifierRegistryError, match="consistency proof"):
        verify_transparency_tree_head_candidate(
            no_proof, context(records), inputs(pins), "2026-12-26T11:01:00Z"
        )


def test_same_batch_policy_candidate_is_cryptographically_verified_before_use():
    root, current_private, pins = root_record()
    policy_record, policy = policy_and_record(root, current_private)
    log_private, _ = key(0x01)
    receipt = make_receipt(log_private)
    tree = tree_candidate(receipt, policy={
        "policy_id": "policy-prod", "policy_sha256": trust_policy_digest(policy),
    })
    batch_policy = policy_record.candidate
    batch_context = context(
        {("approver_root", "policy-prod"): root},
        batch=(tree, batch_policy),
    )
    verified = verify_transparency_tree_head_candidate(
        tree, batch_context, inputs(pins), "2026-12-26T11:00:00Z"
    )
    assert verified.object_sha256 == tree.object_sha256
