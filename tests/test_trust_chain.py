from __future__ import annotations

from datetime import datetime, timezone
from hashlib import sha256
from dataclasses import replace

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from kee.anchor_protocol import canonical_json
from kee.trust_authority_bundle import TRUST_BUNDLE_PROTOCOL, trust_state_bundle_signing_digest
from kee.trust_chain_state import (
    SQLiteTrustChainHighWaterStore,
    TrustChainHighWater,
    build_trust_chain_high_water,
)
from kee.approver_root_rotation import approver_root_digest
from kee.root_of_roots_rotation import (
    ROOT_OF_ROOTS_ROTATION_PROTOCOL, root_of_roots_keyset_digest,
    root_of_roots_signing_digest,
)
from kee.anti_rollback import create_manifest, manifest_digest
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
from kee.trust_chain import (
    ITA_AUTHORIZATION_PROTOCOL,
    RootOfRootsTrustAnchor,
    TrustChainError,
    ita_authorization_signing_digest,
    root_of_roots_digest,
    verify_ita_authority_authorization,
    verify_root_anchored_trust_bundle,
    verify_root_anchored_trust_chain,
    verify_rotated_root_anchored_trust_chain,
    verify_transparency_policy_for_chain,
    transparency_log_key_registry_digest,
    ARCA_AUTHORIZATION_PROTOCOL,
    ARCA_AUTHORIZATION_SIGNATURE_DOMAIN,
    ARCA_PUBLICATION_EVIDENCE_PROTOCOL,
    ARCA_PUBLICATION_EVIDENCE_V2_PROTOCOL,
    ARCA_RETENTION_ATTESTATION_PROTOCOL,
    arca_receipt_object_digest,
    retention_attestation_signing_digest,
    verify_arca_evidence_for_policy,
    arca_publication_evidence_digest,
)


def key(seed: int):
    private = Ed25519PrivateKey.from_private_bytes(bytes([seed]) * 32)
    public = private.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return private, public


def fixture():
    root_a, pub_a = key(0x41)
    root_b, pub_b = key(0x42)
    ita_private, ita_public = key(0x51)
    root_keys = {"root-a": pub_a, "root-b": pub_b}
    anchor = RootOfRootsTrustAnchor(
        root_id="root-prod", generation=3, keys=root_keys,
        threshold=2, minimum_threshold=2,
        pinned_sha256=root_of_roots_digest(root_keys),
    )
    authorization = {
        "protocol": ITA_AUTHORIZATION_PROTOCOL,
        "ita_id": "ita-prod",
        "authority_key_id": "ita-key-v3",
        "public_key": ita_public.hex(),
        "not_before": "2026-01-01T00:00:00Z",
        "not_after": "2027-01-01T00:00:00Z",
        "revoked_at": None,
        "scope_id": "production",
        "root_generation": 3,
        "root_sha256": anchor.pinned_sha256,
    }
    message = ita_authorization_signing_digest(authorization)
    signatures = [
        {"root_signer_id": "root-a", "signature": root_a.sign(message).hex()},
        {"root_signer_id": "root-b", "signature": root_b.sign(message).hex()},
    ]
    return anchor, authorization, signatures, ita_public


def test_ita_authorization_requires_external_root_anchor_and_threshold():
    anchor, authorization, signatures, ita_public = fixture()
    verified = verify_ita_authority_authorization(
        authorization, signatures, trust_anchor=anchor,
        expected_ita_id="ita-prod", expected_authority_key_id="ita-key-v3",
        required_scope_id="production", verification_time="2026-12-26T12:00:00Z",
    )
    assert verified.public_key == ita_public
    assert verified.root_generation == 3
    assert verified.root_sha256 == anchor.pinned_sha256


def test_ita_authorization_rejects_unpinned_or_mismatched_root():
    anchor, authorization, signatures, _ = fixture()
    changed = dict(authorization, root_sha256="0" * 64)
    with pytest.raises(TrustChainError, match="pinned Root-of-Roots"):
        verify_ita_authority_authorization(
            changed, signatures, trust_anchor=anchor,
            expected_ita_id="ita-prod", expected_authority_key_id="ita-key-v3",
            required_scope_id="production", verification_time="2026-12-26T12:00:00Z",
        )


def test_ita_authorization_rejects_insufficient_or_unknown_signers():
    anchor, authorization, signatures, _ = fixture()
    with pytest.raises(TrustChainError, match="insufficient"):
        verify_ita_authority_authorization(
            authorization, signatures[:1], trust_anchor=anchor,
            expected_ita_id="ita-prod", expected_authority_key_id="ita-key-v3",
            required_scope_id="production", verification_time="2026-12-26T12:00:00Z",
        )
    unknown = [signatures[0], {"root_signer_id": "unknown", "signature": signatures[1]["signature"]}]
    with pytest.raises(TrustChainError, match="unknown Root-of-Roots"):
        verify_ita_authority_authorization(
            authorization, unknown, trust_anchor=anchor,
            expected_ita_id="ita-prod", expected_authority_key_id="ita-key-v3",
            required_scope_id="production", verification_time="2026-12-26T12:00:00Z",
        )


def test_ita_authorization_rejects_duplicate_signers_and_wrong_scope():
    anchor, authorization, signatures, _ = fixture()
    duplicate = [signatures[0], dict(signatures[0])]
    with pytest.raises(TrustChainError, match="duplicate"):
        verify_ita_authority_authorization(
            authorization, duplicate, trust_anchor=anchor,
            expected_ita_id="ita-prod", expected_authority_key_id="ita-key-v3",
            required_scope_id="production", verification_time="2026-12-26T12:00:00Z",
        )
    with pytest.raises(TrustChainError, match="scope mismatch"):
        verify_ita_authority_authorization(
            authorization, signatures, trust_anchor=anchor,
            expected_ita_id="ita-prod", expected_authority_key_id="ita-key-v3",
            required_scope_id="restricted", verification_time="2026-12-26T12:00:00Z",
        )


@pytest.mark.parametrize(
    ("changes", "message"),
    [
        ({"not_before": "2026-12-27T00:00:00Z"}, "not yet valid"),
        ({"not_after": "2026-12-26T12:00:00Z"}, "expired"),
        ({"revoked_at": "2026-12-26T11:59:59Z"}, "revoked"),
    ],
)
def test_ita_authorization_enforces_key_lifecycle(changes, message):
    anchor, authorization, signatures, _ = fixture()
    changed = dict(authorization, **changes)
    # Re-sign changed authorization with the two root keys.
    root_a, _ = key(0x41)
    root_b, _ = key(0x42)
    digest = ita_authorization_signing_digest(changed)
    signed = [
        {"root_signer_id": "root-a", "signature": root_a.sign(digest).hex()},
        {"root_signer_id": "root-b", "signature": root_b.sign(digest).hex()},
    ]
    with pytest.raises(TrustChainError, match=message):
        verify_ita_authority_authorization(
            changed, signed, trust_anchor=anchor,
            expected_ita_id="ita-prod", expected_authority_key_id="ita-key-v3",
            required_scope_id="production", verification_time="2026-12-26T12:00:00Z",
        )


def test_root_anchor_rejects_digest_mismatch_key_reuse_and_bad_threshold():
    _, pub_a = key(0x41)
    _, pub_b = key(0x42)
    with pytest.raises(TrustChainError, match="digest mismatch"):
        RootOfRootsTrustAnchor("root-prod", 1, {"a": pub_a}, 1, "0" * 64)
    with pytest.raises(TrustChainError, match="key material must be unique"):
        root_of_roots_digest({"a": pub_a, "b": pub_a})
    with pytest.raises(TrustChainError, match="threshold exceeds"):
        RootOfRootsTrustAnchor("root-prod", 1, {"a": pub_a}, 2, root_of_roots_digest({"a": pub_a}))


def test_ita_authorization_canonical_bytes_reject_whitespace_and_duplicate_json_keys():
    anchor, authorization, signatures, _ = fixture()
    raw = canonical_json(authorization)
    verified = verify_ita_authority_authorization(
        raw, signatures, trust_anchor=anchor,
        expected_ita_id="ita-prod", expected_authority_key_id="ita-key-v3",
        required_scope_id="production", verification_time="2026-12-26T12:00:00Z",
    )
    assert verified.ita_id == "ita-prod"
    with pytest.raises(TrustChainError, match="not canonical"):
        verify_ita_authority_authorization(
            raw + b" ", signatures, trust_anchor=anchor,
            expected_ita_id="ita-prod", expected_authority_key_id="ita-key-v3",
            required_scope_id="production", verification_time="2026-12-26T12:00:00Z",
        )
    duplicate = raw.replace(b'"ita_id":"ita-prod"', b'"ita_id":"ita-prod","ita_id":"attacker"')
    with pytest.raises(TrustChainError, match="invalid ITA authorization JSON"):
        verify_ita_authority_authorization(
            duplicate, signatures, trust_anchor=anchor,
            expected_ita_id="ita-prod", expected_authority_key_id="ita-key-v3",
            required_scope_id="production", verification_time="2026-12-26T12:00:00Z",
        )


def bundle_for_root(anchor):
    return {
        "protocol": TRUST_BUNDLE_PROTOCOL,
        "schema_version": 1,
        "ita_id": "ita-prod",
        "authority_key_id": "ita-key-v3",
        "generation": 1,
        "previous_bundle_sha256": None,
        "root_of_roots_generation": anchor.generation,
        "root_of_roots_sha256": anchor.pinned_sha256,
        "approver_root_generation": 1,
        "approver_root_sha256": "22" * 32,
        "policy_id": "policy-prod",
        "policy_sequence": 1,
        "policy_sha256": "33" * 32,
        "log_key_registry_sha256": "44" * 32,
        "arca_id": "arca-prod",
        "arca_key_id": "arca-key-v1",
        "arca_epoch": 1,
        "arca_manifest_sha256": "55" * 32,
        "arca_publication_evidence_sha256": "66" * 32,
        "issued_at": "2026-12-26T10:00:00Z",
        "expires_at": "2027-01-26T10:00:00Z",
        "scope": {
            "scope_id": "production",
            "complete": True,
            "tenant_streams": [
                {"tenant_ref": "tenant-a", "stream_ref": "stream-a"}
            ],
        },
        "algorithms": {
            "digest": "SHA-256",
            "signature": "Ed25519",
            "canonicalization": "kee-canonical-json-v1",
        },
        "revocations": [],
        "audit_change_sha256": "77" * 32,
    }


def test_root_anchored_verifier_authenticates_bundle_with_authorized_ita_key():
    anchor, authorization, signatures, ita_public = fixture()
    ita_private = Ed25519PrivateKey.from_private_bytes(bytes([0x51]) * 32)
    bundle = bundle_for_root(anchor)
    raw_bundle = canonical_json(bundle)
    signature = ita_private.sign(trust_state_bundle_signing_digest(bundle)).hex()
    verified = verify_root_anchored_trust_bundle(
        raw_bundle, signature, canonical_json(authorization), signatures,
        trust_anchor=anchor, expected_ita_id="ita-prod",
        expected_authority_key_id="ita-key-v3", required_scope_id="production",
        verification_time="2026-12-26T12:00:00Z",
    )
    assert verified.authority.public_key == ita_public
    assert verified.bundle.ita_id == "ita-prod"
    assert verified.bundle.root_of_roots_sha256 == anchor.pinned_sha256


def test_root_anchored_verifier_rejects_bundle_root_and_scope_substitution():
    anchor, authorization, signatures, _ = fixture()
    ita_private = Ed25519PrivateKey.from_private_bytes(bytes([0x51]) * 32)
    bundle = bundle_for_root(anchor)
    wrong_root = dict(bundle, root_of_roots_sha256="0" * 64)
    wrong_root_raw = canonical_json(wrong_root)
    wrong_root_sig = ita_private.sign(trust_state_bundle_signing_digest(wrong_root)).hex()
    with pytest.raises(TrustChainError, match="Root-of-Roots digest mismatch"):
        verify_root_anchored_trust_bundle(
            wrong_root_raw, wrong_root_sig, authorization, signatures,
            trust_anchor=anchor, expected_ita_id="ita-prod",
            expected_authority_key_id="ita-key-v3", required_scope_id="production",
            verification_time="2026-12-26T12:00:00Z",
        )
    wrong_scope = dict(bundle, scope={
        "scope_id": "different-scope", "complete": True,
        "tenant_streams": [{"tenant_ref": "tenant-a", "stream_ref": "stream-a"}],
    })
    wrong_scope_raw = canonical_json(wrong_scope)
    wrong_scope_sig = ita_private.sign(trust_state_bundle_signing_digest(wrong_scope)).hex()
    with pytest.raises(TrustChainError, match="scope does not match"):
        verify_root_anchored_trust_bundle(
            wrong_scope_raw, wrong_scope_sig, authorization, signatures,
            trust_anchor=anchor, expected_ita_id="ita-prod",
            expected_authority_key_id="ita-key-v3", required_scope_id="production",
            verification_time="2026-12-26T12:00:00Z",
        )


def test_root_anchored_verifier_rejects_bundle_signed_by_unrelated_key():
    anchor, authorization, signatures, _ = fixture()
    unrelated, _ = key(0x61)
    bundle = bundle_for_root(anchor)
    raw_bundle = canonical_json(bundle)
    bad_signature = unrelated.sign(trust_state_bundle_signing_digest(bundle)).hex()
    with pytest.raises(Exception, match="signature verification failed"):
        verify_root_anchored_trust_bundle(
            raw_bundle, bad_signature, authorization, signatures,
            trust_anchor=anchor, expected_ita_id="ita-prod",
            expected_authority_key_id="ita-key-v3", required_scope_id="production",
            verification_time="2026-12-26T12:00:00Z",
        )


def test_root_anchored_chain_binds_bundle_to_external_approver_root_genesis():
    anchor, authorization, signatures, _ = fixture()
    approver_a, approver_pub_a = key(0x61)
    approver_b, approver_pub_b = key(0x62)
    pinned_approver_root = {
        "approver-a": approver_pub_a,
        "approver-b": approver_pub_b,
    }
    bundle = bundle_for_root(anchor)
    bundle["approver_root_generation"] = 1
    bundle["approver_root_sha256"] = approver_root_digest(pinned_approver_root)
    ita_private = Ed25519PrivateKey.from_private_bytes(bytes([0x51]) * 32)
    raw_bundle = canonical_json(bundle)
    bundle_signature = ita_private.sign(trust_state_bundle_signing_digest(bundle)).hex()

    verified = verify_root_anchored_trust_chain(
        raw_bundle, bundle_signature, canonical_json(authorization), signatures, [],
        trust_anchor=anchor, expected_ita_id="ita-prod",
        expected_authority_key_id="ita-key-v3", required_scope_id="production",
        verification_time="2026-12-26T12:00:00Z",
        initial_approver_keys=pinned_approver_root,
        initial_root_threshold=2,
        initial_approver_root_generation=1,
        minimum_approver_root_threshold=2,
    )
    assert verified.bootstrap.bundle.approver_root_sha256 == approver_root_digest(pinned_approver_root)
    assert verified.approver_root.root_sha256 == approver_root_digest(pinned_approver_root)
    assert verified.approver_root.generation == 1
    assert dict(verified.approver_root.approver_keys) == pinned_approver_root


def test_root_anchored_chain_rejects_bundle_self_asserted_approver_root():
    anchor, authorization, signatures, _ = fixture()
    _, approver_pub_a = key(0x61)
    _, approver_pub_b = key(0x62)
    pinned_approver_root = {"approver-a": approver_pub_a, "approver-b": approver_pub_b}
    bundle = bundle_for_root(anchor)
    bundle["approver_root_generation"] = 1
    bundle["approver_root_sha256"] = "22" * 32
    ita_private = Ed25519PrivateKey.from_private_bytes(bytes([0x51]) * 32)
    raw_bundle = canonical_json(bundle)
    bundle_signature = ita_private.sign(trust_state_bundle_signing_digest(bundle)).hex()

    with pytest.raises(TrustChainError, match="approver-root digest"):
        verify_root_anchored_trust_chain(
            raw_bundle, bundle_signature, canonical_json(authorization), signatures, [],
            trust_anchor=anchor, expected_ita_id="ita-prod",
            expected_authority_key_id="ita-key-v3", required_scope_id="production",
            verification_time="2026-12-26T12:00:00Z",
            initial_approver_keys=pinned_approver_root,
            initial_root_threshold=2,
            initial_approver_root_generation=1,
            minimum_approver_root_threshold=2,
        )


def _policy_for_chain():
    return {
        "protocol": TRUST_POLICY_PROTOCOL,
        "policy_id": "policy-prod",
        "sequence": 1,
        "previous_policy_sha256": None,
        "issued_at": "2026-12-26T10:00:00Z",
        "expires_at": "2027-01-26T10:00:00Z",
        "approver_threshold": 2,
        "log_keys": [{
            "log_id": "log-prod",
            "key_id": "log-key-v1",
            "public_key": "11" * 32,
            "not_before": "2026-01-01T00:00:00Z",
            "not_after": "2027-01-01T00:00:00Z",
            "revoked_at": None,
        }],
    }


def _policy_signatures(policy, approver_a, approver_b):
    message = trust_policy_signing_digest(policy)
    return [
        {"approver_id": "approver-a", "signature": approver_a.sign(message).hex()},
        {"approver_id": "approver-b", "signature": approver_b.sign(message).hex()},
    ]


def _root_anchored_chain_with_policy(policy, registry_digest):
    anchor, authorization, root_signatures, _ = fixture()
    approver_a, approver_pub_a = key(0x61)
    approver_b, approver_pub_b = key(0x62)
    pinned_approver_root = {
        "approver-a": approver_pub_a,
        "approver-b": approver_pub_b,
    }
    bundle = bundle_for_root(anchor)
    bundle["approver_root_generation"] = 1
    bundle["approver_root_sha256"] = approver_root_digest(pinned_approver_root)
    bundle["policy_id"] = policy["policy_id"]
    bundle["policy_sequence"] = policy["sequence"]
    bundle["policy_sha256"] = trust_policy_digest(policy)
    bundle["log_key_registry_sha256"] = registry_digest
    ita_private = Ed25519PrivateKey.from_private_bytes(bytes([0x51]) * 32)
    raw_bundle = canonical_json(bundle)
    bundle_signature = ita_private.sign(trust_state_bundle_signing_digest(bundle)).hex()
    chain = verify_root_anchored_trust_chain(
        raw_bundle, bundle_signature, canonical_json(authorization), root_signatures, [],
        trust_anchor=anchor, expected_ita_id="ita-prod",
        expected_authority_key_id="ita-key-v3", required_scope_id="production",
        verification_time="2026-12-26T12:00:00Z",
        initial_approver_keys=pinned_approver_root,
        initial_root_threshold=2,
        initial_approver_root_generation=1,
        minimum_approver_root_threshold=2,
    )
    return chain, _policy_signatures(policy, approver_a, approver_b)


def test_policy_verification_uses_reconstructed_approver_root_and_bundle_digest():
    policy = _policy_for_chain()
    registry_digest = transparency_log_key_registry_digest(policy)
    assert registry_digest == "8aa2fa600f784241738ff36f6d31d7b83bb187096f4eeff580e88818e3e846ad"
    chain, signatures = _root_anchored_chain_with_policy(policy, registry_digest)

    verified = verify_transparency_policy_for_chain(
        chain, canonical_json(policy), canonical_json(signatures),
        verification_time="2026-12-26T12:00:00Z",
        previous_policy_sequence=0,
        previous_policy_sha256=None,
        minimum_policy_approver_threshold=2,
    )

    assert verified.policy.policy_sha256 == trust_policy_digest(policy)
    assert verified.log_key_registry_sha256 == registry_digest
    assert verified.policy.log_key_registry.resolve(
        log_id="log-prod", key_id="log-key-v1",
        issued_at="2026-12-26T12:00:00Z",
    ) == bytes.fromhex("11" * 32)


def test_policy_verification_rejects_registry_digest_not_bound_by_bundle():
    policy = _policy_for_chain()
    chain, signatures = _root_anchored_chain_with_policy(policy, "ff" * 32)

    with pytest.raises(TrustChainError, match="registry digest"):
        verify_transparency_policy_for_chain(
            chain, canonical_json(policy), canonical_json(signatures),
            verification_time="2026-12-26T12:00:00Z",
            previous_policy_sequence=0,
            previous_policy_sha256=None,
            minimum_policy_approver_threshold=2,
        )


def test_policy_verification_rejects_noncanonical_policy_evidence():
    policy = _policy_for_chain()
    registry_digest = transparency_log_key_registry_digest(policy)
    chain, signatures = _root_anchored_chain_with_policy(policy, registry_digest)

    with pytest.raises(TrustChainError, match="not canonical"):
        verify_transparency_policy_for_chain(
            chain, canonical_json(policy) + b" ", canonical_json(signatures),
            verification_time="2026-12-26T12:00:00Z",
            previous_policy_sequence=0,
            previous_policy_sha256=None,
        )


def _build_arca_evidence_fixture(with_retention=False, invalid_retention_signature=False, revocations=None):
    anchor, ita_authorization, root_signatures, _ = fixture()
    ita_private = Ed25519PrivateKey.from_private_bytes(bytes([0x51]) * 32)
    approver_a, approver_pub_a = key(0x61)
    approver_b, approver_pub_b = key(0x62)
    log_private, log_public = key(0x71)
    arca_private, arca_public = key(0x72)
    retention_private, retention_public = key(0x73)
    approver_root = {
        "approver-a": approver_pub_a,
        "approver-b": approver_pub_b,
    }
    policy = {
        "protocol": TRUST_POLICY_PROTOCOL,
        "policy_id": "policy-prod",
        "sequence": 1,
        "previous_policy_sha256": None,
        "issued_at": "2026-12-26T10:00:00Z",
        "expires_at": "2027-01-26T10:00:00Z",
        "approver_threshold": 2,
        "log_keys": [{
            "log_id": "log-prod",
            "key_id": "log-key-v1",
            "public_key": log_public.hex(),
            "not_before": "2026-01-01T00:00:00Z",
            "not_after": "2027-01-01T00:00:00Z",
            "revoked_at": None,
        }],
    }
    policy_signatures = _policy_signatures(policy, approver_a, approver_b)
    scope = {
        "scope_id": "production",
        "complete": True,
        "tenant_streams": [
            {"tenant_ref": "tenant-a", "stream_ref": "stream-a"}
        ],
    }
    entries = [{
        "tenant_ref": "tenant-a",
        "stream_ref": "stream-a",
        "anchor_sequence": 1,
        "witness_sequence": 1,
        "checkpoint_sha256": "aa" * 32,
        "anchor_receipt_sha256": "bb" * 32,
        "witness_record_sha256": "cc" * 32,
        "peer_head_sequence": 1,
        "peer_head_sha256": "dd" * 32,
        "quorum_verified": True,
        "unresolved_conflict_count": 0,
        "conflict_set_sha256": None,
        "observation_generation": 1,
        "observation_ledger_sha256": "ee" * 32,
        "last_reconciliation_epoch": 1,
    }]
    manifest = create_manifest(
        checkpoint_authority_id="arca-prod",
        authority_key_id="arca-key-v1",
        epoch=1,
        previous_manifest_sha256=None,
        created_at="2026-12-26T11:00:00Z",
        policy_id="policy-prod",
        scope=scope,
        entries=entries,
        witness_membership_digest="f1" * 32,
        verifier_set_digest="f2" * 32,
        software_protocol_versions={"kee": "m052-f7d-v1"},
    )
    arca_manifest_sha256 = manifest_digest(manifest)
    signed_manifest = {
        "manifest": manifest,
        "signature_hex": arca_private.sign(bytes.fromhex(arca_manifest_sha256)).hex(),
        "manifest_sha256": arca_manifest_sha256,
    }
    leaf = {
        "protocol": RECEIPT_PROTOCOL,
        "log_id": "log-prod",
        "manifest_sha256": arca_manifest_sha256,
        "epoch": 1,
    }
    receipt = {
        "protocol": RECEIPT_PROTOCOL,
        "log_id": "log-prod",
        "manifest_sha256": arca_manifest_sha256,
        "epoch": 1,
        "leaf_index": 0,
        "tree_size": 1,
        "tree_root_sha256": log_leaf_hash(leaf).hex(),
        "issued_at": "2026-12-26T11:05:00Z",
        "log_key_id": "log-key-v1",
        "inclusion_proof": [],
        "signature": "00" * 64,
    }
    receipt["signature"] = log_private.sign(publication_receipt_digest(receipt)).hex()
    if with_retention:
        retention_attestation = {
            "protocol": ARCA_RETENTION_ATTESTATION_PROTOCOL,
            "retention_authority_id": "retention-prod",
            "retention_key_id": "retention-key-v1",
            "manifest_sha256": arca_manifest_sha256,
            "receipt_object_sha256": arca_receipt_object_digest(receipt),
            "log_id": "log-prod",
            "tree_size": 1,
            "tree_root_sha256": receipt["tree_root_sha256"],
            "retention_policy_id": "retention-7y",
            "issued_at": "2026-12-26T11:10:00Z",
            "retention_until": "2033-12-26T00:00:00Z",
            "signature": "00" * 64,
        }
        if not invalid_retention_signature:
            retention_attestation["signature"] = retention_private.sign(
                retention_attestation_signing_digest(retention_attestation)
            ).hex()
        evidence = {
            "protocol": ARCA_PUBLICATION_EVIDENCE_V2_PROTOCOL,
            "receipt": receipt,
            "consistency_proof": [],
            "retention_attestation": retention_attestation,
        }
    else:
        evidence = {
            "protocol": ARCA_PUBLICATION_EVIDENCE_PROTOCOL,
            "receipt": receipt,
            "consistency_proof": [],
        }
    evidence_sha256 = arca_publication_evidence_digest(evidence)

    bundle = bundle_for_root(anchor)
    bundle["revocations"] = list(revocations or [])
    bundle["approver_root_generation"] = 1
    bundle["approver_root_sha256"] = approver_root_digest(approver_root)
    bundle["policy_id"] = "policy-prod"
    bundle["policy_sequence"] = 1
    bundle["policy_sha256"] = trust_policy_digest(policy)
    bundle["log_key_registry_sha256"] = transparency_log_key_registry_digest(policy)
    bundle["arca_id"] = "arca-prod"
    bundle["arca_key_id"] = "arca-key-v1"
    bundle["arca_epoch"] = 1
    bundle["arca_manifest_sha256"] = arca_manifest_sha256
    bundle["arca_publication_evidence_sha256"] = evidence_sha256
    raw_bundle = canonical_json(bundle)
    bundle_signature = ita_private.sign(trust_state_bundle_signing_digest(bundle)).hex()
    chain = verify_root_anchored_trust_chain(
        raw_bundle, bundle_signature, canonical_json(ita_authorization), root_signatures, [],
        trust_anchor=anchor, expected_ita_id="ita-prod",
        expected_authority_key_id="ita-key-v3", required_scope_id="production",
        verification_time="2026-12-26T12:00:00Z",
        initial_approver_keys=approver_root,
        initial_root_threshold=2,
        initial_approver_root_generation=1,
        minimum_approver_root_threshold=2,
    )
    verified_policy = verify_transparency_policy_for_chain(
        chain, canonical_json(policy), canonical_json(policy_signatures),
        verification_time="2026-12-26T12:00:00Z",
        previous_policy_sequence=0,
        previous_policy_sha256=None,
        minimum_policy_approver_threshold=2,
    )
    arca_authorization = {
        "protocol": ARCA_AUTHORIZATION_PROTOCOL,
        "ita_id": "ita-prod",
        "authority_key_id": "ita-key-v3",
        "arca_id": "arca-prod",
        "arca_key_id": "arca-key-v1",
        "public_key": arca_public.hex(),
        "policy_id": "policy-prod",
        "scope_id": "production",
        "not_before": "2026-01-01T00:00:00Z",
        "not_after": "2027-01-01T00:00:00Z",
        "revoked_at": None,
    }
    arca_auth_signature = ita_private.sign(
        sha256(
            ARCA_AUTHORIZATION_SIGNATURE_DOMAIN + canonical_json(arca_authorization)
        ).digest()
    ).hex()
    return {
        "verified_policy": verified_policy,
        "arca_authorization": arca_authorization,
        "arca_auth_signature": arca_auth_signature,
        "signed_manifest": signed_manifest,
        "entries": entries,
        "evidence": evidence,
        "bundle": bundle,
        "retention_public": retention_public,
    }


def test_arca_manifest_entries_and_publication_receipt_are_bound_to_policy():
    fixture_data = _build_arca_evidence_fixture()
    verified = verify_arca_evidence_for_policy(
        fixture_data["verified_policy"],
        canonical_json(fixture_data["arca_authorization"]),
        fixture_data["arca_auth_signature"],
        canonical_json(fixture_data["signed_manifest"]),
        canonical_json(fixture_data["entries"]),
        canonical_json(fixture_data["evidence"]),
        expected_log_id="log-prod",
        verification_time="2026-12-26T12:00:00Z",
    )
    assert verified.arca_id == "arca-prod"
    assert verified.epoch == 1
    assert verified.manifest_sha256 == fixture_data["bundle"]["arca_manifest_sha256"]
    assert verified.log_id == "log-prod"
    assert verified.tree_size == 1
    assert verified.consistency_verified is False
    assert verified.retention_proven is False
    assert verified.retention_attestation_verified is False
    assert verified.entry_count == 1
    assert verified.bundle_revocation_status.revocation_records_evaluated == 0


def test_arca_consistency_requires_external_previous_tree_head():
    fixture_data = _build_arca_evidence_fixture()
    receipt = fixture_data["evidence"]["receipt"]
    verified = verify_arca_evidence_for_policy(
        fixture_data["verified_policy"],
        canonical_json(fixture_data["arca_authorization"]),
        fixture_data["arca_auth_signature"],
        canonical_json(fixture_data["signed_manifest"]),
        canonical_json(fixture_data["entries"]),
        canonical_json(fixture_data["evidence"]),
        expected_log_id="log-prod",
        verification_time="2026-12-26T12:00:00Z",
        previous_tree_head={
            "log_id": "log-prod",
            "tree_size": 1,
            "tree_root_sha256": receipt["tree_root_sha256"],
        },
    )
    assert verified.consistency_verified is True


def test_arca_verifier_rejects_manifest_scope_substitution_and_evidence_digest_mismatch():
    fixture_data = _build_arca_evidence_fixture()
    changed_manifest = dict(fixture_data["signed_manifest"])
    changed_payload = dict(changed_manifest["manifest"])
    changed_payload["scope"] = {
        "scope_id": "production",
        "complete": False,
        "tenant_streams": [{"tenant_ref": "tenant-a", "stream_ref": "stream-a"}],
    }
    changed_manifest["manifest"] = changed_payload
    # Re-signing the altered manifest does not bypass the bundle's digest commitment.
    arca_private = Ed25519PrivateKey.from_private_bytes(bytes([0x72]) * 32)
    changed_digest = manifest_digest(changed_payload)
    changed_manifest["manifest_sha256"] = changed_digest
    changed_manifest["signature_hex"] = arca_private.sign(bytes.fromhex(changed_digest)).hex()
    with pytest.raises(TrustChainError, match="manifest digest"):
        verify_arca_evidence_for_policy(
            fixture_data["verified_policy"],
            canonical_json(fixture_data["arca_authorization"]),
            fixture_data["arca_auth_signature"],
            canonical_json(changed_manifest),
            canonical_json(fixture_data["entries"]),
            canonical_json(fixture_data["evidence"]),
            expected_log_id="log-prod",
            verification_time="2026-12-26T12:00:00Z",
        )


def test_arca_publication_evidence_digest_fixed_vector():
    evidence = {
        "protocol": ARCA_PUBLICATION_EVIDENCE_PROTOCOL,
        "receipt": {"marker": "vector"},
        "consistency_proof": [],
    }
    assert arca_publication_evidence_digest(evidence) == (
        "8b537e681a8dd07f557bc9083260879d5141458082787217aa24f87bdb19758d"
    )



def test_rotated_root_anchor_is_reconstructed_before_ita_authorization():
    old_a, old_pub_a = key(0x41)
    old_b, old_pub_b = key(0x42)
    new_c, new_pub_c = key(0x43)
    new_d, new_pub_d = key(0x44)
    genesis_keys = {"root-a": old_pub_a, "root-b": old_pub_b}
    active_keys = {"root-c": new_pub_c, "root-d": new_pub_d}
    genesis = RootOfRootsTrustAnchor(
        root_id="root-prod", generation=1, keys=genesis_keys,
        threshold=2, minimum_threshold=2,
        pinned_sha256=root_of_roots_digest(genesis_keys),
    )
    transition = {
        "protocol": ROOT_OF_ROOTS_ROTATION_PROTOCOL,
        "root_id": "root-prod",
        "sequence": 1,
        "previous_transition_sha256": None,
        "issued_at": "2026-12-26T10:00:00Z",
        "expires_at": "2027-01-26T00:00:00Z",
        "old_root_sha256": root_of_roots_keyset_digest(genesis_keys),
        "new_root_threshold": 2,
        "new_signers": [
            {"root_signer_id": name, "public_key": public.hex()}
            for name, public in sorted(active_keys.items())
        ],
    }
    message = root_of_roots_signing_digest(transition)
    rotation_signatures = [
        {"role": "old", "root_signer_id": "root-a", "signature": old_a.sign(message).hex()},
        {"role": "old", "root_signer_id": "root-b", "signature": old_b.sign(message).hex()},
        {"role": "new", "root_signer_id": "root-c", "signature": new_c.sign(message).hex()},
        {"role": "new", "root_signer_id": "root-d", "signature": new_d.sign(message).hex()},
    ]

    ita_private, ita_public = key(0x51)
    authorization = {
        "protocol": ITA_AUTHORIZATION_PROTOCOL,
        "ita_id": "ita-prod",
        "authority_key_id": "ita-key-v3",
        "public_key": ita_public.hex(),
        "not_before": "2026-01-01T00:00:00Z",
        "not_after": "2027-01-01T00:00:00Z",
        "revoked_at": None,
        "scope_id": "production",
        "root_generation": 2,
        "root_sha256": root_of_roots_keyset_digest(active_keys),
    }
    auth_digest = ita_authorization_signing_digest(authorization)
    auth_signatures = [
        {"root_signer_id": name, "signature": private.sign(auth_digest).hex()}
        for name, private in (("root-c", new_c), ("root-d", new_d))
    ]

    approver_a, approver_pub_a = key(0x61)
    approver_b, approver_pub_b = key(0x62)
    approver_keys = {"approver-a": approver_pub_a, "approver-b": approver_pub_b}
    bundle = bundle_for_root(genesis)
    bundle["root_of_roots_generation"] = 2
    bundle["root_of_roots_sha256"] = root_of_roots_keyset_digest(active_keys)
    bundle["approver_root_generation"] = 1
    bundle["approver_root_sha256"] = approver_root_digest(approver_keys)
    raw_bundle = canonical_json(bundle)
    bundle_signature = ita_private.sign(trust_state_bundle_signing_digest(bundle)).hex()

    verified = verify_rotated_root_anchored_trust_chain(
        raw_bundle, bundle_signature,
        canonical_json(authorization), canonical_json(auth_signatures),
        [(canonical_json(transition), canonical_json(rotation_signatures))],
        [],
        genesis_trust_anchor=genesis,
        expected_ita_id="ita-prod",
        expected_authority_key_id="ita-key-v3",
        required_scope_id="production",
        verification_time="2026-12-26T12:00:00Z",
        initial_approver_keys=approver_keys,
        initial_approver_root_threshold=2,
        initial_approver_root_generation=1,
        minimum_root_threshold=2,
        minimum_approver_root_threshold=2,
    )
    assert verified.root_of_roots.generation == 2
    assert verified.root_of_roots.root_sha256 == bundle["root_of_roots_sha256"]
    assert verified.trust_chain.bootstrap.authority.root_generation == 2


def test_rotated_root_anchor_rejects_noncanonical_transition_bytes():
    root_a, pub_a = key(0x41)
    root_b, pub_b = key(0x42)
    keys = {"root-a": pub_a, "root-b": pub_b}
    anchor = RootOfRootsTrustAnchor(
        root_id="root-prod", generation=1, keys=keys,
        threshold=2, minimum_threshold=2,
        pinned_sha256=root_of_roots_digest(keys),
    )
    bundle = bundle_for_root(anchor)
    ita_private, ita_public = key(0x51)
    authorization = {
        "protocol": ITA_AUTHORIZATION_PROTOCOL,
        "ita_id": "ita-prod", "authority_key_id": "ita-key-v3",
        "public_key": ita_public.hex(),
        "not_before": "2026-01-01T00:00:00Z", "not_after": "2027-01-01T00:00:00Z",
        "revoked_at": None, "scope_id": "production",
        "root_generation": 1, "root_sha256": anchor.pinned_sha256,
    }
    auth_digest = ita_authorization_signing_digest(authorization)
    auth_signatures = [
        {"root_signer_id": name, "signature": private.sign(auth_digest).hex()}
        for name, private in (("root-a", root_a), ("root-b", root_b))
    ]
    approver_a, approver_pub_a = key(0x61)
    approver_b, approver_pub_b = key(0x62)
    approver_keys = {"approver-a": approver_pub_a, "approver-b": approver_pub_b}
    bundle["approver_root_sha256"] = approver_root_digest(approver_keys)
    raw_bundle = canonical_json(bundle)
    bundle_signature = ita_private.sign(trust_state_bundle_signing_digest(bundle)).hex()
    with pytest.raises(TrustChainError, match="not canonical"):
        verify_rotated_root_anchored_trust_chain(
            raw_bundle, bundle_signature,
            canonical_json(authorization), canonical_json(auth_signatures),
            [(b'{} ', b'[]')], [],
            genesis_trust_anchor=anchor,
            expected_ita_id="ita-prod",
            expected_authority_key_id="ita-key-v3",
            required_scope_id="production",
            verification_time="2026-12-26T12:00:00Z",
            initial_approver_keys=approver_keys,
            initial_approver_root_threshold=2,
            initial_approver_root_generation=1,
        )


def test_arca_v2_verifies_independently_pinned_retention_attestation():
    fixture_data = _build_arca_evidence_fixture(with_retention=True)
    verified = verify_arca_evidence_for_policy(
        fixture_data["verified_policy"],
        canonical_json(fixture_data["arca_authorization"]),
        fixture_data["arca_auth_signature"],
        canonical_json(fixture_data["signed_manifest"]),
        canonical_json(fixture_data["entries"]),
        canonical_json(fixture_data["evidence"]),
        expected_log_id="log-prod",
        verification_time="2026-12-26T12:00:00Z",
        trusted_retention_keys={
            "retention-prod": {"retention-key-v1": fixture_data["retention_public"]}
        },
        expected_retention_authority_id="retention-prod",
        expected_retention_key_id="retention-key-v1",
        expected_retention_policy_id="retention-7y",
        minimum_retention_until="2030-01-01T00:00:00Z",
    )
    assert verified.retention_attestation_verified is True
    assert verified.retention_until == "2033-12-26T00:00:00Z"
    assert verified.retention_policy_id == "retention-7y"
    # A signed attestation authenticates a retention claim; it does not prove
    # the storage operator's real-world WORM controls or admin independence.
    assert verified.retention_proven is False


def test_arca_v2_rejects_unpinned_retention_key_bad_signature_and_short_horizon():
    fixture_data = _build_arca_evidence_fixture(with_retention=True)
    common = {
        "verified_policy": fixture_data["verified_policy"],
        "arca_authorization_bytes": canonical_json(fixture_data["arca_authorization"]),
        "arca_authorization_signature": fixture_data["arca_auth_signature"],
        "signed_manifest_bytes": canonical_json(fixture_data["signed_manifest"]),
        "snapshot_entries_bytes": canonical_json(fixture_data["entries"]),
        "publication_evidence_bytes": canonical_json(fixture_data["evidence"]),
        "expected_log_id": "log-prod",
        "verification_time": "2026-12-26T12:00:00Z",
        "expected_retention_authority_id": "retention-prod",
        "expected_retention_key_id": "retention-key-v1",
        "expected_retention_policy_id": "retention-7y",
        "minimum_retention_until": "2030-01-01T00:00:00Z",
    }
    with pytest.raises(TrustChainError, match="not pinned"):
        verify_arca_evidence_for_policy(
            **common, trusted_retention_keys={"other": {"key": fixture_data["retention_public"]}}
        )

    invalid = _build_arca_evidence_fixture(
        with_retention=True, invalid_retention_signature=True
    )
    with pytest.raises(TrustChainError, match="signature verification failed"):
        verify_arca_evidence_for_policy(
            invalid["verified_policy"],
            canonical_json(invalid["arca_authorization"]),
            invalid["arca_auth_signature"],
            canonical_json(invalid["signed_manifest"]),
            canonical_json(invalid["entries"]),
            canonical_json(invalid["evidence"]),
            expected_log_id="log-prod",
            verification_time="2026-12-26T12:00:00Z",
            trusted_retention_keys={
                "retention-prod": {"retention-key-v1": invalid["retention_public"]}
            },
            expected_retention_authority_id="retention-prod",
            expected_retention_key_id="retention-key-v1",
            expected_retention_policy_id="retention-7y",
            minimum_retention_until="2030-01-01T00:00:00Z",
        )

    long_horizon = dict(common, minimum_retention_until="2035-01-01T00:00:00Z")
    with pytest.raises(TrustChainError, match="minimum"):
        verify_arca_evidence_for_policy(
            **long_horizon,
            trusted_retention_keys={
                "retention-prod": {"retention-key-v1": fixture_data["retention_public"]}
            },
        )


def test_arca_publication_evidence_v2_digest_fixed_vector():
    evidence = {
        "protocol": ARCA_PUBLICATION_EVIDENCE_V2_PROTOCOL,
        "receipt": {"marker": "vector"},
        "consistency_proof": [],
        "retention_attestation": {"marker": "retention"},
    }
    assert arca_publication_evidence_digest(evidence) == (
        "80e13a93b6d7c3634938772945429d5c790d05a70b6a3ad3123cd84d8d9eb591"
    )


@pytest.mark.parametrize(
    ("object_type", "object_id"),
    [
        ("ita_authority_key", "ita-key-v3"),
        ("root_of_roots_key", "root-a"),
        ("approver_key", "approver-a"),
        ("trust_policy", "policy-prod"),
        ("transparency_log_key", "log-prod:log-key-v1"),
        ("arca_key", "arca-key-v1"),
    ],
)
def test_authenticated_bundle_revocations_fail_closed_for_active_nested_objects(object_type, object_id):
    revocation = {
        "object_type": object_type,
        "object_id": object_id,
        "revoked_at": "2026-12-26T11:30:00Z",
        "reason_sha256": "f3" * 32,
    }
    fixture_data = _build_arca_evidence_fixture(revocations=[revocation])
    with pytest.raises(TrustChainError, match="revokes active"):
        verify_arca_evidence_for_policy(
            fixture_data["verified_policy"],
            canonical_json(fixture_data["arca_authorization"]),
            fixture_data["arca_auth_signature"],
            canonical_json(fixture_data["signed_manifest"]),
            canonical_json(fixture_data["entries"]),
            canonical_json(fixture_data["evidence"]),
            expected_log_id="log-prod",
            verification_time="2026-12-26T12:00:00Z",
        )


def test_future_bundle_revocation_is_reported_but_not_yet_applied():
    revocation = {
        "object_type": "arca_key",
        "object_id": "arca-key-v1",
        "revoked_at": "2030-01-01T00:00:00Z",
        "reason_sha256": "f4" * 32,
    }
    fixture_data = _build_arca_evidence_fixture(revocations=[revocation])
    verified = verify_arca_evidence_for_policy(
        fixture_data["verified_policy"],
        canonical_json(fixture_data["arca_authorization"]),
        fixture_data["arca_auth_signature"],
        canonical_json(fixture_data["signed_manifest"]),
        canonical_json(fixture_data["entries"]),
        canonical_json(fixture_data["evidence"]),
        expected_log_id="log-prod",
        verification_time="2026-12-26T12:00:00Z",
    )
    assert verified.bundle_revocation_status.future_revocations_matched == 1


def test_f7e_c_builder_commits_only_verified_f7e_b_results(tmp_path):
    fixture_data = _build_arca_evidence_fixture()
    receipt = fixture_data["evidence"]["receipt"]
    verified_arca = verify_arca_evidence_for_policy(
        fixture_data["verified_policy"],
        canonical_json(fixture_data["arca_authorization"]),
        fixture_data["arca_auth_signature"],
        canonical_json(fixture_data["signed_manifest"]),
        canonical_json(fixture_data["entries"]),
        canonical_json(fixture_data["evidence"]),
        expected_log_id="log-prod",
        verification_time="2026-12-26T12:00:00Z",
        previous_tree_head={
            "log_id": "log-prod",
            "tree_size": 1,
            "tree_root_sha256": receipt["tree_root_sha256"],
        },
    )
    initial = TrustChainHighWater.empty(
        scope_id="production",
        log_id="log-prod",
        updated_at="2026-12-26T10:00:00Z",
    )
    initial = replace(
        initial,
        log_tree_size=1,
        log_tree_root_sha256=receipt["tree_root_sha256"],
        consistency_verified=True,
    )
    candidate = build_trust_chain_high_water(
        fixture_data["verified_policy"].chain,
        fixture_data["verified_policy"],
        verified_arca,
        previous_state=initial,
        verification_time="2026-12-26T12:00:00Z",
    )
    assert candidate.previous_state_sha256 == initial.state_sha256
    assert candidate.bundle_generation == 1
    assert candidate.policy_sequence == 1
    assert candidate.arca_epoch == 1
    assert candidate.consistency_verified is True

    store = SQLiteTrustChainHighWaterStore(tmp_path / "integrated-high-water.sqlite")
    store.initialize(initial)
    committed = store.commit(
        candidate, expected_current_sha256=initial.state_sha256
    )
    assert committed.state == candidate
    assert committed.revision == 2
