from __future__ import annotations

from types import MappingProxyType

import pytest

from kee.anchor_protocol import canonical_json
from kee.arca_epoch_adapter import (
    ARCA_EPOCH_EVIDENCE_PROTOCOL,
    ARCA_EPOCH_PROFILE,
    ARCA_EPOCH_PROTOCOL,
    verify_arca_epoch_candidate,
)
from kee.unified_verifier_state import VerifierStateCandidate, VerifierValidationContext
from kee.verifier_registry import VerifierRegistryError


FIELDS = {
    "protocol", "arca_id", "epoch", "previous_manifest_sha256",
    "manifest_sha256", "publication_evidence_sha256", "bundle_generation",
    "bundle_sha256", "policy_id", "policy_sequence", "policy_sha256",
    "scope_id", "log_id", "log_key_id", "tree_size", "tree_root_sha256",
    "tree_head_object_sha256",
}


def context(batch=()):
    return VerifierValidationContext(
        heads=MappingProxyType({}),
        batch=tuple(batch),
        records=MappingProxyType({}),
    )


def candidate(*, domain="arca_epoch", profile=ARCA_EPOCH_PROFILE,
              obj=None, evidence=None):
    if obj is None:
        obj = {
            "protocol": ARCA_EPOCH_PROTOCOL,
            "arca_id": "arca-prod",
            "epoch": 1,
            "previous_manifest_sha256": None,
            "manifest_sha256": "a" * 64,
            "publication_evidence_sha256": "b" * 64,
            "bundle_generation": 1,
            "bundle_sha256": "c" * 64,
            "policy_id": "policy-prod",
            "policy_sequence": 1,
            "policy_sha256": "d" * 64,
            "scope_id": "scope-prod",
            "log_id": "log-prod",
            "log_key_id": "log-key-1",
            "tree_size": 1,
            "tree_root_sha256": "e" * 64,
            "tree_head_object_sha256": "f" * 64,
        }
    if evidence is None:
        evidence = {
            "protocol": ARCA_EPOCH_EVIDENCE_PROTOCOL,
            "trust_bundle": {},
            "trust_bundle_signature": "00" * 64,
            "arca_authorization": {},
            "arca_authorization_signature": "00" * 64,
            "signed_manifest": {},
            "snapshot_entries": [],
            "publication_evidence": {},
        }
    return VerifierStateCandidate(
        domain=domain, subject_id="arca-prod", sequence=1,
        predecessor_sha256=None, scope="scope-prod",
        canonical_object=canonical_json(obj),
        canonical_evidence=canonical_json(evidence),
        verification_profile=profile,
    )


def test_rejects_non_arca_domain():
    with pytest.raises(VerifierRegistryError, match="another state domain"):
        verify_arca_epoch_candidate(
            candidate(domain="trust_policy"), context(), {}, "2026-12-27T00:00:00Z"
        )


def test_rejects_unsupported_profile():
    with pytest.raises(VerifierRegistryError, match="unsupported ARCA Epoch verification profile"):
        verify_arca_epoch_candidate(
            candidate(profile="unknown"), context(), {}, "2026-12-27T00:00:00Z"
        )


def test_rejects_candidate_object_schema_mismatch():
    obj = {
        "protocol": ARCA_EPOCH_PROTOCOL,
        "arca_id": "arca-prod",
    }
    with pytest.raises(VerifierRegistryError, match="invalid exact schema"):
        verify_arca_epoch_candidate(
            candidate(obj=obj), context(), {}, "2026-12-27T00:00:00Z"
        )


def test_rejects_evidence_schema_mismatch():
    evidence = {"protocol": ARCA_EPOCH_EVIDENCE_PROTOCOL}
    with pytest.raises(VerifierRegistryError, match="invalid exact schema"):
        verify_arca_epoch_candidate(
            candidate(evidence=evidence), context(), {}, "2026-12-27T00:00:00Z"
        )


def test_requires_pinned_arca_and_log_identities():
    with pytest.raises(VerifierRegistryError, match="arca_id must be a valid identifier"):
        verify_arca_epoch_candidate(
            candidate(), context(), {}, "2026-12-27T00:00:00Z"
        )


@pytest.mark.parametrize(
    ("field", "value", "message"),
    [
        ("epoch", True, "epoch must be an integer"),
        ("bundle_generation", True, "bundle_generation must be an integer"),
        ("policy_sequence", True, "policy_sequence must be an integer"),
        ("tree_size", True, "tree_size must be an integer"),
    ],
)
def test_rejects_boolean_integer_fields(field, value, message):
    obj = {
        "protocol": ARCA_EPOCH_PROTOCOL,
        "arca_id": "arca-prod",
        "epoch": 1,
        "previous_manifest_sha256": None,
        "manifest_sha256": "a" * 64,
        "publication_evidence_sha256": "b" * 64,
        "bundle_generation": 1,
        "bundle_sha256": "c" * 64,
        "policy_id": "policy-prod",
        "policy_sequence": 1,
        "policy_sha256": "d" * 64,
        "scope_id": "scope-prod",
        "log_id": "log-prod",
        "log_key_id": "log-key-1",
        "tree_size": 1,
        "tree_root_sha256": "e" * 64,
        "tree_head_object_sha256": "f" * 64,
    }
    obj[field] = value
    with pytest.raises(VerifierRegistryError, match=message):
        verify_arca_epoch_candidate(
            candidate(obj=obj), context(),
            {"arca_id": "arca-prod", "expected_log_id": "log-prod"},
            "2026-12-27T00:00:00Z",
        )


def test_composes_verified_dependencies_and_accepts_exact_tree_head(monkeypatch):
    from types import SimpleNamespace

    import kee.arca_epoch_adapter as adapter

    tree_obj = {
        "log_id": "log-prod",
        "log_key_id": "log-key-1",
        "tree_size": 1,
        "tree_root_sha256": "e" * 64,
        "manifest_epoch": 1,
        "manifest_sha256": "a" * 64,
        "policy_id": "policy-prod",
        "policy_sha256": "d" * 64,
        "scope": "scope-prod",
    }
    receipt = {"receipt_marker": "signed"}
    proof = []
    tree_evidence = {
        "protocol": "kee.verifier.transparency.tree_head.evidence.v1",
        "receipt": receipt,
        "consistency_proof": proof,
    }
    tree_candidate_value = VerifierStateCandidate(
        domain="transparency_tree_head",
        subject_id="log-prod",
        sequence=1,
        predecessor_sha256=None,
        scope="scope-prod",
        canonical_object=canonical_json(tree_obj),
        canonical_evidence=canonical_json(tree_evidence),
        verification_profile="transparency-tree-head-v1",
    )
    arca_obj = {
        "protocol": ARCA_EPOCH_PROTOCOL,
        "arca_id": "arca-prod",
        "epoch": 1,
        "previous_manifest_sha256": None,
        "manifest_sha256": "a" * 64,
        "publication_evidence_sha256": "b" * 64,
        "bundle_generation": 1,
        "bundle_sha256": "c" * 64,
        "policy_id": "policy-prod",
        "policy_sequence": 1,
        "policy_sha256": "d" * 64,
        "scope_id": "scope-prod",
        "log_id": "log-prod",
        "log_key_id": "log-key-1",
        "tree_size": 1,
        "tree_root_sha256": "e" * 64,
        "tree_head_object_sha256": tree_candidate_value.object_sha256,
    }
    arca_evidence = {
        "protocol": ARCA_EPOCH_EVIDENCE_PROTOCOL,
        "trust_bundle": {"generation": 1},
        "trust_bundle_signature": "00" * 64,
        "arca_authorization": {},
        "arca_authorization_signature": "00" * 64,
        "signed_manifest": {
            "manifest": {"previous_manifest_sha256": None},
        },
        "snapshot_entries": [],
        "publication_evidence": {
            "receipt": receipt,
            "consistency_proof": proof,
        },
    }
    arca_candidate = VerifierStateCandidate(
        domain="arca_epoch",
        subject_id="arca-prod",
        sequence=1,
        predecessor_sha256=None,
        scope="scope-prod",
        canonical_object=canonical_json(arca_obj),
        canonical_evidence=canonical_json(arca_evidence),
        verification_profile=ARCA_EPOCH_PROFILE,
    )
    fake_bundle = SimpleNamespace(
        bundle_sha256="c" * 64,
        generation=1,
        root_of_roots_generation=1,
        root_of_roots_sha256="1" * 64,
        arca_id="arca-prod",
        arca_epoch=1,
        arca_manifest_sha256="a" * 64,
        arca_publication_evidence_sha256="b" * 64,
        scope_id="scope-prod",
        policy_id="policy-prod",
        policy_sequence=1,
        policy_sha256="d" * 64,
        log_key_registry_sha256="2" * 64,
        approver_root_generation=1,
        approver_root_sha256="3" * 64,
        arca_key_id="arca-key-1",
    )
    fake_policy = SimpleNamespace(policy=object())
    fake_policy_candidate = SimpleNamespace(
        canonical_object=canonical_json({
            "policy_id": "policy-prod", "sequence": 1,
        })
    )
    fake_arca = SimpleNamespace(
        arca_id="arca-prod",
        epoch=1,
        manifest_sha256="a" * 64,
        publication_evidence_sha256="b" * 64,
        scope_id="scope-prod",
        log_id="log-prod",
        log_key_id="log-key-1",
        tree_size=1,
        tree_root_sha256="e" * 64,
    )
    ita = SimpleNamespace(
        authority=SimpleNamespace(
            ita_id="ita-prod",
            authority_key_id="ita-key-1",
            public_key=b"k" * 32,
        ),
        root_anchor=SimpleNamespace(generation=1, pinned_sha256="1" * 64),
    )

    monkeypatch.setattr(adapter, "_ita_context", lambda *args: ita)
    monkeypatch.setattr(adapter, "_accepted_approver_root",
                        lambda *args: SimpleNamespace(generation=1, root_sha256="3" * 64))
    monkeypatch.setattr(adapter, "_policy_context",
                        lambda *args: (SimpleNamespace(verified_policy=fake_policy), fake_policy_candidate))
    monkeypatch.setattr(adapter, "verify_trust_state_bundle", lambda *args, **kwargs: fake_bundle)
    monkeypatch.setattr(adapter, "trust_policy_digest", lambda value: "d" * 64)
    monkeypatch.setattr(adapter, "transparency_log_key_registry_digest", lambda value: "2" * 64)
    monkeypatch.setattr(adapter, "VerifiedTrustChainBootstrap", lambda **kwargs: SimpleNamespace(**kwargs))
    monkeypatch.setattr(adapter, "VerifiedRootAnchoredTrustChain", lambda **kwargs: SimpleNamespace(**kwargs))
    monkeypatch.setattr(adapter, "VerifiedRootAnchoredTrustPolicy", lambda **kwargs: SimpleNamespace(**kwargs))
    monkeypatch.setattr(adapter, "verify_transparency_tree_head_candidate",
                        lambda *args: SimpleNamespace(object_sha256=tree_candidate_value.object_sha256))
    monkeypatch.setattr(adapter, "verify_arca_evidence_for_policy", lambda *args, **kwargs: fake_arca)
    monkeypatch.setattr(adapter, "manifest_digest", lambda value: "a" * 64)
    monkeypatch.setattr(adapter, "arca_publication_evidence_digest", lambda value: "b" * 64)

    result = adapter.verify_arca_epoch_candidate(
        arca_candidate,
        context(batch=(tree_candidate_value,)),
        {
            "arca_id": "arca-prod",
            "expected_log_id": "log-prod",
            "ita": {"ita_id": "ita-prod"},
            "policy": {"policy_id": "policy-prod"},
            "tree_head": {},
        },
        "2026-12-27T00:00:00Z",
    )
    assert result.object_sha256 == arca_candidate.object_sha256
    assert result.domain == "arca_epoch"


def _crypto_key(seed):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    private = Ed25519PrivateKey.from_private_bytes(bytes([seed]) * 32)
    public = private.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return private, public


def _real_genesis_fixture():
    from hashlib import sha256
    from types import MappingProxyType

    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    from kee.anti_rollback import create_manifest, manifest_digest
    from kee.approver_root_rotation import approver_root_digest, approver_root_signing_digest
    from kee.ita_authorization_adapter import (
        ITA_AUTHORIZATION_EVIDENCE_PROTOCOL,
        ITA_AUTHORIZATION_PROFILE,
    )
    from kee.root_of_roots_rotation import (
        ROOT_OF_ROOTS_ROTATION_PROTOCOL,
        root_of_roots_keyset_digest,
        root_of_roots_signing_digest,
    )
    from kee.transparency_log import (
        RECEIPT_PROTOCOL, log_leaf_hash, publication_receipt_digest,
    )
    from kee.transparency_trust_policy import (
        TRUST_POLICY_PROTOCOL, trust_policy_digest,
        trust_policy_signing_digest,
    )
    from kee.trust_authority_bundle import (
        TRUST_BUNDLE_PROTOCOL, trust_state_bundle_digest,
        trust_state_bundle_signing_digest,
    )
    from kee.trust_chain import (
        ITA_AUTHORIZATION_V2_PROTOCOL,
        ARCA_AUTHORIZATION_PROTOCOL, ARCA_AUTHORIZATION_SIGNATURE_DOMAIN,
        ARCA_PUBLICATION_EVIDENCE_PROTOCOL, arca_publication_evidence_digest,
        transparency_log_key_registry_digest, ita_authorization_signing_digest,
    )
    from kee.approver_root_adapter import (
        APPROVER_ROOT_EVIDENCE_PROTOCOL, APPROVER_ROOT_PROFILE,
    )
    from kee.trust_policy_adapter import TRUST_POLICY_EVIDENCE_PROTOCOL, TRUST_POLICY_PROFILE
    from kee.transparency_tree_head_adapter import (
        TREE_HEAD_EVIDENCE_PROTOCOL, TREE_HEAD_PROFILE, TREE_HEAD_PROTOCOL,
        tree_head_receipt_digest,
    )
    from kee.unified_verifier_state import VerifierStateRecord

    # Root-of-Roots accepted record and v2 ITA authorization.
    genesis_root_private, genesis_root_public = _crypto_key(0x41)
    genesis_root_private_b, genesis_root_public_b = _crypto_key(0x42)
    active_root_private, active_root_public = _crypto_key(0x51)
    active_root_private_b, active_root_public_b = _crypto_key(0x52)
    ita_private, ita_public = _crypto_key(0x53)
    genesis_root_keys = {
        "genesis-a": genesis_root_public,
        "genesis-b": genesis_root_public_b,
    }
    active_root_keys = {
        "ita-root-a": active_root_public,
        "ita-root-b": active_root_public_b,
    }
    root_transition = {
        "protocol": ROOT_OF_ROOTS_ROTATION_PROTOCOL,
        "root_id": "root-prod",
        "sequence": 1,
        "previous_transition_sha256": None,
        "issued_at": "2026-12-26T09:00:00Z",
        "expires_at": "2027-01-26T00:00:00Z",
        "old_root_sha256": root_of_roots_keyset_digest(genesis_root_keys),
        "new_root_threshold": 2,
        "new_signers": [
            {"root_signer_id": name, "public_key": public.hex()}
            for name, public in sorted(active_root_keys.items())
        ],
    }
    root_digest = root_of_roots_signing_digest(root_transition)
    root_signatures = [
        {"role": "old", "root_signer_id": "genesis-a",
         "signature": genesis_root_private.sign(root_digest).hex()},
        {"role": "old", "root_signer_id": "genesis-b",
         "signature": genesis_root_private_b.sign(root_digest).hex()},
        {"role": "new", "root_signer_id": "ita-root-a",
         "signature": active_root_private.sign(root_digest).hex()},
        {"role": "new", "root_signer_id": "ita-root-b",
         "signature": active_root_private_b.sign(root_digest).hex()},
    ]
    root_candidate = VerifierStateCandidate(
        domain="root_of_roots", subject_id="root-prod", sequence=1,
        predecessor_sha256=None, scope="global",
        canonical_object=canonical_json(root_transition),
        canonical_evidence=canonical_json({
            "protocol": "kee.trust.root_of_roots.evidence.v1",
            "signatures": root_signatures, "history": [],
        }),
        verification_profile="root-of-roots-v1",
    )
    root_record_value = VerifierStateRecord(root_candidate, "2026-12-26T09:30:00Z")

    authorization = {
        "protocol": ITA_AUTHORIZATION_V2_PROTOCOL,
        "ita_id": "ita-prod",
        "authority_key_id": "ita-key-v1",
        "public_key": ita_public.hex(),
        "not_before": "2026-01-01T00:00:00Z",
        "not_after": "2027-01-01T00:00:00Z",
        "revoked_at": None,
        "scope_id": "production",
        "root_generation": 2,
        "root_sha256": root_of_roots_keyset_digest(active_root_keys),
        "authorization_generation": 1,
        "previous_authorization_sha256": None,
    }
    auth_digest = ita_authorization_signing_digest(authorization)
    ita_signatures = [
        {"root_signer_id": "ita-root-a", "signature": active_root_private.sign(auth_digest).hex()},
        {"root_signer_id": "ita-root-b", "signature": active_root_private_b.sign(auth_digest).hex()},
    ]
    ita_candidate = VerifierStateCandidate(
        domain="ita_authorization", subject_id="ita-prod", sequence=1,
        predecessor_sha256=None, scope="production",
        canonical_object=canonical_json(authorization),
        canonical_evidence=canonical_json({
            "protocol": ITA_AUTHORIZATION_EVIDENCE_PROTOCOL,
            "signatures": ita_signatures,
        }),
        verification_profile=ITA_AUTHORIZATION_PROFILE,
    )
    ita_record_value = VerifierStateRecord(ita_candidate, "2026-12-26T09:45:00Z")
    ita_inputs = {
        "ita_id": "ita-prod",
        "authority_key_id": "ita-key-v1",
        "scope_id": "production",
        "root_of_roots_trust_inputs": {
            "root_id": "root-prod",
            "scope": "global",
            "initial_signer_keys": genesis_root_keys,
            "initial_root_threshold": 2,
            "initial_generation": 1,
            "minimum_threshold": 2,
        },
    }

    # Accepted Approver Root and signed Trust Policy.
    approver_genesis = {f"g-{i}": _crypto_key(seed)[1] for i, seed in enumerate((0x11, 0x12, 0x13))}
    approver_genesis_private = {f"g-{i}": _crypto_key(seed)[0] for i, seed in enumerate((0x11, 0x12, 0x13))}
    approver_current = {f"c-{i}": _crypto_key(seed)[1] for i, seed in enumerate((0x21, 0x22, 0x23))}
    approver_current_private = {f"c-{i}": _crypto_key(seed)[0] for i, seed in enumerate((0x21, 0x22, 0x23))}
    root_transition_value = {
        "protocol": "kee.trust.approver_root.rotation.v1",
        "policy_id": "policy-prod",
        "sequence": 1,
        "previous_transition_sha256": None,
        "issued_at": "2026-12-26T09:00:00Z",
        "expires_at": "2027-01-26T00:00:00Z",
        "old_root_sha256": approver_root_digest(approver_genesis),
        "new_root_threshold": 2,
        "new_approvers": [
            {"approver_id": name, "public_key": public.hex()}
            for name, public in sorted(approver_current.items())
        ],
    }
    from kee.approver_root_rotation import APPROVER_ROOT_ROTATION_PROTOCOL
    root_transition_value["protocol"] = APPROVER_ROOT_ROTATION_PROTOCOL
    root_signing = approver_root_signing_digest(root_transition_value)
    root_rotation_signatures = (
        [{"role": "old", "approver_id": name,
          "signature": approver_genesis_private[name].sign(root_signing).hex()}
         for name in sorted(approver_genesis_private)[:2]]
        + [{"role": "new", "approver_id": name,
            "signature": approver_current_private[name].sign(root_signing).hex()}
           for name in sorted(approver_current_private)[:2]]
    )
    approver_candidate = VerifierStateCandidate(
        domain="approver_root", subject_id="policy-prod", sequence=1,
        predecessor_sha256=None, scope="production",
        canonical_object=canonical_json(root_transition_value),
        canonical_evidence=canonical_json({
            "protocol": APPROVER_ROOT_EVIDENCE_PROTOCOL,
            "signatures": root_rotation_signatures, "history": [],
        }),
        verification_profile=APPROVER_ROOT_PROFILE,
    )
    approver_record_value = VerifierStateRecord(approver_candidate, "2026-12-26T09:30:00Z")
    approver_pins = {
        "policy_id": "policy-prod",
        "initial_approver_keys": approver_genesis,
        "initial_root_threshold": 2,
        "initial_generation": 1,
        "minimum_threshold": 2,
    }

    log_private, log_public = _crypto_key(0x01)
    arca_private, arca_public = _crypto_key(0x72)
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
            "public_key": log_public.hex(),
            "not_before": "2026-01-01T00:00:00Z",
            "not_after": "2027-01-01T00:00:00Z",
            "revoked_at": None,
        }],
    }
    policy_signing = trust_policy_signing_digest(policy)
    policy_signatures = [
        {"approver_id": name,
         "signature": approver_current_private[name].sign(policy_signing).hex()}
        for name in sorted(approver_current_private)[:2]
    ]
    approver_sha = approver_root_digest(approver_current)
    policy_evidence = {
        "protocol": TRUST_POLICY_EVIDENCE_PROTOCOL,
        "signatures": policy_signatures,
        "history": [],
        "approver_root_generation": 2,
        "approver_root_sha256": approver_sha,
    }
    policy_candidate = VerifierStateCandidate(
        domain="trust_policy", subject_id="policy-prod", sequence=1,
        predecessor_sha256=None, scope="production",
        canonical_object=canonical_json(policy),
        canonical_evidence=canonical_json(policy_evidence),
        verification_profile=TRUST_POLICY_PROFILE,
    )
    policy_record_value = VerifierStateRecord(policy_candidate, "2026-12-26T10:30:00Z")
    policy_inputs = {
        "policy_id": "policy-prod",
        "scope": "production",
        "minimum_policy_approver_threshold": 2,
        "approver_root": approver_pins,
    }

    # ARCA Manifest, snapshot, receipt and ARCA authorization.
    scope = {
        "scope_id": "production",
        "complete": True,
        "tenant_streams": [{"tenant_ref": "tenant-a", "stream_ref": "stream-a"}],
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
    manifest_sha = manifest_digest(manifest)
    signed_manifest = {
        "manifest": manifest,
        "signature_hex": arca_private.sign(bytes.fromhex(manifest_sha)).hex(),
        "manifest_sha256": manifest_sha,
    }
    leaf = {
        "protocol": RECEIPT_PROTOCOL,
        "log_id": "log-prod",
        "manifest_sha256": manifest_sha,
        "epoch": 1,
    }
    receipt = {
        "protocol": RECEIPT_PROTOCOL,
        "log_id": "log-prod",
        "manifest_sha256": manifest_sha,
        "epoch": 1,
        "leaf_index": 0,
        "tree_size": 1,
        "tree_root_sha256": log_leaf_hash(leaf).hex(),
        "issued_at": "2026-12-26T11:05:00Z",
        "log_key_id": "log-key-1",
        "inclusion_proof": [],
        "signature": "00" * 64,
    }
    receipt["signature"] = log_private.sign(publication_receipt_digest(receipt)).hex()
    publication = {
        "protocol": ARCA_PUBLICATION_EVIDENCE_PROTOCOL,
        "receipt": receipt,
        "consistency_proof": [],
    }
    publication_sha = arca_publication_evidence_digest(publication)

    arca_authorization = {
        "protocol": ARCA_AUTHORIZATION_PROTOCOL,
        "ita_id": "ita-prod",
        "authority_key_id": "ita-key-v1",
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
        sha256(ARCA_AUTHORIZATION_SIGNATURE_DOMAIN + canonical_json(arca_authorization)).digest()
    ).hex()

    # Bundle commits to the active roots, policy and ARCA epoch.
    from kee.trust_authority_bundle import TRUST_BUNDLE_PROTOCOL
    bundle = {
        "protocol": TRUST_BUNDLE_PROTOCOL,
        "schema_version": 1,
        "ita_id": "ita-prod",
        "authority_key_id": "ita-key-v1",
        "generation": 1,
        "previous_bundle_sha256": None,
        "root_of_roots_generation": 2,
        "root_of_roots_sha256": root_of_roots_keyset_digest(active_root_keys),
        "approver_root_generation": 2,
        "approver_root_sha256": approver_sha,
        "policy_id": "policy-prod",
        "policy_sequence": 1,
        "policy_sha256": trust_policy_digest(policy),
        "log_key_registry_sha256": transparency_log_key_registry_digest(policy),
        "arca_id": "arca-prod",
        "arca_key_id": "arca-key-v1",
        "arca_epoch": 1,
        "arca_manifest_sha256": manifest_sha,
        "arca_publication_evidence_sha256": publication_sha,
        "issued_at": "2026-12-26T11:00:00Z",
        "expires_at": "2027-01-26T00:00:00Z",
        "scope": scope,
        "algorithms": {
            "digest": "SHA-256",
            "signature": "Ed25519",
            "canonicalization": "kee-canonical-json-v1",
        },
        "revocations": [],
        "audit_change_sha256": "77" * 32,
    }
    bundle_signature = ita_private.sign(trust_state_bundle_signing_digest(bundle)).hex()

    tree_object = {
        "protocol": TREE_HEAD_PROTOCOL,
        "log_id": "log-prod",
        "sequence": 1,
        "previous_tree_head_sha256": None,
        "tree_size": 1,
        "tree_root_sha256": receipt["tree_root_sha256"],
        "log_key_id": "log-key-1",
        "manifest_epoch": 1,
        "manifest_sha256": manifest_sha,
        "receipt_sha256": tree_head_receipt_digest(receipt),
        "policy_id": "policy-prod",
        "policy_sha256": trust_policy_digest(policy),
        "scope": "production",
    }
    tree_candidate_value = VerifierStateCandidate(
        domain="transparency_tree_head", subject_id="log-prod", sequence=1,
        predecessor_sha256=None, scope="production",
        canonical_object=canonical_json(tree_object),
        canonical_evidence=canonical_json({
            "protocol": TREE_HEAD_EVIDENCE_PROTOCOL,
            "receipt": receipt, "consistency_proof": [],
        }),
        verification_profile=TREE_HEAD_PROFILE,
    )
    arca_object = {
        "protocol": ARCA_EPOCH_PROTOCOL,
        "arca_id": "arca-prod",
        "epoch": 1,
        "previous_manifest_sha256": None,
        "manifest_sha256": manifest_sha,
        "publication_evidence_sha256": publication_sha,
        "bundle_generation": 1,
        "bundle_sha256": trust_state_bundle_digest(bundle),
        "policy_id": "policy-prod",
        "policy_sequence": 1,
        "policy_sha256": trust_policy_digest(policy),
        "scope_id": "production",
        "log_id": "log-prod",
        "log_key_id": "log-key-1",
        "tree_size": 1,
        "tree_root_sha256": receipt["tree_root_sha256"],
        "tree_head_object_sha256": tree_candidate_value.object_sha256,
    }
    arca_evidence = {
        "protocol": ARCA_EPOCH_EVIDENCE_PROTOCOL,
        "trust_bundle": bundle,
        "trust_bundle_signature": bundle_signature,
        "arca_authorization": arca_authorization,
        "arca_authorization_signature": arca_auth_signature,
        "signed_manifest": signed_manifest,
        "snapshot_entries": entries,
        "publication_evidence": publication,
    }
    arca_candidate = VerifierStateCandidate(
        domain="arca_epoch", subject_id="arca-prod", sequence=1,
        predecessor_sha256=None, scope="production",
        canonical_object=canonical_json(arca_object),
        canonical_evidence=canonical_json(arca_evidence),
        verification_profile=ARCA_EPOCH_PROFILE,
    )

    records = {
        ("root_of_roots", "root-prod"): root_record_value,
        ("ita_authorization", "ita-prod"): ita_record_value,
        ("approver_root", "policy-prod"): approver_record_value,
        ("trust_policy", "policy-prod"): policy_record_value,
    }
    validation_context = VerifierValidationContext(
        heads=MappingProxyType({}),
        batch=(arca_candidate, tree_candidate_value),
        records=MappingProxyType(records),
    )
    trust_inputs = {
        "arca_id": "arca-prod",
        "expected_log_id": "log-prod",
        "ita": ita_inputs,
        "approver_root": approver_pins,
        "policy": policy_inputs,
        "tree_head": {
            "expected_log_id": "log-prod",
            "bootstrap_authorized": True,
            "policy_trust_inputs": policy_inputs,
        },
    }
    return arca_candidate, validation_context, trust_inputs, tree_candidate_value


def test_real_cryptographic_genesis_arca_epoch_and_tree_head_are_accepted():
    candidate_value, validation_context, trust_inputs, tree_candidate_value = _real_genesis_fixture()
    result = verify_arca_epoch_candidate(
        candidate_value,
        validation_context,
        trust_inputs,
        "2026-12-27T00:00:00Z",
    )
    assert result.domain == "arca_epoch"
    assert result.object_sha256 == candidate_value.object_sha256
    assert tree_candidate_value.subject_id == "log-prod"


def test_real_arca_genesis_rejects_missing_same_batch_tree_head():
    from types import MappingProxyType

    candidate_value, validation_context, trust_inputs, _ = _real_genesis_fixture()
    without_tree_head = VerifierValidationContext(
        heads=validation_context.heads,
        batch=(candidate_value,),
        records=validation_context.records,
    )
    with pytest.raises(VerifierRegistryError, match="exactly one matching same-batch"):
        verify_arca_epoch_candidate(
            candidate_value,
            without_tree_head,
            trust_inputs,
            "2026-12-27T00:00:00Z",
        )


def test_real_arca_genesis_accepts_same_batch_ita_and_policy_candidates():
    from types import MappingProxyType

    candidate_value, validation_context, trust_inputs, tree_candidate_value = _real_genesis_fixture()
    ita_record = validation_context.records[("ita_authorization", "ita-prod")]
    policy_record = validation_context.records[("trust_policy", "policy-prod")]
    records = {
        key: value for key, value in validation_context.records.items()
        if key not in {
            ("ita_authorization", "ita-prod"),
            ("trust_policy", "policy-prod"),
        }
    }
    same_batch_context = VerifierValidationContext(
        heads=validation_context.heads,
        batch=(
            candidate_value,
            tree_candidate_value,
            ita_record.candidate,
            policy_record.candidate,
        ),
        records=MappingProxyType(records),
    )
    result = verify_arca_epoch_candidate(
        candidate_value,
        same_batch_context,
        trust_inputs,
        "2026-12-27T00:00:00Z",
    )
    assert result.object_sha256 == candidate_value.object_sha256



def _seed_real_genesis_dependencies(store, validation_context):
    from kee.unified_verifier_state import STATE_DOMAINS

    records = tuple(validation_context.records.values())
    validators = {domain: (lambda candidate_value, context_value: None)
                  for domain in STATE_DOMAINS}
    store.accept_batch(
        [record.candidate for record in records],
        validators=validators,
        verification_time="2026-12-27T00:00:00Z",
    )


def _real_epoch_validators(trust_inputs, *, fail_tree=False, verification_time="2026-12-27T00:01:00Z"):
    from kee.transparency_tree_head_adapter import verify_transparency_tree_head_candidate

    def verify_arca(candidate_value, validation_context):
        return verify_arca_epoch_candidate(
            candidate_value, validation_context, trust_inputs,
            verification_time,
        )

    def verify_tree(candidate_value, validation_context):
        if fail_tree:
            raise VerifierRegistryError("injected Tree Head callback failure")
        return verify_transparency_tree_head_candidate(
            candidate_value, validation_context, trust_inputs["tree_head"],
            verification_time,
        )

    return {"arca_epoch": verify_arca, "transparency_tree_head": verify_tree}


def test_real_genesis_arca_and_tree_head_commit_atomically_and_survive_restart(tmp_path):
    from kee.unified_verifier_state import UnifiedVerifierStateStore

    arca, validation_context, trust_inputs, tree = _real_genesis_fixture()
    path = tmp_path / "verifier-state.db"
    store = UnifiedVerifierStateStore(path)
    _seed_real_genesis_dependencies(store, validation_context)

    store.accept_batch(
        [arca, tree],
        validators=_real_epoch_validators(trust_inputs),
        verification_time="2026-12-27T00:01:00Z",
    )

    arca_head = store.get("arca_epoch", "arca-prod")
    tree_head = store.get("transparency_tree_head", "log-prod")
    assert arca_head is not None and arca_head.object_sha256 == arca.object_sha256
    assert tree_head is not None and tree_head.object_sha256 == tree.object_sha256

    restarted = UnifiedVerifierStateStore(path)
    assert restarted.get("arca_epoch", "arca-prod") == arca_head
    assert restarted.get("transparency_tree_head", "log-prod") == tree_head
    assert len(restarted.history("arca_epoch", "arca-prod")) == 1
    assert len(restarted.history("transparency_tree_head", "log-prod")) == 1


def test_real_genesis_tree_callback_failure_rolls_back_both_domains(tmp_path):
    from kee.unified_verifier_state import UnifiedVerifierStateStore

    arca, validation_context, trust_inputs, tree = _real_genesis_fixture()
    store = UnifiedVerifierStateStore(tmp_path / "verifier-state.db")
    _seed_real_genesis_dependencies(store, validation_context)

    with pytest.raises(VerifierRegistryError, match="injected Tree Head callback failure"):
        store.accept_batch(
            [arca, tree],
            validators=_real_epoch_validators(trust_inputs, fail_tree=True),
            verification_time="2026-12-27T00:01:00Z",
        )

    assert store.get("arca_epoch", "arca-prod") is None
    assert store.get("transparency_tree_head", "log-prod") is None
    assert store.history("arca_epoch", "arca-prod") == ()
    assert store.history("transparency_tree_head", "log-prod") == ()


def _real_epoch_two_fixture(genesis_arca, genesis_tree, trust_inputs, *, bad_consistency=False):
    """Build a fully signed Epoch 2 over the accepted one-leaf Genesis tree."""
    from hashlib import sha256

    from kee.anchor_protocol import strict_json_loads
    from kee.anti_rollback import create_manifest, manifest_digest
    from kee.arca_epoch_adapter import ARCA_EPOCH_EVIDENCE_PROTOCOL, ARCA_EPOCH_PROFILE
    from kee.transparency_log import (
        RECEIPT_PROTOCOL, log_leaf_hash, publication_receipt_digest,
    )
    from kee.transparency_tree_head_adapter import (
        TREE_HEAD_EVIDENCE_PROTOCOL, TREE_HEAD_PROFILE, TREE_HEAD_PROTOCOL,
        tree_head_receipt_digest,
    )
    from kee.trust_authority_bundle import (
        trust_state_bundle_digest, trust_state_bundle_signing_digest,
    )
    from kee.trust_chain import (
        ARCA_PUBLICATION_EVIDENCE_PROTOCOL, arca_publication_evidence_digest,
    )
    from kee.transparency_trust_policy import trust_policy_digest
    from kee.trust_chain import transparency_log_key_registry_digest

    genesis_object = strict_json_loads(genesis_arca.canonical_object)
    genesis_evidence = strict_json_loads(genesis_arca.canonical_evidence)
    genesis_tree_object = strict_json_loads(genesis_tree.canonical_object)
    genesis_tree_evidence = strict_json_loads(genesis_tree.canonical_evidence)
    previous_manifest = genesis_evidence["signed_manifest"]["manifest"]
    previous_bundle = genesis_evidence["trust_bundle"]
    previous_receipt = genesis_tree_evidence["receipt"]

    # Deterministic fixture keys are recreated from the seeds in _real_genesis_fixture.
    log_private = _crypto_key(0x01)[0]
    arca_private = _crypto_key(0x72)[0]
    ita_private = _crypto_key(0x53)[0]

    manifest = create_manifest(
        checkpoint_authority_id="arca-prod",
        authority_key_id="arca-key-v1",
        epoch=2,
        previous_manifest_sha256=genesis_object["manifest_sha256"],
        created_at="2026-12-27T00:02:00Z",
        policy_id="policy-prod",
        scope=previous_manifest["scope"],
        entries=genesis_evidence["snapshot_entries"],
        witness_membership_digest=previous_manifest["witness_membership_digest"],
        verifier_set_digest=previous_manifest["verifier_set_digest"],
        software_protocol_versions=previous_manifest["software_protocol_versions"],
    )
    manifest_sha = manifest_digest(manifest)
    signed_manifest = {
        "manifest": manifest,
        "signature_hex": arca_private.sign(bytes.fromhex(manifest_sha)).hex(),
        "manifest_sha256": manifest_sha,
    }

    previous_leaf = {
        "protocol": RECEIPT_PROTOCOL,
        "log_id": "log-prod",
        "manifest_sha256": genesis_object["manifest_sha256"],
        "epoch": 1,
    }
    current_leaf = {
        "protocol": RECEIPT_PROTOCOL,
        "log_id": "log-prod",
        "manifest_sha256": manifest_sha,
        "epoch": 2,
    }
    previous_leaf_hash = log_leaf_hash(previous_leaf)
    current_leaf_hash = log_leaf_hash(current_leaf)
    tree_root = sha256(bytes([1]) + previous_leaf_hash + current_leaf_hash).hexdigest()

    receipt = {
        "protocol": RECEIPT_PROTOCOL,
        "log_id": "log-prod",
        "manifest_sha256": manifest_sha,
        "epoch": 2,
        "leaf_index": 1,
        "tree_size": 2,
        "tree_root_sha256": tree_root,
        "issued_at": "2026-12-27T00:02:30Z",
        "log_key_id": "log-key-1",
        "inclusion_proof": [previous_leaf_hash.hex()],
        "signature": "00" * 64,
    }
    receipt["signature"] = log_private.sign(publication_receipt_digest(receipt)).hex()
    consistency_proof = ["00" * 32] if bad_consistency else [current_leaf_hash.hex()]
    publication = {
        "protocol": ARCA_PUBLICATION_EVIDENCE_PROTOCOL,
        "receipt": receipt,
        "consistency_proof": consistency_proof,
    }
    publication_sha = arca_publication_evidence_digest(publication)

    bundle = dict(previous_bundle)
    bundle.update({
        "generation": 2,
        "previous_bundle_sha256": trust_state_bundle_digest(previous_bundle),
        "arca_epoch": 2,
        "arca_manifest_sha256": manifest_sha,
        "arca_publication_evidence_sha256": publication_sha,
        "issued_at": "2026-12-27T00:02:00Z",
        "audit_change_sha256": "78" * 32,
    })
    bundle_signature = ita_private.sign(trust_state_bundle_signing_digest(bundle)).hex()

    tree_object = {
        "protocol": TREE_HEAD_PROTOCOL,
        "log_id": "log-prod",
        "sequence": 2,
        "previous_tree_head_sha256": genesis_tree.object_sha256,
        "tree_size": 2,
        "tree_root_sha256": tree_root,
        "log_key_id": "log-key-1",
        "manifest_epoch": 2,
        "manifest_sha256": manifest_sha,
        "receipt_sha256": tree_head_receipt_digest(receipt),
        "policy_id": "policy-prod",
        "policy_sha256": genesis_object["policy_sha256"],
        "scope": "production",
    }
    tree_candidate = VerifierStateCandidate(
        domain="transparency_tree_head",
        subject_id="log-prod",
        sequence=2,
        predecessor_sha256=genesis_tree.object_sha256,
        scope="production",
        canonical_object=canonical_json(tree_object),
        canonical_evidence=canonical_json({
            "protocol": TREE_HEAD_EVIDENCE_PROTOCOL,
            "receipt": receipt,
            "consistency_proof": consistency_proof,
        }),
        verification_profile=TREE_HEAD_PROFILE,
    )

    arca_object = {
        "protocol": ARCA_EPOCH_PROTOCOL,
        "arca_id": "arca-prod",
        "epoch": 2,
        "previous_manifest_sha256": genesis_object["manifest_sha256"],
        "manifest_sha256": manifest_sha,
        "publication_evidence_sha256": publication_sha,
        "bundle_generation": 2,
        "bundle_sha256": trust_state_bundle_digest(bundle),
        "policy_id": "policy-prod",
        "policy_sequence": 1,
        "policy_sha256": genesis_object["policy_sha256"],
        "scope_id": "production",
        "log_id": "log-prod",
        "log_key_id": "log-key-1",
        "tree_size": 2,
        "tree_root_sha256": tree_root,
        "tree_head_object_sha256": tree_candidate.object_sha256,
    }
    arca_evidence = dict(genesis_evidence)
    arca_evidence.update({
        "trust_bundle": bundle,
        "trust_bundle_signature": bundle_signature,
        "signed_manifest": signed_manifest,
        "publication_evidence": publication,
    })
    arca_candidate = VerifierStateCandidate(
        domain="arca_epoch",
        subject_id="arca-prod",
        sequence=2,
        predecessor_sha256=genesis_arca.object_sha256,
        scope="production",
        canonical_object=canonical_json(arca_object),
        canonical_evidence=canonical_json(arca_evidence),
        verification_profile=ARCA_EPOCH_PROFILE,
    )
    return arca_candidate, tree_candidate


def _accept_real_genesis_state(store, genesis_arca, genesis_tree, validation_context, trust_inputs):
    _seed_real_genesis_dependencies(store, validation_context)
    store.accept_batch(
        [genesis_arca, genesis_tree],
        validators=_real_epoch_validators(trust_inputs),
        verification_time="2026-12-27T00:01:00Z",
    )


def test_real_signed_epoch_two_extends_manifest_bundle_and_rfc6962_tree(tmp_path):
    from kee.unified_verifier_state import UnifiedVerifierStateStore

    genesis_arca, validation_context, trust_inputs, genesis_tree = _real_genesis_fixture()
    epoch2_arca, epoch2_tree = _real_epoch_two_fixture(
        genesis_arca, genesis_tree, trust_inputs
    )
    path = tmp_path / "epoch-two.db"
    store = UnifiedVerifierStateStore(path)
    _accept_real_genesis_state(
        store, genesis_arca, genesis_tree, validation_context, trust_inputs
    )

    store.accept_batch(
        [epoch2_arca, epoch2_tree],
        validators=_real_epoch_validators(
            trust_inputs, verification_time="2026-12-27T00:03:00Z"
        ),
        verification_time="2026-12-27T00:03:00Z",
    )

    arca_head = store.get("arca_epoch", "arca-prod")
    tree_head = store.get("transparency_tree_head", "log-prod")
    assert arca_head.sequence == 2
    assert arca_head.object_sha256 == epoch2_arca.object_sha256
    assert tree_head.sequence == 2
    assert tree_head.object_sha256 == epoch2_tree.object_sha256
    assert len(store.history("arca_epoch", "arca-prod")) == 2
    assert len(store.history("transparency_tree_head", "log-prod")) == 2

    restarted = UnifiedVerifierStateStore(path)
    assert restarted.get("arca_epoch", "arca-prod") == arca_head
    assert restarted.get("transparency_tree_head", "log-prod") == tree_head


def test_epoch_two_invalid_rfc6962_consistency_proof_rolls_back_both_domains(tmp_path):
    from kee.unified_verifier_state import UnifiedVerifierStateStore

    genesis_arca, validation_context, trust_inputs, genesis_tree = _real_genesis_fixture()
    epoch2_arca, epoch2_tree = _real_epoch_two_fixture(
        genesis_arca, genesis_tree, trust_inputs, bad_consistency=True
    )
    store = UnifiedVerifierStateStore(tmp_path / "invalid-consistency.db")
    _accept_real_genesis_state(
        store, genesis_arca, genesis_tree, validation_context, trust_inputs
    )
    prior_arca = store.get("arca_epoch", "arca-prod")
    prior_tree = store.get("transparency_tree_head", "log-prod")

    with pytest.raises(VerifierRegistryError, match="consistency proof"):
        store.accept_batch(
            [epoch2_arca, epoch2_tree],
            validators=_real_epoch_validators(
                trust_inputs, verification_time="2026-12-27T00:03:00Z"
            ),
            verification_time="2026-12-27T00:03:00Z",
        )

    assert store.get("arca_epoch", "arca-prod") == prior_arca
    assert store.get("transparency_tree_head", "log-prod") == prior_tree
    assert len(store.history("arca_epoch", "arca-prod")) == 1
    assert len(store.history("transparency_tree_head", "log-prod")) == 1


def _real_epoch_three_fixture(
    genesis_arca, genesis_tree, epoch2_arca, epoch2_tree, *, bad_consistency=False
):
    """Build a fully signed Epoch 3 over a three-leaf RFC 6962 tree."""
    from hashlib import sha256

    from kee.anchor_protocol import strict_json_loads
    from kee.anti_rollback import create_manifest, manifest_digest
    from kee.transparency_log import (
        RECEIPT_PROTOCOL, log_leaf_hash, publication_receipt_digest,
    )
    from kee.transparency_tree_head_adapter import (
        TREE_HEAD_EVIDENCE_PROTOCOL, TREE_HEAD_PROFILE, TREE_HEAD_PROTOCOL,
        tree_head_receipt_digest,
    )
    from kee.trust_authority_bundle import (
        trust_state_bundle_digest, trust_state_bundle_signing_digest,
    )
    from kee.trust_chain import (
        ARCA_PUBLICATION_EVIDENCE_PROTOCOL, arca_publication_evidence_digest,
    )

    genesis_object = strict_json_loads(genesis_arca.canonical_object)
    epoch2_object = strict_json_loads(epoch2_arca.canonical_object)
    epoch2_evidence = strict_json_loads(epoch2_arca.canonical_evidence)
    epoch2_tree_object = strict_json_loads(epoch2_tree.canonical_object)
    epoch2_tree_evidence = strict_json_loads(epoch2_tree.canonical_evidence)
    previous_manifest = epoch2_evidence["signed_manifest"]["manifest"]
    previous_bundle = epoch2_evidence["trust_bundle"]

    log_private = _crypto_key(0x01)[0]
    arca_private = _crypto_key(0x72)[0]
    ita_private = _crypto_key(0x53)[0]

    manifest = create_manifest(
        checkpoint_authority_id="arca-prod",
        authority_key_id="arca-key-v1",
        epoch=3,
        previous_manifest_sha256=epoch2_object["manifest_sha256"],
        created_at="2026-12-27T00:04:00Z",
        policy_id="policy-prod",
        scope=previous_manifest["scope"],
        entries=epoch2_evidence["snapshot_entries"],
        witness_membership_digest=previous_manifest["witness_membership_digest"],
        verifier_set_digest=previous_manifest["verifier_set_digest"],
        software_protocol_versions=previous_manifest["software_protocol_versions"],
    )
    manifest_sha = manifest_digest(manifest)
    signed_manifest = {
        "manifest": manifest,
        "signature_hex": arca_private.sign(bytes.fromhex(manifest_sha)).hex(),
        "manifest_sha256": manifest_sha,
    }

    leaves = [
        {
            "protocol": RECEIPT_PROTOCOL,
            "log_id": "log-prod",
            "manifest_sha256": genesis_object["manifest_sha256"],
            "epoch": 1,
        },
        {
            "protocol": RECEIPT_PROTOCOL,
            "log_id": "log-prod",
            "manifest_sha256": epoch2_object["manifest_sha256"],
            "epoch": 2,
        },
        {
            "protocol": RECEIPT_PROTOCOL,
            "log_id": "log-prod",
            "manifest_sha256": manifest_sha,
            "epoch": 3,
        },
    ]
    leaf_hashes = [log_leaf_hash(leaf) for leaf in leaves]
    first_two_root = sha256(bytes([1]) + leaf_hashes[0] + leaf_hashes[1]).digest()
    tree_root = sha256(bytes([1]) + first_two_root + leaf_hashes[2]).hexdigest()

    receipt = {
        "protocol": RECEIPT_PROTOCOL,
        "log_id": "log-prod",
        "manifest_sha256": manifest_sha,
        "epoch": 3,
        "leaf_index": 2,
        "tree_size": 3,
        "tree_root_sha256": tree_root,
        "issued_at": "2026-12-27T00:04:30Z",
        "log_key_id": "log-key-1",
        "inclusion_proof": [first_two_root.hex()],
        "signature": "00" * 64,
    }
    receipt["signature"] = log_private.sign(publication_receipt_digest(receipt)).hex()
    consistency_proof = ["00" * 32] if bad_consistency else [leaf_hashes[2].hex()]
    publication = {
        "protocol": ARCA_PUBLICATION_EVIDENCE_PROTOCOL,
        "receipt": receipt,
        "consistency_proof": consistency_proof,
    }
    publication_sha = arca_publication_evidence_digest(publication)

    bundle = dict(previous_bundle)
    bundle.update({
        "generation": 3,
        "previous_bundle_sha256": trust_state_bundle_digest(previous_bundle),
        "arca_epoch": 3,
        "arca_manifest_sha256": manifest_sha,
        "arca_publication_evidence_sha256": publication_sha,
        "issued_at": "2026-12-27T00:04:00Z",
        "audit_change_sha256": "79" * 32,
    })
    bundle_signature = ita_private.sign(trust_state_bundle_signing_digest(bundle)).hex()

    tree_object = {
        "protocol": TREE_HEAD_PROTOCOL,
        "log_id": "log-prod",
        "sequence": 3,
        "previous_tree_head_sha256": epoch2_tree.object_sha256,
        "tree_size": 3,
        "tree_root_sha256": tree_root,
        "log_key_id": "log-key-1",
        "manifest_epoch": 3,
        "manifest_sha256": manifest_sha,
        "receipt_sha256": tree_head_receipt_digest(receipt),
        "policy_id": "policy-prod",
        "policy_sha256": epoch2_object["policy_sha256"],
        "scope": "production",
    }
    tree_candidate = VerifierStateCandidate(
        domain="transparency_tree_head",
        subject_id="log-prod",
        sequence=3,
        predecessor_sha256=epoch2_tree.object_sha256,
        scope="production",
        canonical_object=canonical_json(tree_object),
        canonical_evidence=canonical_json({
            "protocol": TREE_HEAD_EVIDENCE_PROTOCOL,
            "receipt": receipt,
            "consistency_proof": consistency_proof,
        }),
        verification_profile=TREE_HEAD_PROFILE,
    )

    arca_object = {
        "protocol": ARCA_EPOCH_PROTOCOL,
        "arca_id": "arca-prod",
        "epoch": 3,
        "previous_manifest_sha256": epoch2_object["manifest_sha256"],
        "manifest_sha256": manifest_sha,
        "publication_evidence_sha256": publication_sha,
        "bundle_generation": 3,
        "bundle_sha256": trust_state_bundle_digest(bundle),
        "policy_id": "policy-prod",
        "policy_sequence": 1,
        "policy_sha256": epoch2_object["policy_sha256"],
        "scope_id": "production",
        "log_id": "log-prod",
        "log_key_id": "log-key-1",
        "tree_size": 3,
        "tree_root_sha256": tree_root,
        "tree_head_object_sha256": tree_candidate.object_sha256,
    }
    arca_evidence = dict(epoch2_evidence)
    arca_evidence.update({
        "trust_bundle": bundle,
        "trust_bundle_signature": bundle_signature,
        "signed_manifest": signed_manifest,
        "publication_evidence": publication,
    })
    arca_candidate = VerifierStateCandidate(
        domain="arca_epoch",
        subject_id="arca-prod",
        sequence=3,
        predecessor_sha256=epoch2_arca.object_sha256,
        scope="production",
        canonical_object=canonical_json(arca_object),
        canonical_evidence=canonical_json(arca_evidence),
        verification_profile=ARCA_EPOCH_PROFILE,
    )
    return arca_candidate, tree_candidate




def _rfc6962_tree_hash(leaves):
    from hashlib import sha256

    if not leaves:
        return sha256(b"").digest()
    if len(leaves) == 1:
        return leaves[0]
    split = 1 << ((len(leaves) - 1).bit_length() - 1)
    return sha256(
        b"\x01" + _rfc6962_tree_hash(leaves[:split])
        + _rfc6962_tree_hash(leaves[split:])
    ).digest()


def _rfc6962_inclusion_path(index, leaves):
    if not 0 <= index < len(leaves):
        raise ValueError("leaf index is outside the tree")
    if len(leaves) == 1:
        return []
    split = 1 << ((len(leaves) - 1).bit_length() - 1)
    if index < split:
        return (_rfc6962_inclusion_path(index, leaves[:split])
                + [_rfc6962_tree_hash(leaves[split:])])
    return (_rfc6962_inclusion_path(index - split, leaves[split:])
            + [_rfc6962_tree_hash(leaves[:split])])


def _rfc6962_consistency_subproof(old_size, leaves, complete):
    size = len(leaves)
    if old_size == size:
        return [] if complete else [_rfc6962_tree_hash(leaves)]
    split = 1 << ((size - 1).bit_length() - 1)
    if old_size <= split:
        return (_rfc6962_consistency_subproof(
                    old_size, leaves[:split], complete
                ) + [_rfc6962_tree_hash(leaves[split:])])
    return (_rfc6962_consistency_subproof(
                old_size - split, leaves[split:], False
            ) + [_rfc6962_tree_hash(leaves[:split])])


def _real_epoch_next_fixture(
    previous_arca, previous_tree, accepted_arca, *, bad_consistency=False
):
    """Build a signed next epoch and its RFC 6962 proofs from accepted history."""
    from hashlib import sha256

    from kee.anchor_protocol import strict_json_loads
    from kee.anti_rollback import create_manifest, manifest_digest
    from kee.transparency_log import (
        RECEIPT_PROTOCOL, log_leaf_hash, publication_receipt_digest,
    )
    from kee.transparency_tree_head_adapter import (
        TREE_HEAD_EVIDENCE_PROTOCOL, TREE_HEAD_PROFILE, TREE_HEAD_PROTOCOL,
        tree_head_receipt_digest,
    )
    from kee.trust_authority_bundle import (
        trust_state_bundle_digest, trust_state_bundle_signing_digest,
    )
    from kee.trust_chain import (
        ARCA_PUBLICATION_EVIDENCE_PROTOCOL, arca_publication_evidence_digest,
    )

    previous_object = strict_json_loads(previous_arca.canonical_object)
    previous_evidence = strict_json_loads(previous_arca.canonical_evidence)
    previous_manifest = previous_evidence["signed_manifest"]["manifest"]
    previous_bundle = previous_evidence["trust_bundle"]
    epoch = previous_object["epoch"] + 1
    minute = epoch * 2 - 2
    created_at = f"2026-12-27T00:{minute:02d}:00Z"
    issued_at = f"2026-12-27T00:{minute:02d}:30Z"
    verification_time = f"2026-12-27T00:{minute + 1:02d}:00Z"

    log_private = _crypto_key(0x01)[0]
    arca_private = _crypto_key(0x72)[0]
    ita_private = _crypto_key(0x53)[0]

    manifest = create_manifest(
        checkpoint_authority_id="arca-prod",
        authority_key_id="arca-key-v1",
        epoch=epoch,
        previous_manifest_sha256=previous_object["manifest_sha256"],
        created_at=created_at,
        policy_id="policy-prod",
        scope=previous_manifest["scope"],
        entries=previous_evidence["snapshot_entries"],
        witness_membership_digest=previous_manifest["witness_membership_digest"],
        verifier_set_digest=previous_manifest["verifier_set_digest"],
        software_protocol_versions=previous_manifest["software_protocol_versions"],
    )
    manifest_sha = manifest_digest(manifest)
    signed_manifest = {
        "manifest": manifest,
        "signature_hex": arca_private.sign(bytes.fromhex(manifest_sha)).hex(),
        "manifest_sha256": manifest_sha,
    }

    leaves = []
    for accepted in accepted_arca:
        accepted_object = strict_json_loads(accepted.canonical_object)
        leaves.append(log_leaf_hash({
            "protocol": RECEIPT_PROTOCOL,
            "log_id": "log-prod",
            "manifest_sha256": accepted_object["manifest_sha256"],
            "epoch": accepted_object["epoch"],
        }))
    leaves.append(log_leaf_hash({
        "protocol": RECEIPT_PROTOCOL,
        "log_id": "log-prod",
        "manifest_sha256": manifest_sha,
        "epoch": epoch,
    }))
    tree_size = len(leaves)
    tree_root = _rfc6962_tree_hash(leaves).hex()
    inclusion = _rfc6962_inclusion_path(tree_size - 1, leaves)
    consistency = _rfc6962_consistency_subproof(
        tree_size - 1, leaves, True
    )
    if bad_consistency:
        consistency = [b"\x00" * 32]

    receipt = {
        "protocol": RECEIPT_PROTOCOL,
        "log_id": "log-prod",
        "manifest_sha256": manifest_sha,
        "epoch": epoch,
        "leaf_index": tree_size - 1,
        "tree_size": tree_size,
        "tree_root_sha256": tree_root,
        "issued_at": issued_at,
        "log_key_id": "log-key-1",
        "inclusion_proof": [item.hex() for item in inclusion],
        "signature": "00" * 64,
    }
    receipt["signature"] = log_private.sign(
        publication_receipt_digest(receipt)
    ).hex()
    publication = {
        "protocol": ARCA_PUBLICATION_EVIDENCE_PROTOCOL,
        "receipt": receipt,
        "consistency_proof": [item.hex() for item in consistency],
    }
    publication_sha = arca_publication_evidence_digest(publication)

    bundle = dict(previous_bundle)
    bundle.update({
        "generation": epoch,
        "previous_bundle_sha256": trust_state_bundle_digest(previous_bundle),
        "arca_epoch": epoch,
        "arca_manifest_sha256": manifest_sha,
        "arca_publication_evidence_sha256": publication_sha,
        "issued_at": created_at,
        "audit_change_sha256": f"{0x79 + epoch - 3:02x}" * 32,
    })
    bundle_signature = ita_private.sign(
        trust_state_bundle_signing_digest(bundle)
    ).hex()

    tree_candidate = VerifierStateCandidate(
        domain="transparency_tree_head",
        subject_id="log-prod",
        sequence=epoch,
        predecessor_sha256=previous_tree.object_sha256,
        scope="production",
        canonical_object=canonical_json({
            "protocol": TREE_HEAD_PROTOCOL,
            "log_id": "log-prod",
            "sequence": epoch,
            "previous_tree_head_sha256": previous_tree.object_sha256,
            "tree_size": tree_size,
            "tree_root_sha256": tree_root,
            "log_key_id": "log-key-1",
            "manifest_epoch": epoch,
            "manifest_sha256": manifest_sha,
            "receipt_sha256": tree_head_receipt_digest(receipt),
            "policy_id": "policy-prod",
            "policy_sha256": previous_object["policy_sha256"],
            "scope": "production",
        }),
        canonical_evidence=canonical_json({
            "protocol": TREE_HEAD_EVIDENCE_PROTOCOL,
            "receipt": receipt,
            "consistency_proof": [item.hex() for item in consistency],
        }),
        verification_profile=TREE_HEAD_PROFILE,
    )
    arca_object = {
        "protocol": ARCA_EPOCH_PROTOCOL,
        "arca_id": "arca-prod",
        "epoch": epoch,
        "previous_manifest_sha256": previous_object["manifest_sha256"],
        "manifest_sha256": manifest_sha,
        "publication_evidence_sha256": publication_sha,
        "bundle_generation": epoch,
        "bundle_sha256": trust_state_bundle_digest(bundle),
        "policy_id": "policy-prod",
        "policy_sequence": 1,
        "policy_sha256": previous_object["policy_sha256"],
        "scope_id": "production",
        "log_id": "log-prod",
        "log_key_id": "log-key-1",
        "tree_size": tree_size,
        "tree_root_sha256": tree_root,
        "tree_head_object_sha256": tree_candidate.object_sha256,
    }
    arca_evidence = dict(previous_evidence)
    arca_evidence.update({
        "trust_bundle": bundle,
        "trust_bundle_signature": bundle_signature,
        "signed_manifest": signed_manifest,
        "publication_evidence": publication,
    })
    arca_candidate = VerifierStateCandidate(
        domain="arca_epoch",
        subject_id="arca-prod",
        sequence=epoch,
        predecessor_sha256=previous_arca.object_sha256,
        scope="production",
        canonical_object=canonical_json(arca_object),
        canonical_evidence=canonical_json(arca_evidence),
        verification_profile=ARCA_EPOCH_PROFILE,
    )
    return arca_candidate, tree_candidate, verification_time


def _accept_real_epoch_two_state(
    store, genesis_arca, genesis_tree, epoch2_arca, epoch2_tree,
    validation_context, trust_inputs,
):
    _accept_real_genesis_state(
        store, genesis_arca, genesis_tree, validation_context, trust_inputs
    )
    store.accept_batch(
        [epoch2_arca, epoch2_tree],
        validators=_real_epoch_validators(
            trust_inputs, verification_time="2026-12-27T00:03:00Z"
        ),
        verification_time="2026-12-27T00:03:00Z",
    )


def test_real_signed_epoch_three_extends_two_leaf_tree_and_survives_restart(tmp_path):
    from kee.unified_verifier_state import UnifiedVerifierStateStore

    genesis_arca, validation_context, trust_inputs, genesis_tree = _real_genesis_fixture()
    epoch2_arca, epoch2_tree = _real_epoch_two_fixture(
        genesis_arca, genesis_tree, trust_inputs
    )
    epoch3_arca, epoch3_tree = _real_epoch_three_fixture(
        genesis_arca, genesis_tree, epoch2_arca, epoch2_tree
    )
    path = tmp_path / "epoch-three.db"
    store = UnifiedVerifierStateStore(path)
    _accept_real_epoch_two_state(
        store, genesis_arca, genesis_tree, epoch2_arca, epoch2_tree,
        validation_context, trust_inputs,
    )

    store.accept_batch(
        [epoch3_arca, epoch3_tree],
        validators=_real_epoch_validators(
            trust_inputs, verification_time="2026-12-27T00:05:00Z"
        ),
        verification_time="2026-12-27T00:05:00Z",
    )

    arca_head = store.get("arca_epoch", "arca-prod")
    tree_head = store.get("transparency_tree_head", "log-prod")
    assert arca_head.sequence == 3
    assert arca_head.object_sha256 == epoch3_arca.object_sha256
    assert tree_head.sequence == 3
    assert tree_head.object_sha256 == epoch3_tree.object_sha256
    assert len(store.history("arca_epoch", "arca-prod")) == 3
    assert len(store.history("transparency_tree_head", "log-prod")) == 3

    restarted = UnifiedVerifierStateStore(path)
    assert restarted.get("arca_epoch", "arca-prod") == arca_head
    assert restarted.get("transparency_tree_head", "log-prod") == tree_head


def test_epoch_three_invalid_rfc6962_consistency_proof_preserves_epoch_two(tmp_path):
    from kee.unified_verifier_state import UnifiedVerifierStateStore

    genesis_arca, validation_context, trust_inputs, genesis_tree = _real_genesis_fixture()
    epoch2_arca, epoch2_tree = _real_epoch_two_fixture(
        genesis_arca, genesis_tree, trust_inputs
    )
    epoch3_arca, epoch3_tree = _real_epoch_three_fixture(
        genesis_arca, genesis_tree, epoch2_arca, epoch2_tree,
        bad_consistency=True,
    )
    store = UnifiedVerifierStateStore(tmp_path / "invalid-epoch-three.db")
    _accept_real_epoch_two_state(
        store, genesis_arca, genesis_tree, epoch2_arca, epoch2_tree,
        validation_context, trust_inputs,
    )
    prior_arca = store.get("arca_epoch", "arca-prod")
    prior_tree = store.get("transparency_tree_head", "log-prod")

    with pytest.raises(VerifierRegistryError, match="consistency proof"):
        store.accept_batch(
            [epoch3_arca, epoch3_tree],
            validators=_real_epoch_validators(
                trust_inputs, verification_time="2026-12-27T00:05:00Z"
            ),
            verification_time="2026-12-27T00:05:00Z",
        )

    assert store.get("arca_epoch", "arca-prod") == prior_arca
    assert store.get("transparency_tree_head", "log-prod") == prior_tree
    assert len(store.history("arca_epoch", "arca-prod")) == 2
    assert len(store.history("transparency_tree_head", "log-prod")) == 2


def test_real_signed_epochs_four_and_five_extend_chain_and_survive_restart(tmp_path):
    from kee.unified_verifier_state import UnifiedVerifierStateStore

    genesis_arca, validation_context, trust_inputs, genesis_tree = _real_genesis_fixture()
    epoch2_arca, epoch2_tree = _real_epoch_two_fixture(
        genesis_arca, genesis_tree, trust_inputs
    )
    epoch3_arca, epoch3_tree = _real_epoch_three_fixture(
        genesis_arca, genesis_tree, epoch2_arca, epoch2_tree
    )
    path = tmp_path / "epochs-four-five.db"
    store = UnifiedVerifierStateStore(path)
    _accept_real_epoch_two_state(
        store, genesis_arca, genesis_tree, epoch2_arca, epoch2_tree,
        validation_context, trust_inputs,
    )
    store.accept_batch(
        [epoch3_arca, epoch3_tree],
        validators=_real_epoch_validators(
            trust_inputs, verification_time="2026-12-27T00:05:00Z"
        ),
        verification_time="2026-12-27T00:05:00Z",
    )

    epoch4_arca, epoch4_tree, epoch4_time = _real_epoch_next_fixture(
        epoch3_arca, epoch3_tree,
        [genesis_arca, epoch2_arca, epoch3_arca],
    )
    store.accept_batch(
        [epoch4_arca, epoch4_tree],
        validators=_real_epoch_validators(trust_inputs, verification_time=epoch4_time),
        verification_time=epoch4_time,
    )
    epoch5_arca, epoch5_tree, epoch5_time = _real_epoch_next_fixture(
        epoch4_arca, epoch4_tree,
        [genesis_arca, epoch2_arca, epoch3_arca, epoch4_arca],
    )
    store.accept_batch(
        [epoch5_arca, epoch5_tree],
        validators=_real_epoch_validators(trust_inputs, verification_time=epoch5_time),
        verification_time=epoch5_time,
    )

    arca_head = store.get("arca_epoch", "arca-prod")
    tree_head = store.get("transparency_tree_head", "log-prod")
    assert arca_head.sequence == 5
    assert arca_head.object_sha256 == epoch5_arca.object_sha256
    assert tree_head.sequence == 5
    assert tree_head.object_sha256 == epoch5_tree.object_sha256
    assert len(store.history("arca_epoch", "arca-prod")) == 5
    assert len(store.history("transparency_tree_head", "log-prod")) == 5

    restarted = UnifiedVerifierStateStore(path)
    assert restarted.get("arca_epoch", "arca-prod") == arca_head
    assert restarted.get("transparency_tree_head", "log-prod") == tree_head
    assert len(restarted.history("arca_epoch", "arca-prod")) == 5
    assert len(restarted.history("transparency_tree_head", "log-prod")) == 5


def test_epoch_four_invalid_consistency_proof_preserves_epoch_three(tmp_path):
    from kee.unified_verifier_state import UnifiedVerifierStateStore

    genesis_arca, validation_context, trust_inputs, genesis_tree = _real_genesis_fixture()
    epoch2_arca, epoch2_tree = _real_epoch_two_fixture(
        genesis_arca, genesis_tree, trust_inputs
    )
    epoch3_arca, epoch3_tree = _real_epoch_three_fixture(
        genesis_arca, genesis_tree, epoch2_arca, epoch2_tree
    )
    epoch4_arca, epoch4_tree, verification_time = _real_epoch_next_fixture(
        epoch3_arca, epoch3_tree,
        [genesis_arca, epoch2_arca, epoch3_arca],
        bad_consistency=True,
    )
    store = UnifiedVerifierStateStore(tmp_path / "invalid-epoch-four.db")
    _accept_real_epoch_two_state(
        store, genesis_arca, genesis_tree, epoch2_arca, epoch2_tree,
        validation_context, trust_inputs,
    )
    store.accept_batch(
        [epoch3_arca, epoch3_tree],
        validators=_real_epoch_validators(
            trust_inputs, verification_time="2026-12-27T00:05:00Z"
        ),
        verification_time="2026-12-27T00:05:00Z",
    )
    prior_arca = store.get("arca_epoch", "arca-prod")
    prior_tree = store.get("transparency_tree_head", "log-prod")

    with pytest.raises(VerifierRegistryError, match="consistency proof"):
        store.accept_batch(
            [epoch4_arca, epoch4_tree],
            validators=_real_epoch_validators(
                trust_inputs, verification_time=verification_time
            ),
            verification_time=verification_time,
        )

    assert store.get("arca_epoch", "arca-prod") == prior_arca
    assert store.get("transparency_tree_head", "log-prod") == prior_tree
    assert len(store.history("arca_epoch", "arca-prod")) == 3
    assert len(store.history("transparency_tree_head", "log-prod")) == 3


def test_epoch_five_exact_retry_and_stale_or_forked_replays_are_rejected(tmp_path):
    from dataclasses import replace

    from kee.anchor_protocol import strict_json_loads
    from kee.unified_verifier_state import (
        UnifiedVerifierStateConflict, UnifiedVerifierStateStore,
    )

    genesis_arca, validation_context, trust_inputs, genesis_tree = _real_genesis_fixture()
    epoch2_arca, epoch2_tree = _real_epoch_two_fixture(
        genesis_arca, genesis_tree, trust_inputs
    )
    epoch3_arca, epoch3_tree = _real_epoch_three_fixture(
        genesis_arca, genesis_tree, epoch2_arca, epoch2_tree
    )
    store = UnifiedVerifierStateStore(tmp_path / "epoch-five-retry-fork.db")
    _accept_real_epoch_two_state(
        store, genesis_arca, genesis_tree, epoch2_arca, epoch2_tree,
        validation_context, trust_inputs,
    )
    store.accept_batch(
        [epoch3_arca, epoch3_tree],
        validators=_real_epoch_validators(
            trust_inputs, verification_time="2026-12-27T00:05:00Z"
        ),
        verification_time="2026-12-27T00:05:00Z",
    )
    accepted_arca = [genesis_arca, epoch2_arca, epoch3_arca]
    epoch4_arca, epoch4_tree, epoch4_time = _real_epoch_next_fixture(
        epoch3_arca, epoch3_tree, accepted_arca,
    )
    store.accept_batch(
        [epoch4_arca, epoch4_tree],
        validators=_real_epoch_validators(trust_inputs, verification_time=epoch4_time),
        verification_time=epoch4_time,
    )
    accepted_arca.append(epoch4_arca)
    epoch5_arca, epoch5_tree, epoch5_time = _real_epoch_next_fixture(
        epoch4_arca, epoch4_tree, accepted_arca,
    )
    accepted_heads = store.accept_batch(
        [epoch5_arca, epoch5_tree],
        validators=_real_epoch_validators(trust_inputs, verification_time=epoch5_time),
        verification_time=epoch5_time,
    )
    histories_before_retry = (
        store.history("arca_epoch", "arca-prod"),
        store.history("transparency_tree_head", "log-prod"),
    )

    retried_heads = store.accept_batch(
        [epoch5_arca, epoch5_tree],
        validators=_real_epoch_validators(trust_inputs, verification_time=epoch5_time),
        verification_time=epoch5_time,
    )
    assert retried_heads == accepted_heads
    assert store.get("arca_epoch", "arca-prod").sequence == 5
    assert store.get("transparency_tree_head", "log-prod").sequence == 5
    assert store.history("arca_epoch", "arca-prod") == histories_before_retry[0]
    assert store.history("transparency_tree_head", "log-prod") == histories_before_retry[1]

    with pytest.raises(UnifiedVerifierStateConflict, match="rollback"):
        store.accept_batch(
            [epoch4_arca, epoch4_tree],
            validators=_real_epoch_validators(trust_inputs, verification_time=epoch4_time),
            verification_time=epoch4_time,
        )

    fork_object = strict_json_loads(epoch5_arca.canonical_object)
    fork_object["manifest_sha256"] = "f" * 64
    forked_arca = replace(
        epoch5_arca, canonical_object=canonical_json(fork_object),
    )
    with pytest.raises(UnifiedVerifierStateConflict, match="equivocation"):
        store.accept_batch(
            [forked_arca, epoch5_tree],
            validators=_real_epoch_validators(trust_inputs, verification_time=epoch5_time),
            verification_time=epoch5_time,
        )
    assert store.get("arca_epoch", "arca-prod").object_sha256 == epoch5_arca.object_sha256
    assert store.get("transparency_tree_head", "log-prod").object_sha256 == epoch5_tree.object_sha256
    assert len(store.history("arca_epoch", "arca-prod")) == 5
    assert len(store.history("transparency_tree_head", "log-prod")) == 5


def test_epoch_five_invalid_consistency_proof_preserves_epoch_four(tmp_path):
    from kee.unified_verifier_state import UnifiedVerifierStateStore

    genesis_arca, validation_context, trust_inputs, genesis_tree = _real_genesis_fixture()
    epoch2_arca, epoch2_tree = _real_epoch_two_fixture(
        genesis_arca, genesis_tree, trust_inputs
    )
    epoch3_arca, epoch3_tree = _real_epoch_three_fixture(
        genesis_arca, genesis_tree, epoch2_arca, epoch2_tree
    )
    store = UnifiedVerifierStateStore(tmp_path / "invalid-epoch-five.db")
    _accept_real_epoch_two_state(
        store, genesis_arca, genesis_tree, epoch2_arca, epoch2_tree,
        validation_context, trust_inputs,
    )
    store.accept_batch(
        [epoch3_arca, epoch3_tree],
        validators=_real_epoch_validators(
            trust_inputs, verification_time="2026-12-27T00:05:00Z"
        ),
        verification_time="2026-12-27T00:05:00Z",
    )
    epoch4_arca, epoch4_tree, epoch4_time = _real_epoch_next_fixture(
        epoch3_arca, epoch3_tree, [genesis_arca, epoch2_arca, epoch3_arca],
    )
    store.accept_batch(
        [epoch4_arca, epoch4_tree],
        validators=_real_epoch_validators(trust_inputs, verification_time=epoch4_time),
        verification_time=epoch4_time,
    )
    epoch5_arca, epoch5_tree, epoch5_time = _real_epoch_next_fixture(
        epoch4_arca, epoch4_tree,
        [genesis_arca, epoch2_arca, epoch3_arca, epoch4_arca],
        bad_consistency=True,
    )
    prior_arca = store.get("arca_epoch", "arca-prod")
    prior_tree = store.get("transparency_tree_head", "log-prod")

    with pytest.raises(VerifierRegistryError, match="consistency proof"):
        store.accept_batch(
            [epoch5_arca, epoch5_tree],
            validators=_real_epoch_validators(trust_inputs, verification_time=epoch5_time),
            verification_time=epoch5_time,
        )

    assert store.get("arca_epoch", "arca-prod") == prior_arca
    assert store.get("transparency_tree_head", "log-prod") == prior_tree
    assert len(store.history("arca_epoch", "arca-prod")) == 4
    assert len(store.history("transparency_tree_head", "log-prod")) == 4


def test_five_epoch_restart_revalidates_middle_history_before_retry(tmp_path):
    import sqlite3

    from kee.anchor_protocol import strict_json_loads
    from kee.unified_verifier_state import UnifiedVerifierStateError, UnifiedVerifierStateStore

    path = tmp_path / "five-epoch-recovery-integrity.db"
    genesis_arca, validation_context, trust_inputs, genesis_tree = _real_genesis_fixture()
    epoch2_arca, epoch2_tree = _real_epoch_two_fixture(
        genesis_arca, genesis_tree, trust_inputs
    )
    epoch3_arca, epoch3_tree = _real_epoch_three_fixture(
        genesis_arca, genesis_tree, epoch2_arca, epoch2_tree
    )
    store = UnifiedVerifierStateStore(path)
    _accept_real_epoch_two_state(
        store, genesis_arca, genesis_tree, epoch2_arca, epoch2_tree,
        validation_context, trust_inputs,
    )
    store.accept_batch(
        [epoch3_arca, epoch3_tree],
        validators=_real_epoch_validators(
            trust_inputs, verification_time="2026-12-27T00:05:00Z"
        ),
        verification_time="2026-12-27T00:05:00Z",
    )
    accepted_arca = [genesis_arca, epoch2_arca, epoch3_arca]
    epoch4_arca, epoch4_tree, epoch4_time = _real_epoch_next_fixture(
        epoch3_arca, epoch3_tree, accepted_arca,
    )
    store.accept_batch(
        [epoch4_arca, epoch4_tree],
        validators=_real_epoch_validators(trust_inputs, verification_time=epoch4_time),
        verification_time=epoch4_time,
    )
    accepted_arca.append(epoch4_arca)
    epoch5_arca, epoch5_tree, epoch5_time = _real_epoch_next_fixture(
        epoch4_arca, epoch4_tree, accepted_arca,
    )
    store.accept_batch(
        [epoch5_arca, epoch5_tree],
        validators=_real_epoch_validators(trust_inputs, verification_time=epoch5_time),
        verification_time=epoch5_time,
    )

    # Check the full five-generation cross-domain object binding before restart.
    with sqlite3.connect(path) as db:
        arca_rows = db.execute(
            "SELECT sequence, object_sha256, canonical_object FROM verifier_state_history "
            "WHERE domain='arca_epoch' AND subject_id='arca-prod' ORDER BY sequence"
        ).fetchall()
        tree_rows = db.execute(
            "SELECT sequence, object_sha256, canonical_object FROM verifier_state_history "
            "WHERE domain='transparency_tree_head' AND subject_id='log-prod' ORDER BY sequence"
        ).fetchall()
    assert len(arca_rows) == len(tree_rows) == 5
    for arca_row, tree_row in zip(arca_rows, tree_rows, strict=True):
        assert arca_row[0] == tree_row[0]
        arca_object = strict_json_loads(bytes(arca_row[2]))
        tree_object = strict_json_loads(bytes(tree_row[2]))
        assert arca_object["tree_head_object_sha256"] == tree_row[1]
        assert arca_object["manifest_sha256"] == tree_object["manifest_sha256"]
        assert arca_object["tree_root_sha256"] == tree_object["tree_root_sha256"]
        assert arca_object["tree_size"] == tree_object["tree_size"]

    # Corrupt a historical middle-generation evidence blob, not the latest head.
    with sqlite3.connect(path) as db:
        db.execute(
            "UPDATE verifier_state_history SET canonical_evidence=? "
            "WHERE domain='arca_epoch' AND subject_id='arca-prod' AND sequence=3",
            (canonical_json({"tampered": True}),),
        )
        db.commit()

    restarted = UnifiedVerifierStateStore(path)
    prior_arca = restarted.get("arca_epoch", "arca-prod")
    prior_tree = restarted.get("transparency_tree_head", "log-prod")
    calls = []
    checks = _real_epoch_validators(
        trust_inputs, verification_time=epoch5_time
    )
    for domain, callback in tuple(checks.items()):
        def tracked(candidate, context, original=callback, name=domain):
            calls.append(name)
            original(candidate, context)
        checks[domain] = tracked

    with pytest.raises(UnifiedVerifierStateError, match="persisted history digest mismatch"):
        restarted.accept_batch(
            [epoch5_arca, epoch5_tree],
            validators=checks,
            verification_time=epoch5_time,
        )

    assert calls == []
    assert restarted.get("arca_epoch", "arca-prod") == prior_arca
    assert restarted.get("transparency_tree_head", "log-prod") == prior_tree
    assert len(restarted.history("arca_epoch", "arca-prod")) == 5
    assert len(restarted.history("transparency_tree_head", "log-prod")) == 5
