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
