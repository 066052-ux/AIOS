from __future__ import annotations

from types import MappingProxyType

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import pytest

from kee.anchor_protocol import canonical_json
from kee.approver_root_rotation import (
    APPROVER_ROOT_ROTATION_PROTOCOL,
    approver_root_digest,
    approver_root_signing_digest,
    approver_root_transition_digest,
)
from kee.transparency_trust_policy import (
    TRUST_POLICY_PROTOCOL,
    trust_policy_digest,
    trust_policy_signing_digest,
)
from kee.trust_policy_adapter import (
    TRUST_POLICY_EVIDENCE_PROTOCOL,
    TRUST_POLICY_PROFILE,
    verify_trust_policy_candidate,
    verify_trust_policy_candidate_context,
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


def keys(prefix, seeds):
    pairs = [key(seed) for seed in seeds]
    return ({f"{prefix}-{i}": p[1] for i, p in enumerate(pairs)},
            {f"{prefix}-{i}": p[0] for i, p in enumerate(pairs)})


def root_transition(old, new, old_private, new_private, sequence, previous, issued):
    value = {
        "protocol": APPROVER_ROOT_ROTATION_PROTOCOL,
        "policy_id": "policy-prod",
        "sequence": sequence,
        "previous_transition_sha256": previous,
        "issued_at": issued,
        "expires_at": "2027-01-26T00:00:00Z",
        "old_root_sha256": approver_root_digest(old),
        "new_root_threshold": 2,
        "new_approvers": [
            {"approver_id": name, "public_key": public.hex()}
            for name, public in sorted(new.items())
        ],
    }
    digest = approver_root_signing_digest(value)
    signatures = (
        [{"role": "old", "approver_id": name, "signature": old_private[name].sign(digest).hex()}
         for name in sorted(old_private)[:2]]
        + [{"role": "new", "approver_id": name, "signature": new_private[name].sign(digest).hex()}
           for name in sorted(new_private)[:2]]
    )
    return value, signatures


def policy(sequence, previous, issued="2026-12-26T10:00:00Z"):
    return {
        "protocol": TRUST_POLICY_PROTOCOL,
        "policy_id": "policy-prod",
        "sequence": sequence,
        "previous_policy_sha256": previous,
        "issued_at": issued,
        "expires_at": "2027-01-26T00:00:00Z",
        "approver_threshold": 2,
        "log_keys": [{
            "log_id": "log-prod", "key_id": f"log-key-{sequence}",
            "public_key": f"{sequence:02x}" * 32,
            "not_before": "2026-01-01T00:00:00Z",
            "not_after": "2027-01-01T00:00:00Z",
            "revoked_at": None,
        }],
    }


def sign_policy(value, private):
    digest = trust_policy_signing_digest(value)
    return [
        {"approver_id": name, "signature": private[name].sign(digest).hex()}
        for name in sorted(private)[:2]
    ]


def candidate(domain, sequence, obj, evidence, predecessor=None, profile=TRUST_POLICY_PROFILE):
    return VerifierStateCandidate(
        domain=domain, subject_id="policy-prod", sequence=sequence,
        predecessor_sha256=predecessor, scope="production",
        canonical_object=canonical_json(obj),
        canonical_evidence=canonical_json(evidence),
        verification_profile=profile,
    )


def root_record():
    genesis, genesis_private = keys("g", (0x11, 0x12, 0x13))
    current, current_private = keys("c", (0x21, 0x22, 0x23))
    transition, signatures = root_transition(
        genesis, current, genesis_private, current_private, 1, None,
        "2026-12-26T09:00:00Z",
    )
    root_candidate = candidate(
        "approver_root", 1, transition,
        {"protocol": "kee.trust.approver_root.evidence.v1",
         "signatures": signatures, "history": []},
        profile="approver-root-dual-control-v1",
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


def ctx(records):
    return VerifierValidationContext(
        heads=MappingProxyType({}), batch=(),
        records=MappingProxyType(records),
    )


def test_genesis_policy_is_bound_to_current_accepted_approver_root():
    root, private, pins = root_record()
    value = policy(1, None)
    sigs = sign_policy(value, private)
    ev = {
        "protocol": TRUST_POLICY_EVIDENCE_PROTOCOL,
        "signatures": sigs, "history": [],
        "approver_root_generation": 2,
        "approver_root_sha256": approver_root_digest(dict(root_keys_from_transition(root))),
    }
    item = candidate("trust_policy", 1, value, ev, profile=TRUST_POLICY_PROFILE)
    result = verify_trust_policy_candidate(
        item, ctx({("approver_root", "policy-prod"): root}),
        {"policy_id": "policy-prod", "scope": "production",
         "minimum_policy_approver_threshold": 2, "approver_root": pins},
        "2026-12-26T11:00:00Z",
    )
    assert result.object_sha256 == item.object_sha256


def root_keys_from_transition(record):
    transition = __import__("kee.anchor_protocol", fromlist=["strict_json_loads"]).strict_json_loads(
        record.candidate.canonical_object
    )
    return [(item["approver_id"], bytes.fromhex(item["public_key"]))
            for item in transition["new_approvers"]]


def test_policy_history_requires_exact_predecessor_and_rejects_wrong_root_binding():
    root, private, pins = root_record()
    first = policy(1, None)
    first_signatures = sign_policy(first, private)
    root_keys = dict(root_keys_from_transition(root))
    root_sha = approver_root_digest(root_keys)
    first_evidence = {
        "protocol": TRUST_POLICY_EVIDENCE_PROTOCOL,
        "signatures": first_signatures, "history": [],
        "approver_root_generation": 2, "approver_root_sha256": root_sha,
    }
    first_candidate = candidate("trust_policy", 1, first, first_evidence)
    first_record = VerifierStateRecord(first_candidate, "2026-12-26T10:30:00Z")
    second = policy(2, trust_policy_digest(first), "2026-12-26T10:40:00Z")
    second_signatures = sign_policy(second, private)
    history = [{
        "policy": first, "signatures": first_signatures,
        "accepted_at": first_record.accepted_at,
        "approver_root_generation": 2, "approver_root_sha256": root_sha,
    }]
    second_evidence = {
        "protocol": TRUST_POLICY_EVIDENCE_PROTOCOL,
        "signatures": second_signatures, "history": history,
        "approver_root_generation": 2, "approver_root_sha256": root_sha,
    }
    second_candidate = candidate(
        "trust_policy", 2, second, second_evidence, first_candidate.object_sha256
    )
    result = verify_trust_policy_candidate(
        second_candidate,
        ctx({("approver_root", "policy-prod"): root,
             ("trust_policy", "policy-prod"): first_record}),
        {"policy_id": "policy-prod", "scope": "production",
         "minimum_policy_approver_threshold": 2, "approver_root": pins},
        "2026-12-26T12:00:00Z",
    )
    assert result.sequence == 2

    tampered = dict(second_evidence, approver_root_sha256="ff" * 32)
    bad = candidate("trust_policy", 2, second, tampered, first_candidate.object_sha256)
    with pytest.raises(VerifierRegistryError, match="current accepted Approver Root"):
        verify_trust_policy_candidate(
            bad,
            ctx({("approver_root", "policy-prod"): root,
                 ("trust_policy", "policy-prod"): first_record}),
            {"policy_id": "policy-prod", "scope": "production",
             "minimum_policy_approver_threshold": 2, "approver_root": pins},
            "2026-12-26T12:00:00Z",
        )


def test_missing_approver_root_and_wrong_scope_fail_closed():
    value = policy(1, None)
    ev = {
        "protocol": TRUST_POLICY_EVIDENCE_PROTOCOL,
        "signatures": [], "history": [],
        "approver_root_generation": 2, "approver_root_sha256": "00" * 32,
    }
    item = candidate("trust_policy", 1, value, ev)
    with pytest.raises(VerifierRegistryError, match="identity or scope"):
        verify_trust_policy_candidate(
            VerifierStateCandidate(
                domain="trust_policy", subject_id="policy-prod", sequence=1,
                predecessor_sha256=None, scope="other",
                canonical_object=item.canonical_object,
                canonical_evidence=item.canonical_evidence,
                verification_profile=TRUST_POLICY_PROFILE,
            ),
            ctx({}), {"policy_id": "policy-prod", "scope": "production",
                      "approver_root": {}}, "2026-12-26T11:00:00Z",
        )
    with pytest.raises(VerifierRegistryError, match="accepted Approver Root"):
        verify_trust_policy_candidate(
            item, ctx({}), {"policy_id": "policy-prod", "scope": "production",
                            "approver_root": {}}, "2026-12-26T11:00:00Z",
        )



def test_verified_policy_context_exposes_only_verified_policy_derived_log_keys():
    root, private, pins = root_record()
    value = policy(1, None)
    signatures = sign_policy(value, private)
    root_keys = dict(root_keys_from_transition(root))
    evidence = {
        "protocol": TRUST_POLICY_EVIDENCE_PROTOCOL,
        "signatures": signatures,
        "history": [],
        "approver_root_generation": 2,
        "approver_root_sha256": approver_root_digest(root_keys),
    }
    item = candidate("trust_policy", 1, value, evidence)
    verified = verify_trust_policy_candidate_context(
        item,
        ctx({("approver_root", "policy-prod"): root}),
        {
            "policy_id": "policy-prod",
            "scope": "production",
            "minimum_policy_approver_threshold": 2,
            "approver_root": pins,
        },
        "2026-12-26T11:00:00Z",
    )

    assert verified.state.object_sha256 == item.object_sha256
    assert verified.state.evidence_sha256 == item.evidence_sha256
    assert verified.verified_policy.policy_id == "policy-prod"
    assert verified.verified_policy.sequence == 1
    assert verified.verified_policy.policy_sha256 == trust_policy_digest(value)
    assert verified.verified_policy.log_key_registry.resolve(
        log_id="log-prod",
        key_id="log-key-1",
        issued_at="2026-12-26T10:00:00Z",
    ) == bytes.fromhex("01" * 32)

    bad_signatures = [dict(signatures[0]), dict(signatures[1])]
    bad_signatures[0]["signature"] = "00" * 64
    bad_evidence = dict(evidence, signatures=bad_signatures)
    bad_item = candidate("trust_policy", 1, value, bad_evidence)
    with pytest.raises(VerifierRegistryError, match="trust policy failed verification"):
        verify_trust_policy_candidate_context(
            bad_item,
            ctx({("approver_root", "policy-prod"): root}),
            {
                "policy_id": "policy-prod",
                "scope": "production",
                "minimum_policy_approver_threshold": 2,
                "approver_root": pins,
            },
            "2026-12-26T11:00:00Z",
        )
