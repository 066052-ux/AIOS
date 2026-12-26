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
from kee.approver_root_adapter import (
    APPROVER_ROOT_EVIDENCE_PROTOCOL,
    APPROVER_ROOT_PROFILE,
    verify_approver_root_candidate,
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


def keyset(prefix: str, seeds: tuple[int, int, int]):
    pairs = [key(seed) for seed in seeds]
    return (
        {f"{prefix}-{i}": pair[1] for i, pair in enumerate(pairs)},
        {f"{prefix}-{i}": pair[0] for i, pair in enumerate(pairs)},
    )


def transition(old, new, old_private, new_private, sequence=1, previous=None,
               issued="2026-12-26T10:00:00Z"):
    item = {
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
    message = approver_root_signing_digest(item)
    signatures = (
        [{"role": "old", "approver_id": name, "signature": old_private[name].sign(message).hex()}
         for name in sorted(old_private)[:2]]
        + [{"role": "new", "approver_id": name, "signature": new_private[name].sign(message).hex()}
           for name in sorted(new_private)[:2]]
    )
    return item, signatures


def candidate(item, signatures, sequence, predecessor=None, history=None):
    evidence = {
        "protocol": APPROVER_ROOT_EVIDENCE_PROTOCOL,
        "signatures": signatures,
        "history": history or [],
    }
    return VerifierStateCandidate(
        domain="approver_root",
        subject_id="policy-prod",
        sequence=sequence,
        predecessor_sha256=predecessor,
        scope="production",
        canonical_object=canonical_json(item),
        canonical_evidence=canonical_json(evidence),
        verification_profile=APPROVER_ROOT_PROFILE,
    )


def pins(genesis):
    return {
        "policy_id": "policy-prod",
        "scope": "production",
        "initial_approver_keys": genesis,
        "initial_root_threshold": 2,
        "initial_generation": 1,
        "minimum_threshold": 2,
    }


def context(records=None):
    return VerifierValidationContext(
        heads=MappingProxyType({}),
        batch=(),
        records=MappingProxyType(records or {}),
    )


def test_genesis_approver_root_candidate_verifies_dual_control():
    old, old_private = keyset("old", (0x11, 0x12, 0x13))
    new, new_private = keyset("new", (0x21, 0x22, 0x23))
    item, signatures = transition(old, new, old_private, new_private)
    candidate_value = candidate(item, signatures, 1)
    result = verify_approver_root_candidate(
        candidate_value, context(), pins(old), "2026-12-26T11:00:00Z"
    )
    assert result.object_sha256 == candidate_value.object_sha256
    assert result.sequence == 1


def test_next_rotation_requires_exact_accepted_predecessor_and_history():
    old, old_private = keyset("old", (0x11, 0x12, 0x13))
    middle, middle_private = keyset("middle", (0x21, 0x22, 0x23))
    new, new_private = keyset("new", (0x31, 0x32, 0x33))
    first, first_signatures = transition(old, middle, old_private, middle_private)
    first_candidate = candidate(first, first_signatures, 1)
    first_record = VerifierStateRecord(first_candidate, "2026-12-26T11:00:00Z")
    first_digest = approver_root_transition_digest(first)
    second, second_signatures = transition(
        middle, new, middle_private, new_private, 2, first_digest,
        issued="2026-12-26T11:30:00Z",
    )
    history = [{
        "transition": first,
        "signatures": first_signatures,
        "accepted_at": first_record.accepted_at,
    }]
    second_candidate = candidate(
        second, second_signatures, 2, first_candidate.object_sha256, history
    )
    result = verify_approver_root_candidate(
        second_candidate,
        context({("approver_root", "policy-prod"): first_record}),
        pins(old),
        "2026-12-26T12:00:00Z",
    )
    assert result.sequence == 2

    wrong_predecessor = candidate(second, second_signatures, 2, "00" * 32, history)
    with pytest.raises(VerifierRegistryError, match="predecessor"):
        verify_approver_root_candidate(
            wrong_predecessor,
            context({("approver_root", "policy-prod"): first_record}),
            pins(old),
            "2026-12-26T12:00:00Z",
        )


def test_history_uses_recorded_acceptance_time_not_current_verification_time():
    old, old_private = keyset("old", (0x11, 0x12, 0x13))
    middle, middle_private = keyset("middle", (0x21, 0x22, 0x23))
    new, new_private = keyset("new", (0x31, 0x32, 0x33))
    first, first_signatures = transition(
        old, middle, old_private, middle_private, issued="2026-12-26T10:30:00Z"
    )
    first_candidate = candidate(first, first_signatures, 1)
    first_record = VerifierStateRecord(first_candidate, "2026-12-26T10:00:00Z")
    first_digest = approver_root_transition_digest(first)
    second, second_signatures = transition(
        middle, new, middle_private, new_private, 2, first_digest,
        issued="2026-12-26T11:00:00Z",
    )
    history = [{
        "transition": first,
        "signatures": first_signatures,
        "accepted_at": first_record.accepted_at,
    }]
    second_candidate = candidate(
        second, second_signatures, 2, first_candidate.object_sha256, history
    )
    with pytest.raises(VerifierRegistryError, match="not yet valid"):
        verify_approver_root_candidate(
            second_candidate,
            context({("approver_root", "policy-prod"): first_record}),
            pins(old),
            "2026-12-26T12:00:00Z",
        )


def test_wrong_policy_scope_and_missing_predecessor_fail_closed():
    old, old_private = keyset("old", (0x11, 0x12, 0x13))
    new, new_private = keyset("new", (0x21, 0x22, 0x23))
    item, signatures = transition(old, new, old_private, new_private)
    bad = dict(item, policy_id="other")
    bad_candidate = candidate(bad, signatures, 1)
    with pytest.raises(VerifierRegistryError, match="policy identity"):
        verify_approver_root_candidate(
            bad_candidate, context(), pins(old), "2026-12-26T11:00:00Z"
        )
    scoped = VerifierStateCandidate(
        domain="approver_root", subject_id="policy-prod", sequence=1,
        predecessor_sha256=None, scope="other",
        canonical_object=canonical_json(item),
        canonical_evidence=canonical_json({
            "protocol": APPROVER_ROOT_EVIDENCE_PROTOCOL,
            "signatures": signatures, "history": [],
        }),
        verification_profile=APPROVER_ROOT_PROFILE,
    )
    with pytest.raises(VerifierRegistryError, match="identity or scope"):
        verify_approver_root_candidate(
            scoped, context(), pins(old), "2026-12-26T11:00:00Z"
        )
    later, later_signatures = transition(
        new, old, new_private, old_private, 2, "11" * 32
    )
    with pytest.raises(VerifierRegistryError, match="predecessor is required"):
        verify_approver_root_candidate(
            candidate(later, later_signatures, 2, "22" * 32),
            context(), pins(old), "2026-12-26T12:00:00Z"
        )
