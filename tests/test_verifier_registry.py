from __future__ import annotations

import json

import pytest

from kee.unified_verifier_state import (
    STATE_DOMAINS,
    VerifierStateCandidate,
    VerifierValidationContext,
)
from kee.verifier_registry import (
    DomainVerifierRegistry,
    DomainVerifierSpec,
    VerifiedDomainState,
    VerifierRegistryError,
)


def _candidate(domain: str = "root_of_roots", profile: str = "profile-v1"):
    return VerifierStateCandidate(
        domain=domain,
        subject_id="trust-root",
        sequence=1,
        predecessor_sha256=None,
        scope="global",
        canonical_object=json.dumps(
            {"protocol": "test.v1", "domain": domain},
            sort_keys=True, separators=(",", ":"),
        ).encode(),
        canonical_evidence=b'{"proof":"fixture"}',
        verification_profile=profile,
    )


def _context(candidate):
    return VerifierValidationContext(heads={}, batch=(candidate,))


def _verifier(candidate, context, trust_inputs, verification_time):
    assert trust_inputs["root"]["key"] == b"pinned"
    assert verification_time == "2026-12-26T00:00:00Z"
    return VerifiedDomainState(
        domain=candidate.domain,
        subject_id=candidate.subject_id,
        sequence=candidate.sequence,
        scope=candidate.scope,
        object_sha256=candidate.object_sha256,
        evidence_sha256=candidate.evidence_sha256,
        verification_profile=candidate.verification_profile,
    )


def _registry(*, override=None, dependencies=frozenset(), trust_inputs=None):
    specs = []
    for domain in sorted(STATE_DOMAINS):
        specs.append(DomainVerifierSpec(
            domain=domain,
            protocol_id=f"kee.test.{domain}.v1",
            accepted_profiles=("profile-v1",),
            dependencies=dependencies if domain == "root_of_roots" else frozenset(),
            trust_inputs=(trust_inputs if trust_inputs is not None else {}) if domain == "root_of_roots" else {},
            verifier=override if domain == "root_of_roots" and override else _verifier,
        ))
    return DomainVerifierRegistry(tuple(specs))


def test_registry_requires_exactly_six_domains():
    spec = DomainVerifierSpec(
        domain="root_of_roots",
        protocol_id="kee.test.root.v1",
        accepted_profiles=("profile-v1",),
        dependencies=frozenset(),
        trust_inputs={},
        verifier=_verifier,
    )
    with pytest.raises(VerifierRegistryError, match="cover exactly six"):
        DomainVerifierRegistry((spec,))


def test_registry_rejects_duplicate_domain():
    registry = _registry()
    specs = tuple(registry.specs.values())
    with pytest.raises(VerifierRegistryError, match="duplicate verifier"):
        DomainVerifierRegistry(specs + (specs[0],))


def test_registry_rejects_missing_or_unknown_dependency():
    with pytest.raises(VerifierRegistryError, match="unknown domains"):
        DomainVerifierSpec(
            domain="root_of_roots",
            protocol_id="kee.test.root.v1",
            accepted_profiles=("profile-v1",),
            dependencies=frozenset({"not-a-domain"}),
            trust_inputs={},
            verifier=_verifier,
        )


def test_trust_inputs_are_recursively_immutable_copies():
    source = {"root": {"key": b"pinned"}, "labels": ["a", "b"]}
    registry = _registry(trust_inputs=source)
    source["root"]["key"] = b"attacker"
    source["labels"].append("mutated")
    pinned = registry.specs["root_of_roots"].trust_inputs
    assert pinned["root"]["key"] == b"pinned"
    assert pinned["labels"] == ("a", "b")
    with pytest.raises(TypeError):
        pinned["root"]["key"] = b"replace"


def test_callback_verifies_and_binds_exact_candidate():
    candidate = _candidate()
    registry = _registry(trust_inputs={"root": {"key": b"pinned"}})
    callback = registry.callbacks(
        verification_time="2026-12-26T00:00:00Z"
    )["root_of_roots"]
    assert callback(candidate, _context(candidate)) is None


def test_callback_rejects_unsupported_profile():
    candidate = _candidate(profile="untrusted-profile")
    callback = _registry().callbacks(
        verification_time="2026-12-26T00:00:00Z"
    )["root_of_roots"]
    with pytest.raises(VerifierRegistryError, match="unsupported verification profile"):
        callback(candidate, _context(candidate))


def test_callback_rejects_missing_cross_domain_dependency():
    candidate = _candidate()
    registry = _registry(dependencies=frozenset({"ita_authorization"}))
    callback = registry.callbacks(
        verification_time="2026-12-26T00:00:00Z"
    )["root_of_roots"]
    with pytest.raises(VerifierRegistryError, match="missing cross-domain"):
        callback(candidate, _context(candidate))


def test_callback_rejects_verifier_result_for_different_candidate():
    def wrong_verifier(candidate, context, trust_inputs, verification_time):
        return VerifiedDomainState(
            domain=candidate.domain,
            subject_id="different-subject",
            sequence=candidate.sequence,
            scope=candidate.scope,
            object_sha256=candidate.object_sha256,
            evidence_sha256=candidate.evidence_sha256,
            verification_profile=candidate.verification_profile,
        )
    candidate = _candidate()
    callback = _registry(override=wrong_verifier).callbacks(
        verification_time="2026-12-26T00:00:00Z"
    )["root_of_roots"]
    with pytest.raises(VerifierRegistryError, match="does not bind"):
        callback(candidate, _context(candidate))


def test_callback_requires_typed_verified_result():
    candidate = _candidate()
    registry = _registry(override=lambda *args: None)
    callback = registry.callbacks(
        verification_time="2026-12-26T00:00:00Z"
    )["root_of_roots"]
    with pytest.raises(VerifierRegistryError, match="must return VerifiedDomainState"):
        callback(candidate, _context(candidate))


def test_callback_mapping_is_immutable():
    callbacks = _registry().callbacks(
        verification_time="2026-12-26T00:00:00Z"
    )
    with pytest.raises(TypeError):
        callbacks["root_of_roots"] = lambda *_: None

 
 
def test_trust_inputs_reject_non_finite_numbers():
    with pytest.raises(VerifierRegistryError, match="non-finite"):
        _registry(trust_inputs={"threshold": float("nan")})


def test_callbacks_require_strict_utc_timestamp():
    registry = _registry()
    for invalid in ("", "2026-12-26", "2026-12-26T00:00:00+00:00", "2026-12-26T01:00:00+01:00", "not-a-time"):
        with pytest.raises(VerifierRegistryError, match="verification_time"):
            registry.callbacks(verification_time=invalid)
