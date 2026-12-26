"""Transaction-bound ARCA Epoch domain verifier adapter.

This module composes the existing ITA, bundle, Approver Root, Trust Policy,
ARCA publication and Transparency Tree Head verifiers. It does not persist
state; UnifiedVerifierStateStore owns atomic acceptance of both ARCA and
Tree Head candidates.
"""
from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from kee.anchor_protocol import AnchorProtocolError, canonical_json, strict_json_loads
from kee.anti_rollback import manifest_digest
from kee.approver_root_adapter import APPROVER_ROOT_EVIDENCE_PROTOCOL
from kee.ita_authorization_adapter import (
    verify_accepted_ita_authorization_context,
    verify_ita_authorization_candidate_context,
)
from kee.trust_authority_bundle import (
    TrustBundleError,
    trust_state_bundle_digest,
    verify_trust_state_bundle,
)
from kee.trust_chain import (
    TrustChainError,
    VerifiedRootAnchoredTrustChain,
    VerifiedRootAnchoredTrustPolicy,
    VerifiedTrustChainBootstrap,
    arca_publication_evidence_digest,
    transparency_log_key_registry_digest,
    verify_approver_root_chain,
    verify_arca_evidence_for_policy,
)
from kee.trust_policy_adapter import (
    verify_accepted_trust_policy_context,
    verify_trust_policy_candidate_context,
)
from kee.transparency_tree_head_adapter import verify_transparency_tree_head_candidate
from kee.transparency_trust_policy import trust_policy_digest
from kee.unified_verifier_state import VerifierStateCandidate, VerifierValidationContext
from kee.verifier_registry import VerifiedDomainState, VerifierRegistryError

ARCA_EPOCH_PROTOCOL = "kee.verifier.arca.epoch.v1"
ARCA_EPOCH_EVIDENCE_PROTOCOL = "kee.verifier.arca.epoch.evidence.v1"
ARCA_EPOCH_PROFILE = "arca-epoch-v1"
_CANDIDATE_FIELDS = frozenset({
    "protocol", "arca_id", "epoch", "previous_manifest_sha256",
    "manifest_sha256", "publication_evidence_sha256", "bundle_generation",
    "bundle_sha256", "policy_id", "policy_sequence", "policy_sha256",
    "scope_id", "log_id", "log_key_id", "tree_size", "tree_root_sha256",
    "tree_head_object_sha256",
})
_EVIDENCE_FIELDS = frozenset({
    "protocol", "trust_bundle", "trust_bundle_signature",
    "arca_authorization", "arca_authorization_signature", "signed_manifest",
    "snapshot_entries", "publication_evidence",
})


def _parse(raw: bytes, label: str) -> Any:
    try:
        value = strict_json_loads(raw)
        if canonical_json(value) != raw:
            raise ValueError("non-canonical JSON")
        return value
    except (AnchorProtocolError, TypeError, ValueError) as exc:
        raise VerifierRegistryError(f"{label} must be strict canonical JSON") from exc


def _identifier(value: object, label: str) -> str:
    if (not isinstance(value, str) or not value.strip() or len(value) > 256
            or any(ord(ch) < 32 or ord(ch) == 127 for ch in value)):
        raise VerifierRegistryError(f"{label} must be a valid identifier")
    return value


def _positive(value: object, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise VerifierRegistryError(f"{label} must be an integer >= 1")
    return value


def _digest(value: object, label: str, *, nullable: bool = False) -> str | None:
    if nullable and value is None:
        return None
    if (not isinstance(value, str) or len(value) != 64
            or any(ch not in "0123456789abcdef" for ch in value)):
        raise VerifierRegistryError(f"{label} must be lowercase SHA-256 hex")
    return value


def _state(candidate: VerifierStateCandidate) -> VerifiedDomainState:
    return VerifiedDomainState(
        domain=candidate.domain, subject_id=candidate.subject_id,
        sequence=candidate.sequence, scope=candidate.scope,
        object_sha256=candidate.object_sha256,
        evidence_sha256=candidate.evidence_sha256,
        verification_profile=candidate.verification_profile,
    )


def _ita_context(candidate, context, trust_inputs, verification_time):
    ita_id = trust_inputs.get("ita_id")
    matches = [
        item for item in context.batch
        if item.domain == "ita_authorization" and item.subject_id == ita_id
    ]
    if len(matches) > 1:
        raise VerifierRegistryError("multiple same-batch ITA authorization candidates")
    if matches:
        item = matches[0]
        if item.scope != candidate.scope:
            raise VerifierRegistryError("same-batch ITA authorization scope mismatch")
        return verify_ita_authorization_candidate_context(
            item, context, trust_inputs, verification_time
        )
    record = context.records.get(("ita_authorization", ita_id))
    if record is None:
        raise VerifierRegistryError("accepted ITA authorization record is required")
    if record.candidate.scope != candidate.scope:
        raise VerifierRegistryError("accepted ITA authorization scope mismatch")
    return verify_accepted_ita_authorization_context(
        record, context, trust_inputs, verification_time
    )


def _prior_bundle(candidate, context):
    prior = context.records.get(("arca_epoch", candidate.subject_id))
    if candidate.sequence == 1:
        if prior is not None or candidate.predecessor_sha256 is not None:
            raise VerifierRegistryError("ARCA genesis must not have an accepted predecessor")
        return 0, None, None, None
    if prior is None:
        raise VerifierRegistryError("accepted ARCA Epoch predecessor is required")
    previous = prior.candidate
    if (previous.sequence != candidate.sequence - 1
            or previous.object_sha256 != candidate.predecessor_sha256
            or previous.scope != candidate.scope
            or previous.verification_profile != candidate.verification_profile):
        raise VerifierRegistryError("ARCA Epoch candidate does not bind exact accepted predecessor")
    old_evidence = _parse(previous.canonical_evidence, "accepted ARCA evidence")
    if not isinstance(old_evidence, Mapping) or set(old_evidence) != _EVIDENCE_FIELDS:
        raise VerifierRegistryError("accepted ARCA evidence has an invalid exact schema")
    old_bundle = old_evidence.get("trust_bundle")
    if not isinstance(old_bundle, Mapping):
        raise VerifierRegistryError("accepted ARCA evidence lacks its authenticated trust bundle")
    old_manifest = _parse(previous.canonical_object, "accepted ARCA Epoch object")
    return (
        _positive(old_bundle.get("generation"), "accepted bundle generation"),
        trust_state_bundle_digest(old_bundle),
        old_manifest.get("manifest_sha256") if isinstance(old_manifest, Mapping) else None,
        prior,
    )


def _accepted_approver_root(candidate, context, trust_inputs, verified_bundle, verification_time):
    policy_id = verified_bundle.policy_id
    record = context.records.get(("approver_root", policy_id))
    if record is None:
        raise VerifierRegistryError("accepted Approver Root record is required")
    root_candidate = record.candidate
    if root_candidate.scope != candidate.scope:
        raise VerifierRegistryError("accepted Approver Root scope mismatch")
    transition = _parse(root_candidate.canonical_object, "accepted Approver Root transition")
    envelope = _parse(root_candidate.canonical_evidence, "accepted Approver Root evidence")
    if (not isinstance(transition, Mapping) or not isinstance(envelope, Mapping)
            or set(envelope) != {"protocol", "signatures", "history"}
            or envelope.get("protocol") != APPROVER_ROOT_EVIDENCE_PROTOCOL
            or not isinstance(envelope.get("signatures"), list)
            or not isinstance(envelope.get("history"), list)):
        raise VerifierRegistryError("accepted Approver Root record has invalid schema")
    if transition.get("sequence") != root_candidate.sequence:
        raise VerifierRegistryError("accepted Approver Root sequence mismatch")
    history = envelope["history"]
    records = []
    accepted_times = []
    for index, item in enumerate(history, start=1):
        if (not isinstance(item, Mapping)
                or set(item) != {"transition", "signatures", "accepted_at"}
                or not isinstance(item.get("transition"), Mapping)
                or not isinstance(item.get("signatures"), list)
                or not isinstance(item.get("accepted_at"), str)):
            raise VerifierRegistryError(f"Approver Root history item {index} is malformed")
        records.append((canonical_json(dict(item["transition"]),), canonical_json(item["signatures"])))
        accepted_times.append(item["accepted_at"])
    records.append((root_candidate.canonical_object, canonical_json(envelope["signatures"])))
    accepted_times.append(record.accepted_at)
    pins = trust_inputs.get("approver_root")
    if not isinstance(pins, Mapping):
        raise VerifierRegistryError("out-of-band Approver Root genesis pins are required")
    try:
        verified = verify_approver_root_chain(
            records,
            expected_policy_id=policy_id,
            initial_approver_keys=pins.get("initial_approver_keys"),
            initial_root_threshold=_positive(pins.get("initial_root_threshold"), "initial_root_threshold"),
            initial_generation=_positive(pins.get("initial_generation"), "initial_generation"),
            expected_generation=verified_bundle.approver_root_generation,
            expected_root_sha256=verified_bundle.approver_root_sha256,
            verification_time=verification_time,
            minimum_threshold=_positive(pins.get("minimum_threshold", 1), "minimum_threshold"),
            transition_verification_times=accepted_times,
        )
    except (TrustChainError, TypeError, ValueError) as exc:
        raise VerifierRegistryError(f"Approver Root reconstruction failed: {exc}") from exc
    return verified


def _policy_context(candidate, context, trust_inputs, verification_time):
    policy_inputs = trust_inputs.get("policy")
    if not isinstance(policy_inputs, Mapping):
        raise VerifierRegistryError("out-of-band Trust Policy verifier inputs are required")
    policy_id = policy_inputs.get("policy_id")
    matches = [
        item for item in context.batch
        if item.domain == "trust_policy" and item.subject_id == policy_id
    ]
    if len(matches) > 1:
        raise VerifierRegistryError("multiple same-batch Trust Policy candidates")
    if matches:
        item = matches[0]
        if item.scope != candidate.scope:
            raise VerifierRegistryError("same-batch Trust Policy scope mismatch")
        verified = verify_trust_policy_candidate_context(
            item, context, policy_inputs, verification_time
        )
        return verified, item
    record = context.records.get(("trust_policy", policy_id))
    if record is None:
        raise VerifierRegistryError("accepted Trust Policy record is required")
    if record.candidate.scope != candidate.scope:
        raise VerifierRegistryError("accepted Trust Policy scope mismatch")
    verified = verify_accepted_trust_policy_context(
        record, context, policy_inputs, verification_time
    )
    return verified, record.candidate


def verify_arca_epoch_candidate(
    candidate: VerifierStateCandidate,
    context: VerifierValidationContext,
    trust_inputs: Mapping[str, object],
    verification_time: str,
) -> VerifiedDomainState:
    """Verify an ARCA Epoch candidate and its matching same-batch Tree Head."""
    if candidate.domain != "arca_epoch":
        raise VerifierRegistryError("ARCA verifier received another state domain")
    if candidate.verification_profile != ARCA_EPOCH_PROFILE:
        raise VerifierRegistryError("unsupported ARCA Epoch verification profile")
    item = _parse(candidate.canonical_object, "ARCA Epoch object")
    evidence = _parse(candidate.canonical_evidence, "ARCA Epoch evidence")
    if not isinstance(item, Mapping) or set(item) != _CANDIDATE_FIELDS:
        raise VerifierRegistryError("ARCA Epoch object has an invalid exact schema")
    if (not isinstance(evidence, Mapping) or set(evidence) != _EVIDENCE_FIELDS
            or evidence.get("protocol") != ARCA_EPOCH_EVIDENCE_PROTOCOL):
        raise VerifierRegistryError("ARCA Epoch evidence has an invalid exact schema")
    if item.get("protocol") != ARCA_EPOCH_PROTOCOL:
        raise VerifierRegistryError("unsupported ARCA Epoch protocol")

    arca_id = _identifier(trust_inputs.get("arca_id"), "arca_id")
    expected_log_id = _identifier(trust_inputs.get("expected_log_id"), "expected_log_id")
    if (candidate.subject_id != arca_id or item.get("arca_id") != arca_id
            or candidate.scope != item.get("scope_id")):
        raise VerifierRegistryError("ARCA identity or scope does not match verifier pins")
    epoch = _positive(item.get("epoch"), "epoch")
    _positive(item.get("bundle_generation"), "bundle_generation")
    _identifier(item.get("policy_id"), "policy_id")
    _positive(item.get("policy_sequence"), "policy_sequence")
    _identifier(item.get("log_id"), "log_id")
    _identifier(item.get("log_key_id"), "log_key_id")
    _positive(item.get("tree_size"), "tree_size")
    if epoch != candidate.sequence:
        raise VerifierRegistryError("candidate sequence must equal ARCA Epoch")
    _digest(item.get("manifest_sha256"), "manifest_sha256")
    _digest(item.get("publication_evidence_sha256"), "publication_evidence_sha256")
    _digest(item.get("bundle_sha256"), "bundle_sha256")
    _digest(item.get("policy_sha256"), "policy_sha256")
    _digest(item.get("tree_root_sha256"), "tree_root_sha256")
    _digest(item.get("tree_head_object_sha256"), "tree_head_object_sha256")
    previous_manifest = _digest(
        item.get("previous_manifest_sha256"), "previous_manifest_sha256", nullable=True
    )

    prior_generation, prior_bundle_sha, prior_manifest_sha, prior_record = _prior_bundle(
        candidate, context
    )
    if (epoch == 1) != (previous_manifest is None):
        raise VerifierRegistryError("ARCA Manifest predecessor does not match epoch")
    if epoch > 1 and previous_manifest != prior_manifest_sha:
        raise VerifierRegistryError("ARCA Manifest does not extend accepted predecessor manifest")

    ita_inputs = trust_inputs.get("ita")
    if not isinstance(ita_inputs, Mapping):
        raise VerifierRegistryError("out-of-band ITA verifier inputs are required")
    ita = _ita_context(candidate, context, ita_inputs, verification_time)

    bundle_value = evidence.get("trust_bundle")
    bundle_signature = evidence.get("trust_bundle_signature")
    if not isinstance(bundle_value, Mapping) or not isinstance(bundle_signature, str):
        raise VerifierRegistryError("ARCA evidence must contain a trust bundle and signature")
    try:
        bundle = verify_trust_state_bundle(
            bundle_value, bundle_signature,
            expected_ita_id=ita.authority.ita_id,
            expected_authority_key_id=ita.authority.authority_key_id,
            pinned_authority_public_key=ita.authority.public_key,
            previous_generation=prior_generation,
            previous_bundle_sha256=prior_bundle_sha,
            verification_time=verification_time,
        )
    except (TrustBundleError, TypeError, ValueError) as exc:
        raise VerifierRegistryError(f"ITA-authenticated trust bundle verification failed: {exc}") from exc
    if bundle.bundle_sha256 != item["bundle_sha256"] or bundle.generation != item["bundle_generation"]:
        raise VerifierRegistryError("ARCA object does not bind exact authenticated bundle")
    if (bundle.root_of_roots_generation != ita.root_anchor.generation
            or bundle.root_of_roots_sha256 != ita.root_anchor.pinned_sha256):
        raise VerifierRegistryError("trust bundle Root-of-Roots commitment mismatch")
    if (bundle.arca_id != arca_id or bundle.arca_epoch != epoch
            or bundle.arca_manifest_sha256 != item["manifest_sha256"]
            or bundle.arca_publication_evidence_sha256 != item["publication_evidence_sha256"]
            or bundle.scope_id != candidate.scope
            or item["policy_id"] != bundle.policy_id
            or item["policy_sequence"] != bundle.policy_sequence
            or item["policy_sha256"] != bundle.policy_sha256
            or item["log_id"] != expected_log_id):
        raise VerifierRegistryError("authenticated trust bundle does not bind ARCA candidate")

    approver_root = _accepted_approver_root(
        candidate, context, trust_inputs, bundle, verification_time
    )
    if (approver_root.generation != bundle.approver_root_generation
            or approver_root.root_sha256 != bundle.approver_root_sha256):
        raise VerifierRegistryError("authenticated bundle Approver Root commitment mismatch")

    policy_context, policy_candidate = _policy_context(
        candidate, context, trust_inputs, verification_time
    )
    verified_policy = policy_context.verified_policy
    policy_value = _parse(policy_candidate.canonical_object, "verified Trust Policy")
    if (not isinstance(policy_value, Mapping)
            or policy_value.get("policy_id") != bundle.policy_id
            or policy_value.get("sequence") != bundle.policy_sequence
            or trust_policy_digest(policy_value) != bundle.policy_sha256
            or transparency_log_key_registry_digest(policy_value) != bundle.log_key_registry_sha256):
        raise VerifierRegistryError("verified Trust Policy does not match authenticated bundle commitments")

    bootstrap = VerifiedTrustChainBootstrap(authority=ita.authority, bundle=bundle)
    chain = VerifiedRootAnchoredTrustChain(bootstrap=bootstrap, approver_root=approver_root)
    verified_policy_for_arca = VerifiedRootAnchoredTrustPolicy(
        chain=chain, policy=verified_policy, log_key_registry_sha256=bundle.log_key_registry_sha256
    )

    tree_candidates = [
        value for value in context.batch
        if value.domain == "transparency_tree_head"
        and value.subject_id == expected_log_id
    ]
    if len(tree_candidates) != 1:
        raise VerifierRegistryError("exactly one matching same-batch Transparency Tree Head candidate is required")
    tree_candidate = tree_candidates[0]
    tree_inputs = trust_inputs.get("tree_head")
    if not isinstance(tree_inputs, Mapping):
        raise VerifierRegistryError("out-of-band Tree Head verifier inputs are required")
    tree_state = verify_transparency_tree_head_candidate(
        tree_candidate, context, tree_inputs, verification_time
    )
    if tree_state.object_sha256 != item["tree_head_object_sha256"]:
        raise VerifierRegistryError("ARCA candidate does not bind exact Tree Head candidate object")

    tree_object = _parse(tree_candidate.canonical_object, "matching Tree Head object")
    tree_evidence = _parse(tree_candidate.canonical_evidence, "matching Tree Head evidence")
    publication = evidence.get("publication_evidence")
    if (not isinstance(tree_object, Mapping)
            or not isinstance(tree_evidence, Mapping)
            or not isinstance(publication, Mapping)):
        raise VerifierRegistryError("ARCA and Tree Head publication evidence must be objects")
    if (tree_object.get("log_id") != expected_log_id
            or tree_object.get("log_key_id") != item["log_key_id"]
            or tree_object.get("tree_size") != item["tree_size"]
            or tree_object.get("tree_root_sha256") != item["tree_root_sha256"]
            or tree_object.get("manifest_epoch") != epoch
            or tree_object.get("manifest_sha256") != item["manifest_sha256"]
            or tree_object.get("policy_id") != item["policy_id"]
            or tree_object.get("policy_sha256") != item["policy_sha256"]
            or tree_object.get("scope") != candidate.scope
            or tree_evidence.get("receipt") != publication.get("receipt")
            or tree_evidence.get("consistency_proof") != publication.get("consistency_proof")):
        raise VerifierRegistryError("ARCA and Tree Head candidates are not exactly cross-bound")

    previous_tree_head = None
    previous_tree_record = context.records.get(("transparency_tree_head", expected_log_id))
    if previous_tree_record is not None:
        previous_object = _parse(
            previous_tree_record.candidate.canonical_object,
            "accepted previous Tree Head object",
        )
        previous_tree_head = {
            "log_id": previous_object.get("log_id"),
            "tree_size": previous_object.get("tree_size"),
            "tree_root_sha256": previous_object.get("tree_root_sha256"),
        }

    try:
        publication_raw = canonical_json(dict(publication))
        signed_manifest_raw = canonical_json(evidence.get("signed_manifest"))
        entries_raw = canonical_json(evidence.get("snapshot_entries"))
        authorization_raw = canonical_json(evidence.get("arca_authorization"))
        authorization_signature = evidence.get("arca_authorization_signature")
        if not isinstance(authorization_signature, str):
            raise VerifierRegistryError("ARCA authorization signature must be a string")
        retention = trust_inputs.get("retention")
        retention = retention if isinstance(retention, Mapping) else {}
        verified_arca = verify_arca_evidence_for_policy(
            verified_policy_for_arca,
            authorization_raw,
            authorization_signature,
            signed_manifest_raw,
            entries_raw,
            publication_raw,
            expected_log_id=expected_log_id,
            verification_time=verification_time,
            previous_tree_head=previous_tree_head,
            trusted_retention_keys=retention.get("trusted_retention_keys"),
            expected_retention_authority_id=retention.get("expected_retention_authority_id"),
            expected_retention_key_id=retention.get("expected_retention_key_id"),
            expected_retention_policy_id=retention.get("expected_retention_policy_id"),
            minimum_retention_until=retention.get("minimum_retention_until"),
        )
    except (TrustChainError, TypeError, ValueError) as exc:
        raise VerifierRegistryError(f"ARCA publication evidence verification failed: {exc}") from exc

    signed = evidence.get("signed_manifest")
    if not isinstance(signed, Mapping) or not isinstance(signed.get("manifest"), Mapping):
        raise VerifierRegistryError("signed ARCA Manifest envelope is malformed")
    manifest = signed["manifest"]
    if (manifest.get("previous_manifest_sha256") != previous_manifest
            or manifest_digest(manifest) != item["manifest_sha256"]):
        raise VerifierRegistryError("signed ARCA Manifest predecessor or digest mismatch")
    if (verified_arca.arca_id != arca_id or verified_arca.epoch != epoch
            or verified_arca.manifest_sha256 != item["manifest_sha256"]
            or verified_arca.publication_evidence_sha256 != item["publication_evidence_sha256"]
            or verified_arca.scope_id != candidate.scope
            or verified_arca.log_id != expected_log_id
            or verified_arca.log_key_id != item["log_key_id"]
            or verified_arca.tree_size != item["tree_size"]
            or verified_arca.tree_root_sha256 != item["tree_root_sha256"]):
        raise VerifierRegistryError("verified ARCA evidence does not match candidate object")
    if arca_publication_evidence_digest(publication) != item["publication_evidence_sha256"]:
        raise VerifierRegistryError("publication evidence digest does not match candidate object")

    return _state(candidate)


__all__ = [
    "ARCA_EPOCH_PROTOCOL", "ARCA_EPOCH_EVIDENCE_PROTOCOL", "ARCA_EPOCH_PROFILE",
    "verify_arca_epoch_candidate",
]
