"""Transaction-bound ITA authorization verifier adapter (protocol v2).

The active Root-of-Roots is reconstructed from the accepted transaction record
and its complete signed history. No independent persistence is performed.
"""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from kee.anchor_protocol import AnchorProtocolError, canonical_json, strict_json_loads
from kee.root_of_roots_rotation import (
    RootOfRootsRotationError,
    root_of_roots_keyset_digest,
    verify_root_of_roots_chain,
)
from kee.trust_chain import (
    ITA_AUTHORIZATION_V2_PROTOCOL,
    RootOfRootsTrustAnchor,
    VerifiedITAAuthority,
    TrustChainError,
    verify_ita_authority_authorization,
)
from kee.unified_verifier_state import VerifierStateCandidate, VerifierStateRecord, VerifierValidationContext
from kee.verifier_registry import VerifiedDomainState, VerifierRegistryError

ITA_AUTHORIZATION_EVIDENCE_PROTOCOL = "kee.trust.ita.authorization_evidence.v1"
ITA_AUTHORIZATION_PROFILE = "ita-authorization-v2"
_EVIDENCE_FIELDS = frozenset({"protocol", "signatures"})
_ROOT_EVIDENCE_PROTOCOL = "kee.trust.root_of_roots.evidence.v1"
_ROOT_HISTORY_FIELDS = frozenset({"transition", "signatures", "accepted_at"})


def _parse_canonical(raw: bytes, label: str) -> Any:
    try:
        value = strict_json_loads(raw)
        if canonical_json(value) != raw:
            raise ValueError("non-canonical JSON")
        return value
    except (AnchorProtocolError, TypeError, ValueError) as exc:
        raise VerifierRegistryError(f"{label} must be strict canonical JSON") from exc


def _positive(value: object, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise VerifierRegistryError(f"{label} must be an integer >= 1")
    return value


def _active_root_anchor(
    context: VerifierValidationContext,
    trust_inputs: Mapping[str, object],
    verification_time: str,
) -> RootOfRootsTrustAnchor:
    root_id = trust_inputs.get("root_id")
    scope = trust_inputs.get("scope", "global")
    initial_keys = trust_inputs.get("initial_signer_keys")
    initial_threshold = _positive(trust_inputs.get("initial_root_threshold"), "initial_root_threshold")
    initial_generation = _positive(trust_inputs.get("initial_generation"), "initial_generation")
    minimum_threshold = _positive(trust_inputs.get("minimum_threshold", 1), "minimum_threshold")
    if not isinstance(root_id, str) or not root_id:
        raise VerifierRegistryError("out-of-band Root-of-Roots identity pin is required")
    if not isinstance(initial_keys, Mapping) or not initial_keys:
        raise VerifierRegistryError("out-of-band Root-of-Roots genesis keys are required")

    record = context.records.get(("root_of_roots", root_id))
    if record is None:
        raise VerifierRegistryError("transaction-bound accepted Root-of-Roots record is required")
    root_candidate = record.candidate
    if root_candidate.domain != "root_of_roots" or root_candidate.subject_id != root_id:
        raise VerifierRegistryError("accepted Root-of-Roots record identity mismatch")
    if root_candidate.scope != scope:
        raise VerifierRegistryError("accepted Root-of-Roots record scope mismatch")

    transition = _parse_canonical(root_candidate.canonical_object, "accepted Root-of-Roots transition")
    envelope = _parse_canonical(root_candidate.canonical_evidence, "accepted Root-of-Roots evidence")
    if not isinstance(transition, Mapping):
        raise VerifierRegistryError("accepted Root-of-Roots transition must be an object")
    if (not isinstance(envelope, Mapping)
            or set(envelope) != {"protocol", "signatures", "history"}
            or envelope.get("protocol") != _ROOT_EVIDENCE_PROTOCOL):
        raise VerifierRegistryError("accepted Root-of-Roots evidence has an invalid exact schema")
    current_signatures = envelope["signatures"]
    history = envelope["history"]
    if not isinstance(current_signatures, list) or not isinstance(history, list):
        raise VerifierRegistryError("accepted Root-of-Roots signatures and history must be arrays")
    if root_candidate.sequence != len(history) + 1:
        raise VerifierRegistryError("accepted Root-of-Roots sequence does not match signed history")
    if transition.get("root_id") != root_id or transition.get("sequence") != root_candidate.sequence:
        raise VerifierRegistryError("accepted Root-of-Roots transition binding mismatch")

    records = []
    accepted_times = []
    for index, item in enumerate(history, start=1):
        if not isinstance(item, Mapping) or set(item) != _ROOT_HISTORY_FIELDS:
            raise VerifierRegistryError(f"Root-of-Roots history record {index} has invalid schema")
        if not isinstance(item["transition"], Mapping) or not isinstance(item["signatures"], list):
            raise VerifierRegistryError(f"Root-of-Roots history record {index} is malformed")
        if not isinstance(item["accepted_at"], str):
            raise VerifierRegistryError(f"Root-of-Roots history record {index} lacks accepted_at")
        records.append((item["transition"], item["signatures"]))
        accepted_times.append(item["accepted_at"])
    records.append((transition, current_signatures))
    accepted_times.append(record.accepted_at)

    new_signers = transition.get("new_signers")
    if not isinstance(new_signers, list):
        raise VerifierRegistryError("Root-of-Roots transition new_signers must be an array")
    try:
        current_keys = {
            item["root_signer_id"]: bytes.fromhex(item["public_key"])
            for item in new_signers
        }
        current_digest = root_of_roots_keyset_digest(current_keys)
        chain = verify_root_of_roots_chain(
            records,
            root_id=root_id,
            initial_signer_keys=initial_keys,
            initial_root_threshold=initial_threshold,
            initial_generation=initial_generation,
            expected_generation=initial_generation + root_candidate.sequence,
            expected_root_sha256=current_digest,
            verification_time=verification_time,
            minimum_threshold=minimum_threshold,
            transition_verification_times=accepted_times,
        )
    except (RootOfRootsRotationError, KeyError, TypeError, ValueError) as exc:
        raise VerifierRegistryError(f"accepted Root-of-Roots chain failed verification: {exc}") from exc

    return RootOfRootsTrustAnchor(
        root_id=chain.root_id,
        generation=chain.generation,
        keys=dict(chain.signer_keys),
        threshold=chain.root_threshold,
        pinned_sha256=chain.root_sha256,
        minimum_threshold=minimum_threshold,
    )


@dataclass(frozen=True, slots=True)
class VerifiedITAAuthorizationContext:
    """Authenticated ITA authority and active Root-of-Roots anchor bound to one candidate."""

    state: VerifiedDomainState
    authority: VerifiedITAAuthority
    root_anchor: RootOfRootsTrustAnchor


def verify_ita_authorization_candidate_context(
    candidate: VerifierStateCandidate,
    context: VerifierValidationContext,
    trust_inputs: Mapping[str, object],
    verification_time: str,
) -> VerifiedDomainState:
    if candidate.domain != "ita_authorization":
        raise VerifierRegistryError("ITA verifier received another state domain")
    if candidate.verification_profile != ITA_AUTHORIZATION_PROFILE:
        raise VerifierRegistryError("unsupported ITA authorization verification profile")

    authorization = _parse_canonical(candidate.canonical_object, "ITA authorization")
    evidence = _parse_canonical(candidate.canonical_evidence, "ITA authorization evidence")
    if not isinstance(authorization, Mapping):
        raise VerifierRegistryError("ITA authorization must be an object")
    if authorization.get("protocol") != ITA_AUTHORIZATION_V2_PROTOCOL:
        raise VerifierRegistryError("transaction-bound ITA adapter requires authorization protocol v2")
    if not isinstance(evidence, Mapping) or set(evidence) != _EVIDENCE_FIELDS:
        raise VerifierRegistryError("ITA authorization evidence has an invalid exact schema")
    if evidence.get("protocol") != ITA_AUTHORIZATION_EVIDENCE_PROTOCOL:
        raise VerifierRegistryError("unsupported ITA authorization evidence protocol")
    signatures = evidence.get("signatures")
    if not isinstance(signatures, list):
        raise VerifierRegistryError("ITA authorization signatures must be an array")

    ita_id = trust_inputs.get("ita_id")
    authority_key_id = trust_inputs.get("authority_key_id")
    scope_id = trust_inputs.get("scope_id")
    if not all(isinstance(item, str) and item for item in (ita_id, authority_key_id, scope_id)):
        raise VerifierRegistryError("out-of-band ITA identity, key identity and scope pins are required")
    if candidate.subject_id != ita_id or candidate.scope != scope_id:
        raise VerifierRegistryError("ITA candidate identity or scope does not match verifier pins")

    generation = _positive(authorization.get("authorization_generation"), "authorization_generation")
    if candidate.sequence != generation:
        raise VerifierRegistryError("candidate sequence must equal signed authorization_generation")
    previous = authorization.get("previous_authorization_sha256")
    if generation == 1:
        if previous is not None or candidate.predecessor_sha256 is not None:
            raise VerifierRegistryError("genesis ITA authorization must not have a predecessor")
    else:
        prior_record = context.records.get(("ita_authorization", ita_id))
        if prior_record is None:
            raise VerifierRegistryError("accepted ITA authorization predecessor is required")
        prior = prior_record.candidate
        if (prior.sequence != generation - 1
                or previous != prior.object_sha256
                or candidate.predecessor_sha256 != prior.object_sha256
                or prior.subject_id != candidate.subject_id
                or prior.scope != candidate.scope
                or prior.verification_profile != candidate.verification_profile):
            raise VerifierRegistryError("ITA authorization does not bind the accepted predecessor")
    root_inputs = trust_inputs.get("root_of_roots_trust_inputs")
    if not isinstance(root_inputs, Mapping):
        raise VerifierRegistryError("out-of-band Root-of-Roots trust inputs are required")

    try:
        anchor = _active_root_anchor(context, root_inputs, verification_time)
        verified = verify_ita_authority_authorization(
            candidate.canonical_object,
            signatures,
            trust_anchor=anchor,
            expected_ita_id=ita_id,
            expected_authority_key_id=authority_key_id,
            required_scope_id=scope_id,
            verification_time=verification_time,
            expected_authorization_generation=generation,
            expected_previous_authorization_sha256=previous,
        )
    except (TrustChainError, VerifierRegistryError) as exc:
        raise VerifierRegistryError(f"ITA authorization cryptographic verification failed: {exc}") from exc

    state = VerifiedDomainState(
        domain=candidate.domain,
        subject_id=candidate.subject_id,
        sequence=candidate.sequence,
        scope=candidate.scope,
        object_sha256=candidate.object_sha256,
        evidence_sha256=candidate.evidence_sha256,
        verification_profile=candidate.verification_profile,
    )
    return VerifiedITAAuthorizationContext(
        state=state, authority=verified, root_anchor=anchor
    )


def verify_accepted_ita_authorization_context(
    record: VerifierStateRecord,
    context: VerifierValidationContext,
    trust_inputs: Mapping[str, object],
    verification_time: str,
) -> VerifiedITAAuthorizationContext:
    """Re-verify the current accepted ITA record without requiring a new candidate."""
    if not isinstance(record, VerifierStateRecord):
        raise VerifierRegistryError("an accepted ITA state record is required")
    candidate = record.candidate
    if candidate.domain != "ita_authorization":
        raise VerifierRegistryError("accepted ITA record has another state domain")
    if context.records.get(("ita_authorization", candidate.subject_id)) != record:
        raise VerifierRegistryError("ITA record is not the current accepted transaction snapshot")
    if candidate.verification_profile != ITA_AUTHORIZATION_PROFILE:
        raise VerifierRegistryError("unsupported accepted ITA authorization profile")

    authorization = _parse_canonical(candidate.canonical_object, "accepted ITA authorization")
    evidence = _parse_canonical(candidate.canonical_evidence, "accepted ITA authorization evidence")
    if not isinstance(authorization, Mapping):
        raise VerifierRegistryError("accepted ITA authorization must be an object")
    if authorization.get("protocol") != ITA_AUTHORIZATION_V2_PROTOCOL:
        raise VerifierRegistryError("accepted ITA authorization must use protocol v2")
    if not isinstance(evidence, Mapping) or set(evidence) != _EVIDENCE_FIELDS:
        raise VerifierRegistryError("accepted ITA evidence has an invalid exact schema")
    if evidence.get("protocol") != ITA_AUTHORIZATION_EVIDENCE_PROTOCOL:
        raise VerifierRegistryError("unsupported accepted ITA evidence protocol")
    signatures = evidence.get("signatures")
    if not isinstance(signatures, list):
        raise VerifierRegistryError("accepted ITA signatures must be an array")

    ita_id = trust_inputs.get("ita_id")
    authority_key_id = trust_inputs.get("authority_key_id")
    scope_id = trust_inputs.get("scope_id")
    if not all(isinstance(item, str) and item for item in (ita_id, authority_key_id, scope_id)):
        raise VerifierRegistryError("out-of-band ITA identity, key identity and scope pins are required")
    if candidate.subject_id != ita_id or candidate.scope != scope_id:
        raise VerifierRegistryError("accepted ITA identity or scope does not match verifier pins")

    generation = _positive(authorization.get("authorization_generation"), "authorization_generation")
    previous = authorization.get("previous_authorization_sha256")
    if generation != candidate.sequence:
        raise VerifierRegistryError("accepted ITA sequence does not match signed authorization generation")
    if previous != candidate.predecessor_sha256:
        raise VerifierRegistryError("accepted ITA predecessor does not match signed authorization")
    if generation == 1 and previous is not None:
        raise VerifierRegistryError("genesis accepted ITA authorization has a predecessor")
    if generation > 1 and previous is None:
        raise VerifierRegistryError("non-genesis accepted ITA authorization lacks predecessor digest")

    root_inputs = trust_inputs.get("root_of_roots_trust_inputs")
    if not isinstance(root_inputs, Mapping):
        raise VerifierRegistryError("out-of-band Root-of-Roots trust inputs are required")
    try:
        anchor = _active_root_anchor(context, root_inputs, verification_time)
        verified = verify_ita_authority_authorization(
            candidate.canonical_object,
            signatures,
            trust_anchor=anchor,
            expected_ita_id=ita_id,
            expected_authority_key_id=authority_key_id,
            required_scope_id=scope_id,
            verification_time=verification_time,
            expected_authorization_generation=generation,
            expected_previous_authorization_sha256=previous,
        )
    except (TrustChainError, VerifierRegistryError) as exc:
        raise VerifierRegistryError(f"accepted ITA authorization verification failed: {exc}") from exc

    state = VerifiedDomainState(
        domain=candidate.domain,
        subject_id=candidate.subject_id,
        sequence=candidate.sequence,
        scope=candidate.scope,
        object_sha256=candidate.object_sha256,
        evidence_sha256=candidate.evidence_sha256,
        verification_profile=candidate.verification_profile,
    )
    return VerifiedITAAuthorizationContext(state=state, authority=verified, root_anchor=anchor)


def verify_ita_authorization_candidate(
    candidate: VerifierStateCandidate,
    context: VerifierValidationContext,
    trust_inputs: Mapping[str, object],
    verification_time: str,
) -> VerifiedDomainState:
    """Compatibility callback returning only the candidate-bound state result."""
    return verify_ita_authorization_candidate_context(
        candidate, context, trust_inputs, verification_time
    ).state


__all__ = [
    "ITA_AUTHORIZATION_EVIDENCE_PROTOCOL",
    "ITA_AUTHORIZATION_PROFILE",
    "VerifiedITAAuthorizationContext",
    "verify_ita_authorization_candidate_context",
    "verify_accepted_ita_authorization_context",
    "verify_ita_authorization_candidate",
]
