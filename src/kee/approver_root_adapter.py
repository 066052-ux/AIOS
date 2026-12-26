"""Transaction-bound Approver Root verifier adapter (dual-control rotation)."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from kee.anchor_protocol import AnchorProtocolError, canonical_json, strict_json_loads
from kee.approver_root_rotation import approver_root_digest
from kee.trust_chain import TrustChainError, verify_approver_root_chain
from kee.unified_verifier_state import VerifierStateCandidate, VerifierValidationContext
from kee.verifier_registry import VerifiedDomainState, VerifierRegistryError

APPROVER_ROOT_EVIDENCE_PROTOCOL = "kee.trust.approver_root.evidence.v1"
APPROVER_ROOT_PROFILE = "approver-root-dual-control-v1"
_EVIDENCE_FIELDS = frozenset({"protocol", "signatures", "history"})
_HISTORY_FIELDS = frozenset({"transition", "signatures", "accepted_at"})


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


def _accepted_history(
    prior_candidate: VerifierStateCandidate,
    accepted_at: str,
) -> list[dict[str, object]]:
    prior_transition = _parse_canonical(
        prior_candidate.canonical_object, "accepted Approver Root transition"
    )
    prior_evidence = _parse_canonical(
        prior_candidate.canonical_evidence, "accepted Approver Root evidence"
    )
    if not isinstance(prior_transition, Mapping):
        raise VerifierRegistryError("accepted Approver Root transition must be an object")
    if (not isinstance(prior_evidence, Mapping)
            or set(prior_evidence) != _EVIDENCE_FIELDS
            or prior_evidence.get("protocol") != APPROVER_ROOT_EVIDENCE_PROTOCOL
            or not isinstance(prior_evidence.get("signatures"), list)
            or not isinstance(prior_evidence.get("history"), list)):
        raise VerifierRegistryError("accepted Approver Root evidence has an invalid exact schema")
    history = list(prior_evidence["history"])
    history.append({
        "transition": dict(prior_transition),
        "signatures": list(prior_evidence["signatures"]),
        "accepted_at": accepted_at,
    })
    return history


def verify_approver_root_candidate(
    candidate: VerifierStateCandidate,
    context: VerifierValidationContext,
    trust_inputs: Mapping[str, object],
    verification_time: str,
) -> VerifiedDomainState:
    """Verify a complete signed rotation history against external genesis pins.

    Approver-root transitions are authorized by old-root approval plus
    new-root acceptance signatures. They are not ITA-signed transitions.
    """
    if candidate.domain != "approver_root":
        raise VerifierRegistryError("Approver Root verifier received another state domain")
    if candidate.verification_profile != APPROVER_ROOT_PROFILE:
        raise VerifierRegistryError("unsupported Approver Root verification profile")

    transition = _parse_canonical(candidate.canonical_object, "Approver Root transition")
    evidence = _parse_canonical(candidate.canonical_evidence, "Approver Root evidence")
    if not isinstance(transition, Mapping):
        raise VerifierRegistryError("Approver Root transition must be an object")
    if (not isinstance(evidence, Mapping) or set(evidence) != _EVIDENCE_FIELDS
            or evidence.get("protocol") != APPROVER_ROOT_EVIDENCE_PROTOCOL):
        raise VerifierRegistryError("Approver Root evidence has an invalid exact schema")
    signatures = evidence.get("signatures")
    history = evidence.get("history")
    if not isinstance(signatures, list) or not isinstance(history, list):
        raise VerifierRegistryError("Approver Root signatures and history must be arrays")

    policy_id = trust_inputs.get("policy_id")
    scope = trust_inputs.get("scope")
    initial_keys = trust_inputs.get("initial_approver_keys")
    initial_threshold = _positive(
        trust_inputs.get("initial_root_threshold"), "initial_root_threshold"
    )
    initial_generation = _positive(
        trust_inputs.get("initial_generation"), "initial_generation"
    )
    minimum_threshold = _positive(
        trust_inputs.get("minimum_threshold", 1), "minimum_threshold"
    )
    if not isinstance(policy_id, str) or not policy_id:
        raise VerifierRegistryError("out-of-band transparency policy identity pin is required")
    if not isinstance(scope, str) or not scope:
        raise VerifierRegistryError("out-of-band Approver Root scope pin is required")
    if not isinstance(initial_keys, Mapping) or not initial_keys:
        raise VerifierRegistryError("out-of-band Approver Root genesis keys are required")
    if candidate.subject_id != policy_id or candidate.scope != scope:
        raise VerifierRegistryError("Approver Root candidate identity or scope does not match verifier pins")

    sequence = transition.get("sequence")
    if isinstance(sequence, bool) or not isinstance(sequence, int) or sequence < 1:
        raise VerifierRegistryError("signed Approver Root sequence must be an integer >= 1")
    if candidate.sequence != sequence:
        raise VerifierRegistryError("candidate sequence must equal signed Approver Root sequence")
    if transition.get("policy_id") != policy_id:
        raise VerifierRegistryError("signed Approver Root policy identity mismatch")

    prior_record = context.records.get(("approver_root", policy_id))
    if sequence == 1:
        if candidate.predecessor_sha256 is not None or history:
            raise VerifierRegistryError("genesis Approver Root candidate must not have a predecessor or history")
    else:
        if prior_record is None:
            raise VerifierRegistryError("accepted Approver Root predecessor is required")
        prior = prior_record.candidate
        if (prior.sequence != sequence - 1
                or candidate.predecessor_sha256 != prior.object_sha256
                or prior.subject_id != candidate.subject_id
                or prior.scope != candidate.scope
                or prior.verification_profile != candidate.verification_profile):
            raise VerifierRegistryError("Approver Root candidate does not bind the accepted predecessor")
        expected_history = _accepted_history(prior, prior_record.accepted_at)
        if canonical_json(history) != canonical_json(expected_history):
            raise VerifierRegistryError("Approver Root history does not extend the accepted predecessor evidence")

    if len(history) != sequence - 1:
        raise VerifierRegistryError("Approver Root history length does not match signed sequence")

    records: list[tuple[bytes, bytes]] = []
    accepted_times: list[str] = []
    for index, item in enumerate(history, start=1):
        if not isinstance(item, Mapping) or set(item) != _HISTORY_FIELDS:
            raise VerifierRegistryError(f"Approver Root history record {index} has invalid schema")
        if not isinstance(item["transition"], Mapping) or not isinstance(item["signatures"], list):
            raise VerifierRegistryError(f"Approver Root history record {index} is malformed")
        if not isinstance(item["accepted_at"], str):
            raise VerifierRegistryError(f"Approver Root history record {index} lacks accepted_at")
        records.append((canonical_json(dict(item["transition"])), canonical_json(item["signatures"])))
        accepted_times.append(item["accepted_at"])

    records.append((candidate.canonical_object, canonical_json(signatures)))
    accepted_times.append(verification_time)

    new_approvers = transition.get("new_approvers")
    if not isinstance(new_approvers, list):
        raise VerifierRegistryError("signed Approver Root new_approvers must be an array")
    try:
        current_keys = {
            item["approver_id"]: bytes.fromhex(item["public_key"])
            for item in new_approvers
        }
        expected_root_sha256 = approver_root_digest(current_keys)
        verify_approver_root_chain(
            records,
            expected_policy_id=policy_id,
            initial_approver_keys=initial_keys,
            initial_root_threshold=initial_threshold,
            initial_generation=initial_generation,
            expected_generation=initial_generation + sequence,
            expected_root_sha256=expected_root_sha256,
            verification_time=verification_time,
            minimum_threshold=minimum_threshold,
            transition_verification_times=accepted_times,
        )
    except (TrustChainError, KeyError, TypeError, ValueError) as exc:
        raise VerifierRegistryError(f"Approver Root rotation chain failed verification: {exc}") from exc

    return VerifiedDomainState(
        domain=candidate.domain,
        subject_id=candidate.subject_id,
        sequence=candidate.sequence,
        scope=candidate.scope,
        object_sha256=candidate.object_sha256,
        evidence_sha256=candidate.evidence_sha256,
        verification_profile=candidate.verification_profile,
    )


__all__ = [
    "APPROVER_ROOT_EVIDENCE_PROTOCOL",
    "APPROVER_ROOT_PROFILE",
    "verify_approver_root_candidate",
]
