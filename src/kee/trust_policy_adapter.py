"""Transaction-bound trust-policy verifier using the accepted Approver Root chain."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from kee.anchor_protocol import AnchorProtocolError, canonical_json, strict_json_loads
from kee.approver_root_rotation import approver_root_digest
from kee.transparency_trust_policy import (
    TRUST_POLICY_PROTOCOL,
    TransparencyTrustPolicyError,
    VerifiedTransparencyTrustPolicy,
    trust_policy_digest,
    verify_transparency_trust_policy,
)
from kee.trust_chain import TrustChainError, verify_approver_root_chain
from kee.unified_verifier_state import VerifierStateCandidate, VerifierValidationContext
from kee.verifier_registry import VerifiedDomainState, VerifierRegistryError

TRUST_POLICY_EVIDENCE_PROTOCOL = "kee.trust.policy.evidence.v1"
TRUST_POLICY_PROFILE = "trust-policy-approver-root-v1"
_EVIDENCE_FIELDS = frozenset({
    "protocol", "signatures", "history",
    "approver_root_generation", "approver_root_sha256",
})
_POLICY_HISTORY_FIELDS = frozenset({
    "policy", "signatures", "accepted_at",
    "approver_root_generation", "approver_root_sha256",
})
_ROOT_EVIDENCE_FIELDS = frozenset({"protocol", "signatures", "history"})
_ROOT_HISTORY_FIELDS = frozenset({"transition", "signatures", "accepted_at"})


def _parse(raw: bytes, label: str) -> Any:
    try:
        value = strict_json_loads(raw)
        if canonical_json(value) != raw:
            raise ValueError("non-canonical JSON")
        return value
    except (AnchorProtocolError, TypeError, ValueError) as exc:
        raise VerifierRegistryError(f"{label} must be strict canonical JSON") from exc


def _positive(value: object, label: str, *, allow_zero: bool = False) -> int:
    minimum = 0 if allow_zero else 1
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        raise VerifierRegistryError(f"{label} must be an integer >= {minimum}")
    return value


def _digest(value: object, label: str) -> str:
    if (not isinstance(value, str) or len(value) != 64
            or any(char not in "0123456789abcdef" for char in value)):
        raise VerifierRegistryError(f"{label} must be lowercase SHA-256 hex")
    return value


def _root_snapshots(root_record, trust_inputs: Mapping[str, object]) -> dict[int, object]:
    """Rebuild each accepted approver-root generation from external genesis pins."""
    candidate = root_record.candidate
    transition = _parse(candidate.canonical_object, "accepted Approver Root transition")
    evidence = _parse(candidate.canonical_evidence, "accepted Approver Root evidence")
    if (not isinstance(transition, Mapping) or not isinstance(evidence, Mapping)
            or set(evidence) != _ROOT_EVIDENCE_FIELDS
            or not isinstance(evidence.get("history"), list)
            or not isinstance(evidence.get("signatures"), list)):
        raise VerifierRegistryError("accepted Approver Root record has invalid evidence")
    history = evidence["history"]
    records = []
    times = []
    snapshots = {}
    initial_keys = trust_inputs.get("initial_approver_keys")
    initial_threshold = _positive(trust_inputs.get("initial_root_threshold"), "initial_root_threshold")
    initial_generation = _positive(trust_inputs.get("initial_generation"), "initial_generation")
    policy_id = trust_inputs.get("policy_id")
    minimum_threshold = _positive(trust_inputs.get("minimum_threshold", 1), "minimum_threshold")
    if not isinstance(initial_keys, Mapping) or not initial_keys:
        raise VerifierRegistryError("out-of-band Approver Root genesis keys are required")
    if not isinstance(policy_id, str) or candidate.subject_id != policy_id:
        raise VerifierRegistryError("accepted Approver Root policy identity mismatch")

    entries = list(history) + [{
        "transition": transition,
        "signatures": evidence["signatures"],
        "accepted_at": root_record.accepted_at,
    }]
    for index, item in enumerate(entries, start=1):
        if not isinstance(item, Mapping) or set(item) != _ROOT_HISTORY_FIELDS:
            raise VerifierRegistryError("accepted Approver Root history item has invalid schema")
        if not isinstance(item["transition"], Mapping) or not isinstance(item["signatures"], list):
            raise VerifierRegistryError("accepted Approver Root history item is malformed")
        if not isinstance(item["accepted_at"], str):
            raise VerifierRegistryError("accepted Approver Root history timestamp is missing")
        records.append((canonical_json(dict(item["transition"])), canonical_json(item["signatures"])))
        times.append(item["accepted_at"])
        new_approvers = item["transition"].get("new_approvers")
        if not isinstance(new_approvers, list):
            raise VerifierRegistryError("Approver Root transition lacks new_approvers")
        try:
            keys = {
                record["approver_id"]: bytes.fromhex(record["public_key"])
                for record in new_approvers
            }
            verified = verify_approver_root_chain(
                records,
                expected_policy_id=policy_id,
                initial_approver_keys=initial_keys,
                initial_root_threshold=initial_threshold,
                initial_generation=initial_generation,
                expected_generation=initial_generation + index,
                expected_root_sha256=approver_root_digest(keys),
                verification_time=item["accepted_at"],
                minimum_threshold=minimum_threshold,
                transition_verification_times=times,
            )
        except (TrustChainError, KeyError, TypeError, ValueError) as exc:
            raise VerifierRegistryError(f"accepted Approver Root history failed verification: {exc}") from exc
        snapshots[verified.generation] = verified
    if candidate.sequence != len(entries):
        raise VerifierRegistryError("accepted Approver Root sequence does not match reconstructed history")
    return snapshots


def _expected_policy_history(prior_record) -> list[dict[str, object]]:
    prior_candidate = prior_record.candidate
    prior_policy = _parse(prior_candidate.canonical_object, "accepted trust policy")
    prior_evidence = _parse(prior_candidate.canonical_evidence, "accepted trust policy evidence")
    if (not isinstance(prior_policy, Mapping) or not isinstance(prior_evidence, Mapping)
            or set(prior_evidence) != _EVIDENCE_FIELDS
            or prior_evidence.get("protocol") != TRUST_POLICY_EVIDENCE_PROTOCOL
            or not isinstance(prior_evidence.get("signatures"), list)
            or not isinstance(prior_evidence.get("history"), list)):
        raise VerifierRegistryError("accepted trust policy record has invalid evidence")
    history = list(prior_evidence["history"])
    history.append({
        "policy": dict(prior_policy),
        "signatures": list(prior_evidence["signatures"]),
        "accepted_at": prior_record.accepted_at,
        "approver_root_generation": prior_evidence["approver_root_generation"],
        "approver_root_sha256": prior_evidence["approver_root_sha256"],
    })
    return history


@dataclass(frozen=True, slots=True)
class VerifiedTrustPolicyContext:
    """Authenticated policy context bound to the exact accepted-state candidate."""

    state: VerifiedDomainState
    verified_policy: VerifiedTransparencyTrustPolicy


def verify_trust_policy_candidate_context(
    candidate: VerifierStateCandidate,
    context: VerifierValidationContext,
    trust_inputs: Mapping[str, object],
    verification_time: str,
) -> VerifiedTrustPolicyContext:
    """Verify policy and return its immutable, policy-derived log-key registry."""
    if candidate.domain != "trust_policy":
        raise VerifierRegistryError("trust-policy verifier received another state domain")
    if candidate.verification_profile != TRUST_POLICY_PROFILE:
        raise VerifierRegistryError("unsupported trust-policy verification profile")

    policy = _parse(candidate.canonical_object, "trust policy")
    evidence = _parse(candidate.canonical_evidence, "trust policy evidence")
    if not isinstance(policy, Mapping):
        raise VerifierRegistryError("trust policy must be an object")
    if (not isinstance(evidence, Mapping) or set(evidence) != _EVIDENCE_FIELDS
            or evidence.get("protocol") != TRUST_POLICY_EVIDENCE_PROTOCOL):
        raise VerifierRegistryError("trust-policy evidence has an invalid exact schema")
    signatures, history = evidence.get("signatures"), evidence.get("history")
    if not isinstance(signatures, list) or not isinstance(history, list):
        raise VerifierRegistryError("trust-policy signatures and history must be arrays")

    policy_id = trust_inputs.get("policy_id")
    scope = trust_inputs.get("scope")
    minimum_threshold = _positive(
        trust_inputs.get("minimum_policy_approver_threshold", 1),
        "minimum_policy_approver_threshold",
    )
    root_inputs = trust_inputs.get("approver_root")
    if not isinstance(root_inputs, Mapping):
        raise VerifierRegistryError("out-of-band Approver Root verifier inputs are required")
    if not isinstance(policy_id, str) or not policy_id:
        raise VerifierRegistryError("out-of-band policy_id is required")
    if not isinstance(scope, str) or not scope:
        raise VerifierRegistryError("out-of-band trust-policy scope is required")
    if candidate.subject_id != policy_id or candidate.scope != scope:
        raise VerifierRegistryError("trust-policy candidate identity or scope mismatch")
    if policy.get("protocol") != TRUST_POLICY_PROTOCOL or policy.get("policy_id") != policy_id:
        raise VerifierRegistryError("signed trust-policy identity or protocol mismatch")
    if candidate.sequence != policy.get("sequence"):
        raise VerifierRegistryError("candidate sequence must equal signed trust-policy sequence")

    root_record = context.records.get(("approver_root", policy_id))
    if root_record is None:
        raise VerifierRegistryError("accepted Approver Root state is required")
    root_candidate = root_record.candidate
    if root_candidate.scope != scope:
        raise VerifierRegistryError("accepted Approver Root scope mismatch")
    snapshots = _root_snapshots(root_record, root_inputs)

    prior_record = context.records.get(("trust_policy", policy_id))
    sequence = candidate.sequence
    if sequence == 1:
        if candidate.predecessor_sha256 is not None or history:
            raise VerifierRegistryError("genesis trust policy must not have predecessor or history")
    else:
        if prior_record is None:
            raise VerifierRegistryError("accepted trust-policy predecessor is required")
        prior = prior_record.candidate
        if (prior.sequence != sequence - 1
                or candidate.predecessor_sha256 != prior.object_sha256
                or prior.subject_id != candidate.subject_id
                or prior.scope != candidate.scope
                or prior.verification_profile != candidate.verification_profile):
            raise VerifierRegistryError("trust-policy candidate does not bind accepted predecessor")
        if canonical_json(history) != canonical_json(_expected_policy_history(prior_record)):
            raise VerifierRegistryError("trust-policy history does not extend accepted predecessor")
    if len(history) != sequence - 1:
        raise VerifierRegistryError("trust-policy history length does not match signed sequence")

    previous_sequence = 0
    previous_digest = None
    for index, item in enumerate(history, start=1):
        if not isinstance(item, Mapping) or set(item) != _POLICY_HISTORY_FIELDS:
            raise VerifierRegistryError(f"trust-policy history item {index} has invalid schema")
        historical_policy = item["policy"]
        historical_signatures = item["signatures"]
        accepted_at = item["accepted_at"]
        root_generation = _positive(item["approver_root_generation"], "historical approver_root_generation")
        root_sha256 = _digest(item["approver_root_sha256"], "historical approver_root_sha256")
        root_snapshot = snapshots.get(root_generation)
        if root_snapshot is None or root_snapshot.root_sha256 != root_sha256:
            raise VerifierRegistryError("historical trust policy references an unknown Approver Root generation")
        try:
            verified = verify_transparency_trust_policy(
                historical_policy, historical_signatures,
                expected_policy_id=policy_id,
                pinned_approver_keys=dict(root_snapshot.approver_keys),
                required_approver_threshold=max(root_snapshot.root_threshold, minimum_threshold),
                previous_sequence=previous_sequence,
                previous_policy_sha256=previous_digest,
                verification_time=accepted_at,
            )
        except (TransparencyTrustPolicyError, TypeError) as exc:
            raise VerifierRegistryError(f"historical trust policy {index} failed verification: {exc}") from exc
        previous_sequence = verified.sequence
        previous_digest = verified.policy_sha256

    current_generation = _positive(evidence.get("approver_root_generation"), "approver_root_generation")
    current_root_sha256 = _digest(evidence.get("approver_root_sha256"), "approver_root_sha256")
    current_root = snapshots.get(current_generation)
    if current_root is None or current_root.generation != root_candidate.sequence + _positive(
        root_inputs.get("initial_generation"), "initial_generation"
    ):
        raise VerifierRegistryError("current trust policy references an unknown Approver Root generation")
    if (current_root.root_sha256 != current_root_sha256
            or current_generation != snapshots[max(snapshots)].generation
            or current_root.root_sha256 != snapshots[max(snapshots)].root_sha256):
        raise VerifierRegistryError("trust policy is not bound to the current accepted Approver Root")
    try:
        verified_policy = verify_transparency_trust_policy(
            policy, signatures,
            expected_policy_id=policy_id,
            pinned_approver_keys=dict(current_root.approver_keys),
            required_approver_threshold=max(current_root.root_threshold, minimum_threshold),
            previous_sequence=previous_sequence,
            previous_policy_sha256=previous_digest,
            verification_time=verification_time,
        )
    except TransparencyTrustPolicyError as exc:
        raise VerifierRegistryError(f"trust policy failed verification: {exc}") from exc

    state = VerifiedDomainState(
        domain=candidate.domain,
        subject_id=candidate.subject_id,
        sequence=candidate.sequence,
        scope=candidate.scope,
        object_sha256=candidate.object_sha256,
        evidence_sha256=candidate.evidence_sha256,
        verification_profile=candidate.verification_profile,
    )
    return VerifiedTrustPolicyContext(state=state, verified_policy=verified_policy)



def verify_accepted_trust_policy_context(
    accepted_record: object,
    context: VerifierValidationContext,
    trust_inputs: Mapping[str, object],
    verification_time: str,
) -> VerifiedTrustPolicyContext:
    """Re-verify an exact accepted policy snapshot for downstream domain adapters.

    Unlike candidate verification, this path validates a record already present
    in the transaction's accepted-record snapshot. Its embedded signed history
    is checked end-to-end against the accepted Approver Root chain.
    """
    candidate = getattr(accepted_record, "candidate", None)
    accepted_at = getattr(accepted_record, "accepted_at", None)
    if not isinstance(candidate, VerifierStateCandidate):
        raise VerifierRegistryError("accepted trust-policy record is malformed")
    key = ("trust_policy", candidate.subject_id)
    if context.records.get(key) != accepted_record:
        raise VerifierRegistryError("trust-policy snapshot is not the exact accepted transaction record")
    if candidate.domain != "trust_policy" or candidate.verification_profile != TRUST_POLICY_PROFILE:
        raise VerifierRegistryError("accepted record is not a supported trust-policy candidate")

    policy = _parse(candidate.canonical_object, "accepted trust policy")
    evidence = _parse(candidate.canonical_evidence, "accepted trust-policy evidence")
    if not isinstance(policy, Mapping):
        raise VerifierRegistryError("accepted trust policy must be an object")
    if (not isinstance(evidence, Mapping) or set(evidence) != _EVIDENCE_FIELDS
            or evidence.get("protocol") != TRUST_POLICY_EVIDENCE_PROTOCOL):
        raise VerifierRegistryError("accepted trust-policy evidence has an invalid exact schema")
    signatures, history = evidence.get("signatures"), evidence.get("history")
    if not isinstance(signatures, list) or not isinstance(history, list):
        raise VerifierRegistryError("accepted trust-policy signatures and history must be arrays")

    policy_id = trust_inputs.get("policy_id")
    scope = trust_inputs.get("scope")
    minimum_threshold = _positive(
        trust_inputs.get("minimum_policy_approver_threshold", 1),
        "minimum_policy_approver_threshold",
    )
    root_inputs = trust_inputs.get("approver_root")
    if not isinstance(root_inputs, Mapping):
        raise VerifierRegistryError("out-of-band Approver Root verifier inputs are required")
    if not isinstance(policy_id, str) or not policy_id:
        raise VerifierRegistryError("out-of-band policy_id is required")
    if not isinstance(scope, str) or not scope:
        raise VerifierRegistryError("out-of-band trust-policy scope is required")
    if (candidate.subject_id != policy_id or candidate.scope != scope
            or policy.get("policy_id") != policy_id
            or policy.get("protocol") != TRUST_POLICY_PROTOCOL
            or policy.get("sequence") != candidate.sequence):
        raise VerifierRegistryError("accepted trust-policy identity, scope or sequence mismatch")
    if not isinstance(accepted_at, str):
        raise VerifierRegistryError("accepted trust-policy record lacks accepted_at")

    root_record = context.records.get(("approver_root", policy_id))
    if root_record is None:
        raise VerifierRegistryError("accepted Approver Root state is required")
    root_candidate = root_record.candidate
    if root_candidate.scope != scope:
        raise VerifierRegistryError("accepted Approver Root scope mismatch")
    snapshots = _root_snapshots(root_record, root_inputs)
    if len(history) != candidate.sequence - 1:
        raise VerifierRegistryError("accepted trust-policy history length does not match sequence")

    previous_sequence = 0
    previous_digest = None
    for index, item in enumerate(history, start=1):
        if not isinstance(item, Mapping) or set(item) != _POLICY_HISTORY_FIELDS:
            raise VerifierRegistryError(f"accepted trust-policy history item {index} has invalid schema")
        root_generation = _positive(
            item["approver_root_generation"], "historical approver_root_generation"
        )
        root_sha256 = _digest(item["approver_root_sha256"], "historical approver_root_sha256")
        root_snapshot = snapshots.get(root_generation)
        if root_snapshot is None or root_snapshot.root_sha256 != root_sha256:
            raise VerifierRegistryError("historical trust policy references an unknown Approver Root generation")
        try:
            verified = verify_transparency_trust_policy(
                item["policy"], item["signatures"],
                expected_policy_id=policy_id,
                pinned_approver_keys=dict(root_snapshot.approver_keys),
                required_approver_threshold=max(root_snapshot.root_threshold, minimum_threshold),
                previous_sequence=previous_sequence,
                previous_policy_sha256=previous_digest,
                verification_time=item["accepted_at"],
            )
        except (TransparencyTrustPolicyError, TypeError) as exc:
            raise VerifierRegistryError(
                f"accepted historical trust policy {index} failed verification: {exc}"
            ) from exc
        previous_sequence = verified.sequence
        previous_digest = verified.policy_sha256

    current_generation = _positive(
        evidence.get("approver_root_generation"), "approver_root_generation"
    )
    current_root_sha256 = _digest(
        evidence.get("approver_root_sha256"), "approver_root_sha256"
    )
    current_root = snapshots.get(current_generation)
    expected_generation = root_candidate.sequence + _positive(
        root_inputs.get("initial_generation"), "initial_generation"
    )
    if (current_root is None
            or current_generation != expected_generation
            or current_generation != snapshots[max(snapshots)].generation
            or current_root.root_sha256 != current_root_sha256):
        raise VerifierRegistryError("accepted trust policy is not bound to the current accepted Approver Root")

    try:
        verified_policy = verify_transparency_trust_policy(
            policy, signatures,
            expected_policy_id=policy_id,
            pinned_approver_keys=dict(current_root.approver_keys),
            required_approver_threshold=max(current_root.root_threshold, minimum_threshold),
            previous_sequence=previous_sequence,
            previous_policy_sha256=previous_digest,
            verification_time=verification_time,
        )
    except TransparencyTrustPolicyError as exc:
        raise VerifierRegistryError(f"accepted trust policy failed verification: {exc}") from exc

    state = VerifiedDomainState(
        domain=candidate.domain,
        subject_id=candidate.subject_id,
        sequence=candidate.sequence,
        scope=candidate.scope,
        object_sha256=candidate.object_sha256,
        evidence_sha256=candidate.evidence_sha256,
        verification_profile=candidate.verification_profile,
    )
    return VerifiedTrustPolicyContext(state=state, verified_policy=verified_policy)


def verify_trust_policy_candidate(
    candidate: VerifierStateCandidate,
    context: VerifierValidationContext,
    trust_inputs: Mapping[str, object],
    verification_time: str,
) -> VerifiedDomainState:
    """Compatibility callback returning only the verified domain-state binding."""
    return verify_trust_policy_candidate_context(
        candidate, context, trust_inputs, verification_time
    ).state


__all__ = [
    "TRUST_POLICY_EVIDENCE_PROTOCOL",
    "TRUST_POLICY_PROFILE",
    "VerifiedTrustPolicyContext",
    "verify_trust_policy_candidate",
    "verify_trust_policy_candidate_context",
    "verify_accepted_trust_policy_context",
]
