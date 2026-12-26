"""Transaction-bound Root-of-Roots domain verifier adapter.

The adapter reuses existing rotation-chain primitives. It performs no
persistence; UnifiedVerifierStateStore owns sequencing and atomic commits.
"""
from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from kee.anchor_protocol import AnchorProtocolError, canonical_json, strict_json_loads
from kee.root_of_roots_rotation import (
    ROOT_OF_ROOTS_ROTATION_PROTOCOL,
    RootOfRootsRotationError,
    root_of_roots_keyset_digest,
    root_of_roots_transition_digest,
    verify_root_of_roots_chain,
    verify_root_of_roots_transition,
)
from kee.unified_verifier_state import VerifierStateCandidate, VerifierValidationContext
from kee.verifier_registry import VerifiedDomainState, VerifierRegistryError

ROOT_OF_ROOTS_EVIDENCE_PROTOCOL = "kee.trust.root_of_roots.evidence.v1"
ROOT_OF_ROOTS_PROFILE = "root-of-roots-v1"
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


def _required_int(value: object, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise VerifierRegistryError(f"{label} must be an integer >= 1")
    return value


def verify_root_of_roots_candidate(
    candidate: VerifierStateCandidate,
    context: VerifierValidationContext,
    trust_inputs: Mapping[str, object],
    verification_time: str,
) -> VerifiedDomainState:
    """Verify a dual-threshold root rotation against pinned genesis and history.

    canonical_object is the exact rotation transition. canonical_evidence is
    an exact envelope containing this transition's signatures and the complete
    prior signed transition chain. The prior chain's tail must equal the
    transaction-bound accepted predecessor record.
    """
    if candidate.domain != "root_of_roots":
        raise VerifierRegistryError("Root-of-Roots verifier received another domain")
    if candidate.verification_profile != ROOT_OF_ROOTS_PROFILE:
        raise VerifierRegistryError("unsupported Root-of-Roots verification profile")

    root_id = trust_inputs.get("root_id")
    scope = trust_inputs.get("scope", "global")
    initial_keys = trust_inputs.get("initial_signer_keys")
    initial_threshold = _required_int(
        trust_inputs.get("initial_root_threshold"), "initial_root_threshold"
    )
    initial_generation = _required_int(
        trust_inputs.get("initial_generation"), "initial_generation"
    )
    minimum_threshold = _required_int(
        trust_inputs.get("minimum_threshold", 1), "minimum_threshold"
    )
    if not isinstance(root_id, str) or not root_id:
        raise VerifierRegistryError("out-of-band root_id pin is required")
    if candidate.subject_id != root_id:
        raise VerifierRegistryError("candidate subject does not match pinned root_id")
    if candidate.scope != scope:
        raise VerifierRegistryError("Root-of-Roots candidate scope mismatch")
    if not isinstance(initial_keys, Mapping) or not initial_keys:
        raise VerifierRegistryError("out-of-band genesis signer keys are required")

    transition = _parse_canonical(candidate.canonical_object, "Root-of-Roots transition")
    evidence = _parse_canonical(candidate.canonical_evidence, "Root-of-Roots evidence")
    if not isinstance(transition, Mapping):
        raise VerifierRegistryError("Root-of-Roots transition must be an object")
    if not isinstance(evidence, Mapping) or set(evidence) != _EVIDENCE_FIELDS:
        raise VerifierRegistryError("Root-of-Roots evidence has an invalid exact schema")
    if evidence.get("protocol") != ROOT_OF_ROOTS_EVIDENCE_PROTOCOL:
        raise VerifierRegistryError("unsupported Root-of-Roots evidence protocol")
    signatures = evidence.get("signatures")
    history = evidence.get("history")
    if not isinstance(signatures, list) or not isinstance(history, list):
        raise VerifierRegistryError("Root-of-Roots signatures and history must be arrays")
    if transition.get("protocol") != ROOT_OF_ROOTS_ROTATION_PROTOCOL:
        raise VerifierRegistryError("unsupported Root-of-Roots transition protocol")
    if transition.get("root_id") != root_id or transition.get("sequence") != candidate.sequence:
        raise VerifierRegistryError("candidate identity or sequence does not match transition")
    if len(history) != candidate.sequence - 1:
        raise VerifierRegistryError("embedded signed history length does not match candidate sequence")

    predecessor = context.records.get(("root_of_roots", root_id))
    if candidate.sequence == 1:
        if predecessor is not None or candidate.predecessor_sha256 is not None:
            raise VerifierRegistryError("genesis candidate must not have an accepted predecessor")
    else:
        if predecessor is None:
            raise VerifierRegistryError("accepted predecessor record is required")
        prior = predecessor.candidate
        if (prior.sequence != candidate.sequence - 1
                or candidate.predecessor_sha256 != prior.object_sha256
                or prior.domain != candidate.domain
                or prior.subject_id != candidate.subject_id
                or prior.scope != candidate.scope
                or prior.verification_profile != candidate.verification_profile):
            raise VerifierRegistryError("candidate does not bind the transaction predecessor")
        tail = history[-1]
        if not isinstance(tail, Mapping) or set(tail) != _HISTORY_FIELDS:
            raise VerifierRegistryError("last Root-of-Roots history record has invalid schema")
        if (canonical_json(tail["transition"]) != prior.canonical_object
                or tail["accepted_at"] != predecessor.accepted_at
                or canonical_json({
                    "protocol": ROOT_OF_ROOTS_EVIDENCE_PROTOCOL,
                    "signatures": tail["signatures"],
                    "history": history[:-1],
                }) != prior.canonical_evidence):
            raise VerifierRegistryError("embedded history tail differs from accepted predecessor")

    try:
        pinned_digest = root_of_roots_keyset_digest(initial_keys)
        if len(history) == 0:
            current_keys = dict(initial_keys)
            current_threshold = initial_threshold
            current_generation = initial_generation
            current_digest = pinned_digest
            if initial_threshold < minimum_threshold:
                raise RootOfRootsRotationError("pinned genesis threshold is below verifier minimum")
        else:
            normalized_history = []
            for index, record in enumerate(history, start=1):
                if not isinstance(record, Mapping) or set(record) != _HISTORY_FIELDS:
                    raise VerifierRegistryError(f"history record {index} has invalid exact schema")
                if (not isinstance(record["transition"], Mapping)
                        or not isinstance(record["signatures"], list)
                        or not isinstance(record["accepted_at"], str)):
                    raise VerifierRegistryError(f"history record {index} is malformed")
                normalized_history.append((record["transition"], record["signatures"]))
            last_transition = history[-1]["transition"]
            current_keys = {
                item["root_signer_id"]: bytes.fromhex(item["public_key"])
                for item in last_transition["new_signers"]
            }
            current_threshold = last_transition["new_root_threshold"]
            current_generation = initial_generation + len(history)
            current_digest = root_of_roots_keyset_digest(current_keys)
            reconstructed = verify_root_of_roots_chain(
                normalized_history,
                root_id=root_id,
                initial_signer_keys=initial_keys,
                initial_root_threshold=initial_threshold,
                initial_generation=initial_generation,
                expected_generation=current_generation,
                expected_root_sha256=current_digest,
                verification_time=verification_time,
                minimum_threshold=minimum_threshold,
                transition_verification_times=tuple(
                    record["accepted_at"] for record in history
                ),
            )
            current_keys = dict(reconstructed.signer_keys)
            current_threshold = reconstructed.root_threshold
            current_generation = reconstructed.generation
            current_digest = reconstructed.root_sha256

        verified = verify_root_of_roots_transition(
            transition,
            signatures,
            expected_root_id=root_id,
            current_signer_keys=current_keys,
            current_root_threshold=current_threshold,
            previous_sequence=len(history),
            previous_transition_sha256=(
                None if not history else
                root_of_roots_transition_digest(history[-1]["transition"])
            ),
            verification_time=verification_time,
            minimum_threshold=minimum_threshold,
        )
        if verified.sequence != candidate.sequence:
            raise RootOfRootsRotationError("verified transition sequence mismatch")
        if current_generation != initial_generation + len(history):
            raise RootOfRootsRotationError("reconstructed root generation mismatch")
        if current_digest != root_of_roots_keyset_digest(current_keys):
            raise RootOfRootsRotationError("reconstructed root digest mismatch")
    except (RootOfRootsRotationError, KeyError, TypeError, ValueError) as exc:
        raise VerifierRegistryError(f"Root-of-Roots cryptographic verification failed: {exc}") from exc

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
    "ROOT_OF_ROOTS_EVIDENCE_PROTOCOL",
    "ROOT_OF_ROOTS_PROFILE",
    "verify_root_of_roots_candidate",
]
