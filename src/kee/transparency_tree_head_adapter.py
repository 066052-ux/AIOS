"""Transaction-bound Transparency Tree Head verifier adapter.

The adapter verifies signed publication receipts against a Trust Policy-derived
log-key registry and binds each accepted tree head to the previous unified
verifier-state record. SQLite high-water persistence remains in the unified
state store; this module performs no independent persistence.
"""
from __future__ import annotations

from collections.abc import Mapping, Sequence
from hashlib import sha256
from typing import Any

from kee.anchor_protocol import AnchorProtocolError, canonical_json, strict_json_loads
from kee.transparency_log import (
    TransparencyLogError,
    verify_consistency_proof,
    verify_publication_receipt,
)
from kee.trust_policy_adapter import (
    verify_accepted_trust_policy_context,
    verify_trust_policy_candidate_context,
)
from kee.unified_verifier_state import (
    VerifierStateCandidate,
    VerifierValidationContext,
)
from kee.verifier_registry import VerifiedDomainState, VerifierRegistryError

TREE_HEAD_PROTOCOL = "kee.verifier.transparency.tree_head.v1"
TREE_HEAD_EVIDENCE_PROTOCOL = "kee.verifier.transparency.tree_head.evidence.v1"
TREE_HEAD_PROFILE = "transparency-tree-head-v1"
_RECEIPT_DIGEST_DOMAIN = b"KEE:VERIFIER:TRANSPARENCY:TREE_HEAD:RECEIPT:V1\\0"
_TREE_HEAD_FIELDS = frozenset({
    "protocol", "log_id", "sequence", "previous_tree_head_sha256",
    "tree_size", "tree_root_sha256", "log_key_id", "manifest_epoch",
    "manifest_sha256", "receipt_sha256", "policy_id", "policy_sha256", "scope",
})
_EVIDENCE_FIELDS = frozenset({"protocol", "receipt", "consistency_proof"})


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


def tree_head_receipt_digest(receipt: Mapping[str, object]) -> str:
    """Digest the complete canonical receipt, including its signature."""
    if not isinstance(receipt, Mapping):
        raise VerifierRegistryError("publication receipt must be an object")
    try:
        return sha256(
            _RECEIPT_DIGEST_DOMAIN + canonical_json(dict(receipt))
        ).hexdigest()
    except (AnchorProtocolError, TypeError, ValueError) as exc:
        raise VerifierRegistryError("publication receipt cannot be canonically encoded") from exc


def _verified_policy_context(
    candidate: VerifierStateCandidate,
    context: VerifierValidationContext,
    policy_id: str,
    policy_trust_inputs: Mapping[str, object],
    verification_time: str,
):
    batch_matches = [
        item for item in context.batch
        if item.domain == "trust_policy" and item.subject_id == policy_id
    ]
    if len(batch_matches) > 1:
        raise VerifierRegistryError("multiple Trust Policy candidates for one policy identity")
    if batch_matches:
        policy_candidate = batch_matches[0]
        if policy_candidate.scope != candidate.scope:
            raise VerifierRegistryError("same-batch Trust Policy scope mismatch")
        return verify_trust_policy_candidate_context(
            policy_candidate, context, policy_trust_inputs, verification_time
        )

    accepted = context.records.get(("trust_policy", policy_id))
    if accepted is None:
        raise VerifierRegistryError("accepted Trust Policy state is required")
    if accepted.candidate.scope != candidate.scope:
        raise VerifierRegistryError("accepted Trust Policy scope mismatch")
    return verify_accepted_trust_policy_context(
        accepted, context, policy_trust_inputs, verification_time
    )


def verify_transparency_tree_head_candidate(
    candidate: VerifierStateCandidate,
    context: VerifierValidationContext,
    trust_inputs: Mapping[str, object],
    verification_time: str,
) -> VerifiedDomainState:
    """Verify a receipt and its tree-head transition inside the unified transaction."""
    if candidate.domain != "transparency_tree_head":
        raise VerifierRegistryError("tree-head verifier received another state domain")
    if candidate.verification_profile != TREE_HEAD_PROFILE:
        raise VerifierRegistryError("unsupported transparency tree-head verification profile")

    item = _parse(candidate.canonical_object, "transparency tree-head object")
    evidence = _parse(candidate.canonical_evidence, "transparency tree-head evidence")
    if not isinstance(item, Mapping) or set(item) != _TREE_HEAD_FIELDS:
        raise VerifierRegistryError("transparency tree-head object has an invalid exact schema")
    if (not isinstance(evidence, Mapping) or set(evidence) != _EVIDENCE_FIELDS
            or evidence.get("protocol") != TREE_HEAD_EVIDENCE_PROTOCOL):
        raise VerifierRegistryError("transparency tree-head evidence has an invalid exact schema")

    if item.get("protocol") != TREE_HEAD_PROTOCOL:
        raise VerifierRegistryError("unsupported transparency tree-head protocol")
    log_id = _identifier(item.get("log_id"), "log_id")
    policy_id = _identifier(item.get("policy_id"), "policy_id")
    scope = _identifier(item.get("scope"), "scope")
    expected_log_id = trust_inputs.get("expected_log_id")
    if (not isinstance(expected_log_id, str) or not expected_log_id
            or log_id != expected_log_id or candidate.subject_id != expected_log_id
            or candidate.scope != scope):
        raise VerifierRegistryError("tree-head log identity or scope does not match verifier pins")

    sequence = _positive(item.get("sequence"), "sequence")
    tree_size = _positive(item.get("tree_size"), "tree_size")
    manifest_epoch = _positive(item.get("manifest_epoch"), "manifest_epoch")
    tree_root = _digest(item.get("tree_root_sha256"), "tree_root_sha256")
    manifest_sha256 = _digest(item.get("manifest_sha256"), "manifest_sha256")
    receipt_sha256 = _digest(item.get("receipt_sha256"), "receipt_sha256")
    policy_sha256 = _digest(item.get("policy_sha256"), "policy_sha256")
    log_key_id = _identifier(item.get("log_key_id"), "log_key_id")
    previous_digest = _digest(
        item.get("previous_tree_head_sha256"),
        "previous_tree_head_sha256",
        nullable=True,
    )
    if sequence != candidate.sequence or previous_digest != candidate.predecessor_sha256:
        raise VerifierRegistryError("candidate sequence or predecessor does not match tree-head object")

    policy_trust_inputs = trust_inputs.get("policy_trust_inputs")
    if not isinstance(policy_trust_inputs, Mapping):
        raise VerifierRegistryError("out-of-band Trust Policy verifier inputs are required")
    if (policy_trust_inputs.get("policy_id") != policy_id
            or policy_trust_inputs.get("scope") != scope):
        raise VerifierRegistryError("tree-head policy identity or scope does not match verifier pins")
    verified_policy = _verified_policy_context(
        candidate, context, policy_id, policy_trust_inputs, verification_time
    )
    if verified_policy.verified_policy.policy_sha256 != policy_sha256:
        raise VerifierRegistryError("tree head is not bound to the verified Trust Policy digest")

    receipt = evidence.get("receipt")
    proof = evidence.get("consistency_proof")
    if not isinstance(receipt, Mapping):
        raise VerifierRegistryError("tree-head publication receipt must be an object")
    if not isinstance(proof, list):
        raise VerifierRegistryError("tree-head consistency_proof must be an array")
    if tree_head_receipt_digest(receipt) != receipt_sha256:
        raise VerifierRegistryError("tree-head publication receipt digest mismatch")

    try:
        verified_receipt = verify_publication_receipt(
            receipt,
            expected_log_id=log_id,
            expected_manifest_sha256=manifest_sha256,
            expected_epoch=manifest_epoch,
            trusted_key_registry=verified_policy.verified_policy.log_key_registry,
        )
    except TransparencyLogError as exc:
        raise VerifierRegistryError(f"publication receipt verification failed: {exc}") from exc

    if (verified_receipt.get("tree_size") != tree_size
            or verified_receipt.get("tree_root_sha256") != tree_root
            or verified_receipt.get("log_key_id") != log_key_id
            or verified_receipt.get("epoch") != manifest_epoch
            or verified_receipt.get("manifest_sha256") != manifest_sha256):
        raise VerifierRegistryError("tree-head object does not exactly bind the verified publication receipt")

    previous_record = context.records.get(("transparency_tree_head", log_id))
    if sequence == 1:
        if previous_record is not None or previous_digest is not None:
            raise VerifierRegistryError("genesis tree head must not have an accepted predecessor")
        if trust_inputs.get("bootstrap_authorized") is not True:
            raise VerifierRegistryError("genesis tree head requires out-of-band bootstrap authorization")
        if proof:
            raise VerifierRegistryError("genesis tree-head consistency proof must be empty")
    else:
        if previous_record is None:
            raise VerifierRegistryError("accepted transparency tree-head predecessor is required")
        prior = previous_record.candidate
        if (prior.sequence != sequence - 1
                or prior.object_sha256 != previous_digest
                or prior.subject_id != candidate.subject_id
                or prior.scope != candidate.scope
                or prior.verification_profile != candidate.verification_profile):
            raise VerifierRegistryError("tree-head candidate does not bind the accepted predecessor")
        prior_item = _parse(prior.canonical_object, "accepted previous tree-head object")
        if not isinstance(prior_item, Mapping) or set(prior_item) != _TREE_HEAD_FIELDS:
            raise VerifierRegistryError("accepted previous tree-head object has an invalid schema")
        prior_size = _positive(prior_item.get("tree_size"), "previous tree_size")
        prior_root = _digest(prior_item.get("tree_root_sha256"), "previous tree_root_sha256")
        prior_epoch = _positive(prior_item.get("manifest_epoch"), "previous manifest_epoch")
        if tree_size <= prior_size:
            raise VerifierRegistryError("transparency tree size must grow monotonically")
        if manifest_epoch < prior_epoch:
            raise VerifierRegistryError("transparency manifest epoch rollback detected")
        try:
            consistent = verify_consistency_proof(
                prior_size, tree_size, prior_root, tree_root, proof
            )
        except TransparencyLogError as exc:
            raise VerifierRegistryError(f"tree-head consistency proof verification failed: {exc}") from exc
        if not consistent:
            raise VerifierRegistryError("tree-head consistency proof is invalid")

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
    "TREE_HEAD_PROTOCOL",
    "TREE_HEAD_EVIDENCE_PROTOCOL",
    "TREE_HEAD_PROFILE",
    "tree_head_receipt_digest",
    "verify_transparency_tree_head_candidate",
]
