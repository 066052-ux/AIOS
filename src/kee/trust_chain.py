"""F7E-B root-anchored ITA and approver-root verification primitives.

This reference verifier authenticates the ITA key from an external
Root-of-Roots pin and can independently reconstruct the approver-root chain.
Trust-policy verification is bound to that reconstructed root; ARCA evidence
and persistent verifier state remain separate implementation stages.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from hashlib import sha256
from types import MappingProxyType
from typing import Mapping, Sequence

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from kee.anchor_protocol import canonical_json, strict_json_loads, AnchorProtocolError
from kee.approver_root_rotation import (
    ApproverRootRotationError,
    approver_root_digest,
    verify_approver_root_transition,
)
from kee.transparency_trust_policy import (
    TransparencyTrustPolicyError,
    VerifiedTransparencyTrustPolicy,
    trust_policy_digest,
    verify_transparency_trust_policy,
)
from kee.trust_authority_bundle import (
    VerifiedTrustStateBundle,
    parse_trust_state_bundle,
    verify_trust_state_bundle,
)

ITA_AUTHORIZATION_PROTOCOL = "kee.trust.ita.authority_authorization.v1"
ROOT_OF_ROOTS_DOMAIN = b"KEE:TRUST:ROOT_OF_ROOTS:V1\0"
ITA_AUTHORIZATION_DOMAIN = b"KEE:TRUST:ITA:AUTHORIZATION:V1\0"
ITA_AUTHORIZATION_SIGNATURE_DOMAIN = b"KEE:TRUST:ITA:AUTHORIZATION:SIGNATURE:V1\0"

LOG_KEY_REGISTRY_DOMAIN = b"KEE:TRUST:LOG_KEY_REGISTRY:V1\\0"

_AUTH_FIELDS = frozenset({
    "protocol", "ita_id", "authority_key_id", "public_key",
    "not_before", "not_after", "revoked_at", "scope_id",
    "root_generation", "root_sha256",
})
_SIGNATURE_FIELDS = frozenset({"root_signer_id", "signature"})


class TrustChainError(ValueError):
    """Malformed, unauthorized, stale, or conflicting trust-chain input."""


def _identifier(value: object, field: str) -> str:
    if (not isinstance(value, str) or not value.strip() or len(value) > 256
            or any(ord(char) < 32 or ord(char) == 127 for char in value)):
        raise TrustChainError(f"{field} must be a valid identifier")
    try:
        value.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        raise TrustChainError(f"{field} contains invalid Unicode") from exc
    return value


def _timestamp(value: object, field: str) -> datetime:
    if not isinstance(value, str) or not value.endswith("Z"):
        raise TrustChainError(f"{field} must be an ISO-8601 UTC timestamp ending in Z")
    try:
        parsed = datetime.fromisoformat(value[:-1] + "+00:00")
    except ValueError as exc:
        raise TrustChainError(f"{field} must be a valid UTC timestamp") from exc
    if parsed.tzinfo is None or parsed.utcoffset() != timezone.utc.utcoffset(parsed):
        raise TrustChainError(f"{field} must be UTC")
    return parsed


def _digest(value: object, field: str) -> str:
    if (not isinstance(value, str) or len(value) != 64
            or any(char not in "0123456789abcdef" for char in value)):
        raise TrustChainError(f"{field} must be lowercase SHA-256 hex")
    return value


def _positive(value: object, field: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise TrustChainError(f"{field} must be an integer >= 1")
    return value


def root_of_roots_digest(keys: Mapping[str, bytes]) -> str:
    """Hash a canonical identity-bound Root-of-Roots key snapshot."""
    if not isinstance(keys, Mapping) or not keys:
        raise TrustChainError("Root-of-Roots key set must be non-empty")
    records = []
    identities: set[str] = set()
    materials: set[bytes] = set()
    for identity, public_key in keys.items():
        identity = _identifier(identity, "root_signer_id")
        if identity in identities:
            raise TrustChainError("duplicate Root-of-Roots signer identity")
        if not isinstance(public_key, bytes) or len(public_key) != 32:
            raise TrustChainError("Root-of-Roots Ed25519 public keys must be 32 bytes")
        if public_key in materials:
            raise TrustChainError("Root-of-Roots public key material must be unique")
        identities.add(identity)
        materials.add(public_key)
        records.append({"root_signer_id": identity, "public_key": public_key.hex()})
    records.sort(key=lambda item: item["root_signer_id"])
    return sha256(ROOT_OF_ROOTS_DOMAIN + canonical_json(records)).hexdigest()


@dataclass(frozen=True, slots=True)
class RootOfRootsTrustAnchor:
    """Externally provisioned trust anchor; never accepted from candidate bundle."""

    root_id: str
    generation: int
    keys: Mapping[str, bytes]
    threshold: int
    pinned_sha256: str
    minimum_threshold: int = 1

    def __post_init__(self) -> None:
        _identifier(self.root_id, "root_id")
        _positive(self.generation, "root generation")
        _positive(self.threshold, "root threshold")
        _positive(self.minimum_threshold, "minimum root threshold")
        if self.minimum_threshold > self.threshold:
            raise TrustChainError("minimum threshold exceeds pinned root threshold")
        normalized = dict(self.keys)
        if self.threshold > len(normalized):
            raise TrustChainError("root threshold exceeds pinned signer set")
        actual = root_of_roots_digest(normalized)
        if _digest(self.pinned_sha256, "pinned_sha256") != actual:
            raise TrustChainError("pinned Root-of-Roots digest mismatch")
        object.__setattr__(self, "keys", MappingProxyType(normalized))


def validate_ita_authorization(value: Mapping[str, object]) -> dict[str, object]:
    if not isinstance(value, Mapping) or set(value) != _AUTH_FIELDS:
        raise TrustChainError("ITA authorization has an invalid exact schema")
    item = dict(value)
    if item["protocol"] != ITA_AUTHORIZATION_PROTOCOL:
        raise TrustChainError("unsupported ITA authorization protocol")
    for field in ("ita_id", "authority_key_id", "scope_id"):
        _identifier(item[field], field)
    public_key = item["public_key"]
    if (not isinstance(public_key, str) or len(public_key) != 64
            or any(char not in "0123456789abcdef" for char in public_key)):
        raise TrustChainError("ITA public_key must be 32-byte lowercase hex")
    _timestamp(item["not_before"], "not_before")
    if item["not_after"] is not None:
        _timestamp(item["not_after"], "not_after")
    if item["revoked_at"] is not None:
        _timestamp(item["revoked_at"], "revoked_at")
    if item["not_after"] is not None and _timestamp(item["not_after"], "not_after") <= _timestamp(item["not_before"], "not_before"):
        raise TrustChainError("ITA authorization validity window is empty")
    _positive(item["root_generation"], "root_generation")
    _digest(item["root_sha256"], "root_sha256")
    canonical_json(item)
    return item


def ita_authorization_digest(value: Mapping[str, object]) -> str:
    item = validate_ita_authorization(value)
    return sha256(ITA_AUTHORIZATION_DOMAIN + canonical_json(item)).hexdigest()


def ita_authorization_signing_digest(value: Mapping[str, object]) -> bytes:
    item = validate_ita_authorization(value)
    return sha256(ITA_AUTHORIZATION_SIGNATURE_DOMAIN + canonical_json(item)).digest()


def parse_ita_authorization(raw: str | bytes) -> dict[str, object]:
    try:
        value = strict_json_loads(raw)
    except (AnchorProtocolError, TypeError) as exc:
        raise TrustChainError(f"invalid ITA authorization JSON: {exc}") from exc
    item = validate_ita_authorization(value)
    raw_bytes = raw.encode("utf-8") if isinstance(raw, str) else raw
    if not isinstance(raw_bytes, bytes) or canonical_json(item) != raw_bytes:
        raise TrustChainError("ITA authorization JSON is not canonical")
    return item


@dataclass(frozen=True, slots=True)
class VerifiedITAAuthority:
    ita_id: str
    authority_key_id: str
    public_key: bytes
    authorization_sha256: str
    root_id: str
    root_generation: int
    root_sha256: str
    scope_id: str
    not_before: str
    not_after: str | None


def verify_ita_authority_authorization(
    authorization: Mapping[str, object] | bytes | str,
    signatures: Sequence[Mapping[str, object]],
    *,
    trust_anchor: RootOfRootsTrustAnchor,
    expected_ita_id: str,
    expected_authority_key_id: str,
    required_scope_id: str,
    verification_time: str,
    required_threshold: int | None = None,
) -> VerifiedITAAuthority:
    """Authorize an ITA key using only the externally pinned Root-of-Roots set."""
    value = (parse_ita_authorization(authorization)
             if isinstance(authorization, (bytes, str))
             else validate_ita_authorization(authorization))
    if value["ita_id"] != _identifier(expected_ita_id, "expected_ita_id"):
        raise TrustChainError("unexpected ITA identity")
    if value["authority_key_id"] != _identifier(expected_authority_key_id, "expected_authority_key_id"):
        raise TrustChainError("unexpected ITA authority key identity")
    if value["scope_id"] != _identifier(required_scope_id, "required_scope_id"):
        raise TrustChainError("ITA authorization scope mismatch")
    if value["root_generation"] != trust_anchor.generation or value["root_sha256"] != trust_anchor.pinned_sha256:
        raise TrustChainError("ITA authorization is not bound to the pinned Root-of-Roots state")

    now = _timestamp(verification_time, "verification_time")
    not_before = _timestamp(value["not_before"], "not_before")
    not_after = _timestamp(value["not_after"], "not_after") if value["not_after"] is not None else None
    revoked_at = _timestamp(value["revoked_at"], "revoked_at") if value["revoked_at"] is not None else None
    if now < not_before:
        raise TrustChainError("ITA authority key is not yet valid")
    if not_after is not None and now >= not_after:
        raise TrustChainError("ITA authority key has expired")
    if revoked_at is not None and now >= revoked_at:
        raise TrustChainError("ITA authority key has been revoked")

    threshold = max(trust_anchor.minimum_threshold, trust_anchor.threshold)
    if required_threshold is not None:
        threshold = max(threshold, _positive(required_threshold, "required_threshold"))
    if threshold > len(trust_anchor.keys):
        raise TrustChainError("required Root-of-Roots threshold exceeds pinned signer set")
    if not isinstance(signatures, Sequence) or isinstance(signatures, (str, bytes)) or not signatures:
        raise TrustChainError("Root-of-Roots signatures must be a non-empty sequence")

    message = ita_authorization_signing_digest(value)
    accepted: set[str] = set()
    for record in signatures:
        if not isinstance(record, Mapping) or set(record) != _SIGNATURE_FIELDS:
            raise TrustChainError("Root-of-Roots signature has an invalid exact schema")
        signer_id = _identifier(record["root_signer_id"], "root_signer_id")
        raw_signature = record["signature"]
        if (not isinstance(raw_signature, str) or len(raw_signature) != 128
                or any(char not in "0123456789abcdef" for char in raw_signature)):
            raise TrustChainError("Root-of-Roots signature must be 64-byte lowercase hex")
        if signer_id in accepted:
            raise TrustChainError("duplicate Root-of-Roots signer")
        public_key = trust_anchor.keys.get(signer_id)
        if public_key is None:
            raise TrustChainError("signature from unknown Root-of-Roots signer")
        try:
            Ed25519PublicKey.from_public_bytes(public_key).verify(bytes.fromhex(raw_signature), message)
        except (InvalidSignature, ValueError) as exc:
            raise TrustChainError("Root-of-Roots authorization signature verification failed") from exc
        accepted.add(signer_id)
    if len(accepted) < threshold:
        raise TrustChainError("insufficient Root-of-Roots authorization signatures")

    return VerifiedITAAuthority(
        ita_id=value["ita_id"],
        authority_key_id=value["authority_key_id"],
        public_key=bytes.fromhex(value["public_key"]),
        authorization_sha256=ita_authorization_digest(value),
        root_id=trust_anchor.root_id,
        root_generation=trust_anchor.generation,
        root_sha256=trust_anchor.pinned_sha256,
        scope_id=value["scope_id"],
        not_before=value["not_before"],
        not_after=value["not_after"],
    )



@dataclass(frozen=True, slots=True)
class VerifiedTrustChainBootstrap:
    """Root-anchored ITA authorization plus its authenticated trust bundle."""

    authority: VerifiedITAAuthority
    bundle: VerifiedTrustStateBundle


def verify_root_anchored_trust_bundle(
    bundle_bytes: bytes | str,
    bundle_signature: str,
    authorization: Mapping[str, object] | bytes | str,
    authorization_signatures: Sequence[Mapping[str, object]],
    *,
    trust_anchor: RootOfRootsTrustAnchor,
    expected_ita_id: str,
    expected_authority_key_id: str,
    required_scope_id: str,
    verification_time: str,
    previous_bundle_generation: int = 0,
    previous_bundle_sha256: str | None = None,
) -> VerifiedTrustChainBootstrap:
    """Authenticate the ITA key from the pinned root, then verify its bundle.

    Bundle and authorization must be canonical signed payloads. The caller
    supplies the Root-of-Roots anchor and previous bundle high-water out of band.
    This does not verify Root-of-Roots rotations or later trust layers.
    """
    authority = verify_ita_authority_authorization(
        authorization,
        authorization_signatures,
        trust_anchor=trust_anchor,
        expected_ita_id=expected_ita_id,
        expected_authority_key_id=expected_authority_key_id,
        required_scope_id=required_scope_id,
        verification_time=verification_time,
    )
    bundle = parse_trust_state_bundle(bundle_bytes)
    if bundle["root_of_roots_generation"] != trust_anchor.generation:
        raise TrustChainError("bundle Root-of-Roots generation mismatch")
    if bundle["root_of_roots_sha256"] != trust_anchor.pinned_sha256:
        raise TrustChainError("bundle Root-of-Roots digest mismatch")
    if bundle["scope"]["scope_id"] != authority.scope_id:
        raise TrustChainError("bundle scope does not match ITA authorization scope")
    verified_bundle = verify_trust_state_bundle(
        bundle,
        bundle_signature,
        expected_ita_id=authority.ita_id,
        expected_authority_key_id=authority.authority_key_id,
        pinned_authority_public_key=authority.public_key,
        previous_generation=previous_bundle_generation,
        previous_bundle_sha256=previous_bundle_sha256,
        verification_time=verification_time,
    )
    return VerifiedTrustChainBootstrap(authority=authority, bundle=verified_bundle)


@dataclass(frozen=True, slots=True)
class VerifiedApproverRootChain:
    """Approver-root snapshot reconstructed from an external genesis pin."""

    policy_id: str
    generation: int
    root_sha256: str
    root_threshold: int
    approver_keys: tuple[tuple[str, bytes], ...]
    transition_sha256s: tuple[str, ...]


def _parse_canonical_rotation_record(raw: bytes | str, *, label: str) -> object:
    try:
        value = strict_json_loads(raw)
    except (AnchorProtocolError, TypeError) as exc:
        raise TrustChainError(f"invalid {label} JSON: {exc}") from exc
    raw_bytes = raw.encode("utf-8") if isinstance(raw, str) else raw
    try:
        encoded = canonical_json(value)
    except AnchorProtocolError as exc:
        raise TrustChainError(f"{label} cannot be canonically encoded") from exc
    if not isinstance(raw_bytes, bytes) or encoded != raw_bytes:
        raise TrustChainError(f"{label} JSON is not canonical")
    return value


def verify_approver_root_chain(
    transition_records: Sequence[tuple[bytes | str, bytes | str]],
    *,
    expected_policy_id: str,
    initial_approver_keys: Mapping[str, bytes],
    initial_root_threshold: int,
    initial_generation: int,
    expected_generation: int,
    expected_root_sha256: str,
    verification_time: str,
    minimum_threshold: int = 1,
) -> VerifiedApproverRootChain:
    """Reconstruct an approver root from an out-of-band genesis pin.

    Each record is a pair of canonical JSON byte strings: the transition
    payload and its detached signature-record array. Transition sequence
    starts at one; the bundle generation is initial_generation plus the
    number of accepted transitions. The caller supplies the genesis keys,
    threshold, generation, minimum threshold, and trusted verification time.
    """
    if not isinstance(transition_records, Sequence) or isinstance(transition_records, (str, bytes)):
        raise TrustChainError("transition_records must be a sequence")
    if (isinstance(initial_generation, bool) or not isinstance(initial_generation, int)
            or initial_generation < 1):
        raise TrustChainError("initial_generation must be an integer >= 1")
    if (isinstance(expected_generation, bool) or not isinstance(expected_generation, int)
            or expected_generation < 1):
        raise TrustChainError("expected_generation must be an integer >= 1")
    if (isinstance(minimum_threshold, bool) or not isinstance(minimum_threshold, int)
            or minimum_threshold < 1):
        raise TrustChainError("minimum_threshold must be an integer >= 1")
    if (isinstance(initial_root_threshold, bool) or not isinstance(initial_root_threshold, int)
            or initial_root_threshold < minimum_threshold):
        raise TrustChainError("initial approver-root threshold is below the verifier minimum")
    if not isinstance(initial_approver_keys, Mapping) or not initial_approver_keys:
        raise TrustChainError("externally pinned initial approver root is required")
    try:
        current_keys = dict(initial_approver_keys)
        current_digest = approver_root_digest(current_keys)
    except ApproverRootRotationError as exc:
        raise TrustChainError(f"invalid externally pinned approver root: {exc}") from exc
    if initial_root_threshold > len(current_keys):
        raise TrustChainError("initial approver-root threshold exceeds pinned key set")
    policy_id = _identifier(expected_policy_id, "expected_policy_id")
    _timestamp(verification_time, "verification_time")

    historical_key_material = set(current_keys.values())
    current_threshold = initial_root_threshold
    previous_sequence = 0
    previous_digest: str | None = None
    verified_digests: list[str] = []

    for index, record in enumerate(transition_records, start=1):
        if not isinstance(record, (tuple, list)) or len(record) != 2:
            raise TrustChainError(f"approver-root transition record {index} must contain payload and signatures")
        transition_raw, signatures_raw = record
        transition = _parse_canonical_rotation_record(
            transition_raw, label=f"approver-root transition {index}"
        )
        signatures = _parse_canonical_rotation_record(
            signatures_raw, label=f"approver-root signatures {index}"
        )
        if not isinstance(transition, Mapping):
            raise TrustChainError(f"approver-root transition {index} must be an object")
        if not isinstance(signatures, list):
            raise TrustChainError(f"approver-root signatures {index} must be an array")
        try:
            verified = verify_approver_root_transition(
                transition,
                signatures,
                expected_policy_id=policy_id,
                current_approver_keys=current_keys,
                current_root_threshold=current_threshold,
                previous_sequence=previous_sequence,
                previous_transition_sha256=previous_digest,
                verification_time=verification_time,
            )
        except ApproverRootRotationError as exc:
            raise TrustChainError(
                f"approver-root transition {index} rejected: {exc}"
            ) from exc

        if verified.new_root_threshold < minimum_threshold:
            raise TrustChainError(
                f"approver-root transition {index} lowers threshold below verifier minimum"
            )
        new_keys = dict(verified.new_approver_keys)
        if set(new_keys.values()) & historical_key_material:
            raise TrustChainError(
                f"approver-root transition {index} reuses key material from an earlier root generation"
            )
        historical_key_material.update(new_keys.values())
        current_keys = new_keys
        current_threshold = verified.new_root_threshold
        current_digest = verified.new_root_sha256
        previous_sequence = verified.sequence
        previous_digest = verified.transition_sha256
        verified_digests.append(verified.transition_sha256)

    computed_generation = initial_generation + len(verified_digests)
    if computed_generation != expected_generation:
        raise TrustChainError("approver-root generation does not match reconstructed rotation chain")
    if current_digest != _digest(expected_root_sha256, "expected_root_sha256"):
        raise TrustChainError("approver-root digest does not match reconstructed rotation chain")

    return VerifiedApproverRootChain(
        policy_id=policy_id,
        generation=computed_generation,
        root_sha256=current_digest,
        root_threshold=current_threshold,
        approver_keys=tuple(sorted(current_keys.items())),
        transition_sha256s=tuple(verified_digests),
    )


@dataclass(frozen=True, slots=True)
class VerifiedRootAnchoredTrustChain:
    """ITA-authenticated bundle plus an independently reconstructed approver root."""

    bootstrap: VerifiedTrustChainBootstrap
    approver_root: VerifiedApproverRootChain


def verify_root_anchored_trust_chain(
    bundle_bytes: bytes | str,
    bundle_signature: str,
    authorization: Mapping[str, object] | bytes | str,
    authorization_signatures: Sequence[Mapping[str, object]],
    transition_records: Sequence[tuple[bytes | str, bytes | str]],
    *,
    trust_anchor: RootOfRootsTrustAnchor,
    expected_ita_id: str,
    expected_authority_key_id: str,
    required_scope_id: str,
    verification_time: str,
    initial_approver_keys: Mapping[str, bytes],
    initial_root_threshold: int,
    initial_approver_root_generation: int,
    minimum_approver_root_threshold: int = 1,
    previous_bundle_generation: int = 0,
    previous_bundle_sha256: str | None = None,
) -> VerifiedRootAnchoredTrustChain:
    """Verify the ITA bootstrap and bind the bundle to a reconstructed approver root.

    The approver-root genesis keys/threshold/generation are external verifier
    inputs. The bundle's approver_root_sha256 and generation are commitments
    only; neither can establish its own trust anchor.
    """
    bootstrap = verify_root_anchored_trust_bundle(
        bundle_bytes,
        bundle_signature,
        authorization,
        authorization_signatures,
        trust_anchor=trust_anchor,
        expected_ita_id=expected_ita_id,
        expected_authority_key_id=expected_authority_key_id,
        required_scope_id=required_scope_id,
        verification_time=verification_time,
        previous_bundle_generation=previous_bundle_generation,
        previous_bundle_sha256=previous_bundle_sha256,
    )
    approver_root = verify_approver_root_chain(
        transition_records,
        expected_policy_id=bootstrap.bundle.policy_id,
        initial_approver_keys=initial_approver_keys,
        initial_root_threshold=initial_root_threshold,
        initial_generation=initial_approver_root_generation,
        expected_generation=bootstrap.bundle.approver_root_generation,
        expected_root_sha256=bootstrap.bundle.approver_root_sha256,
        verification_time=verification_time,
        minimum_threshold=minimum_approver_root_threshold,
    )
    return VerifiedRootAnchoredTrustChain(
        bootstrap=bootstrap, approver_root=approver_root
    )


def transparency_log_key_registry_digest(policy: Mapping[str, object]) -> str:
    """Digest the complete policy-derived log-key registry snapshot.

    The digest is independent of record presentation order and is domain
    separated from the enclosing trust-policy digest.
    """
    trust_policy_digest(policy)  # validates the exact policy envelope
    records = [dict(item) for item in policy["log_keys"]]
    records.sort(key=lambda item: (item["log_id"], item["key_id"]))
    return sha256(LOG_KEY_REGISTRY_DOMAIN + canonical_json(records)).hexdigest()


@dataclass(frozen=True, slots=True)
class VerifiedRootAnchoredTrustPolicy:
    """Verified trust policy and registry bound to an authenticated bundle."""

    chain: VerifiedRootAnchoredTrustChain
    policy: VerifiedTransparencyTrustPolicy
    log_key_registry_sha256: str


def verify_transparency_policy_for_chain(
    chain: VerifiedRootAnchoredTrustChain,
    policy_bytes: bytes | str,
    signatures_bytes: bytes | str,
    *,
    verification_time: str,
    previous_policy_sequence: int = 0,
    previous_policy_sha256: str | None = None,
    minimum_policy_approver_threshold: int = 1,
) -> VerifiedRootAnchoredTrustPolicy:
    """Verify canonical policy bytes using the reconstructed approver root.

    Previous policy high-water and the minimum policy approval threshold are
    verifier-supplied. The policy's own threshold cannot lower the active
    approver-root threshold or the caller's configured minimum.
    """
    if not isinstance(chain, VerifiedRootAnchoredTrustChain):
        raise TrustChainError("a verified Root-anchored trust chain is required")
    policy = _parse_canonical_rotation_record(
        policy_bytes, label="transparency trust policy"
    )
    signatures = _parse_canonical_rotation_record(
        signatures_bytes, label="transparency trust policy signatures"
    )
    if not isinstance(policy, Mapping):
        raise TrustChainError("transparency trust policy must be a JSON object")
    if not isinstance(signatures, list):
        raise TrustChainError("transparency trust policy signatures must be a JSON array")

    required_threshold = max(
        chain.approver_root.root_threshold,
        _positive(minimum_policy_approver_threshold, "minimum_policy_approver_threshold"),
    )
    try:
        verified_policy = verify_transparency_trust_policy(
            policy,
            signatures,
            expected_policy_id=chain.bootstrap.bundle.policy_id,
            pinned_approver_keys=dict(chain.approver_root.approver_keys),
            required_approver_threshold=required_threshold,
            previous_sequence=previous_policy_sequence,
            previous_policy_sha256=previous_policy_sha256,
            verification_time=verification_time,
        )
        registry_digest = transparency_log_key_registry_digest(policy)
    except TransparencyTrustPolicyError as exc:
        raise TrustChainError(f"transparency trust policy rejected: {exc}") from exc

    bundle = chain.bootstrap.bundle
    if verified_policy.sequence != bundle.policy_sequence:
        raise TrustChainError("trust policy sequence does not match authenticated bundle")
    if verified_policy.policy_sha256 != bundle.policy_sha256:
        raise TrustChainError("trust policy digest does not match authenticated bundle")
    if registry_digest != bundle.log_key_registry_sha256:
        raise TrustChainError("policy-derived log-key registry digest does not match authenticated bundle")

    return VerifiedRootAnchoredTrustPolicy(
        chain=chain,
        policy=verified_policy,
        log_key_registry_sha256=registry_digest,
    )


__all__ = [
    "ITA_AUTHORIZATION_PROTOCOL", "RootOfRootsTrustAnchor",
    "VerifiedITAAuthority", "VerifiedTrustChainBootstrap", "VerifiedApproverRootChain",
    "VerifiedRootAnchoredTrustChain", "VerifiedRootAnchoredTrustPolicy",
    "TrustChainError", "root_of_roots_digest",
    "validate_ita_authorization", "ita_authorization_digest",
    "ita_authorization_signing_digest", "parse_ita_authorization",
    "verify_ita_authority_authorization", "verify_root_anchored_trust_bundle",
    "verify_approver_root_chain", "verify_root_anchored_trust_chain",
    "transparency_log_key_registry_digest", "verify_transparency_policy_for_chain",
]
