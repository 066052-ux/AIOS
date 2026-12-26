"""F7E-B root-anchored ITA and approver-root verification primitives.

This reference verifier authenticates the ITA key from an external
Root-of-Roots pin, reconstructs the approver-root chain, verifies its signed
trust policy and log-key registry, and validates supplied ARCA publication
evidence. Retention and independent persistent high-water remain separate.
"""
from __future__ import annotations

from dataclasses import dataclass, replace
from datetime import datetime, timezone
from hashlib import sha256
from types import MappingProxyType
from typing import Mapping, Sequence

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from kee.anchor_protocol import canonical_json, strict_json_loads, AnchorProtocolError
from kee.anti_rollback import (
    AntiRollbackAuthenticationError,
    AntiRollbackError,
    manifest_digest,
    verify_manifest_entries,
    verify_signed_manifest,
)
from kee.root_of_roots_rotation import (
    RootOfRootsRotationError,
    VerifiedRootOfRootsChain,
    verify_root_of_roots_chain,
)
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
from kee.transparency_log import (
    TransparencyLogError,
    verify_consistency_proof,
    verify_publication_receipt,
)
from kee.trust_authority_bundle import (
    VerifiedTrustStateBundle,
    parse_trust_state_bundle,
    verify_trust_state_bundle,
)

ITA_AUTHORIZATION_PROTOCOL = "kee.trust.ita.authority_authorization.v1"
ITA_AUTHORIZATION_V2_PROTOCOL = "kee.trust.ita.authority_authorization.v2"
ROOT_OF_ROOTS_DOMAIN = b"KEE:TRUST:ROOT_OF_ROOTS:V1\0"
ITA_AUTHORIZATION_DOMAIN = b"KEE:TRUST:ITA:AUTHORIZATION:V1\0"
ITA_AUTHORIZATION_SIGNATURE_DOMAIN = b"KEE:TRUST:ITA:AUTHORIZATION:SIGNATURE:V1\0"
ITA_AUTHORIZATION_V2_DOMAIN = b"KEE:TRUST:ITA:AUTHORIZATION:V2\0"
ITA_AUTHORIZATION_V2_SIGNATURE_DOMAIN = b"KEE:TRUST:ITA:AUTHORIZATION:SIGNATURE:V2\0"

LOG_KEY_REGISTRY_DOMAIN = b"KEE:TRUST:LOG_KEY_REGISTRY:V1\0"

ARCA_AUTHORIZATION_PROTOCOL = "kee.trust.arca.authority_authorization.v1"
ARCA_AUTHORIZATION_DOMAIN = b"KEE:TRUST:ARCA:AUTHORIZATION:V1\0"
ARCA_AUTHORIZATION_SIGNATURE_DOMAIN = b"KEE:TRUST:ARCA:AUTHORIZATION:SIGNATURE:V1\0"
ARCA_PUBLICATION_EVIDENCE_PROTOCOL = "kee.trust.arca.publication_evidence.v1"
ARCA_PUBLICATION_EVIDENCE_DOMAIN = b"KEE:TRUST:ARCA:PUBLICATION_EVIDENCE:V1\0"

_AUTH_FIELDS = frozenset({
    "protocol", "ita_id", "authority_key_id", "public_key",
    "not_before", "not_after", "revoked_at", "scope_id",
    "root_generation", "root_sha256",
})
_AUTH_V2_FIELDS = _AUTH_FIELDS | frozenset({
    "authorization_generation", "previous_authorization_sha256",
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
    if not isinstance(value, Mapping):
        raise TrustChainError("ITA authorization must be an object")
    item = dict(value)
    if item.get("protocol") == ITA_AUTHORIZATION_PROTOCOL:
        if set(item) != _AUTH_FIELDS:
            raise TrustChainError("ITA authorization has an invalid exact schema")
    elif item.get("protocol") == ITA_AUTHORIZATION_V2_PROTOCOL:
        if set(item) != _AUTH_V2_FIELDS:
            raise TrustChainError("ITA authorization v2 has an invalid exact schema")
        generation = _positive(item["authorization_generation"], "authorization_generation")
        previous = item["previous_authorization_sha256"]
        if generation == 1:
            if previous is not None:
                raise TrustChainError("genesis ITA authorization must not have a predecessor")
        else:
            _digest(previous, "previous_authorization_sha256")
    else:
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
    domain = ITA_AUTHORIZATION_V2_DOMAIN if item["protocol"] == ITA_AUTHORIZATION_V2_PROTOCOL else ITA_AUTHORIZATION_DOMAIN
    return sha256(domain + canonical_json(item)).hexdigest()


def ita_authorization_signing_digest(value: Mapping[str, object]) -> bytes:
    item = validate_ita_authorization(value)
    domain = ITA_AUTHORIZATION_V2_SIGNATURE_DOMAIN if item["protocol"] == ITA_AUTHORIZATION_V2_PROTOCOL else ITA_AUTHORIZATION_SIGNATURE_DOMAIN
    return sha256(domain + canonical_json(item)).digest()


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
    root_signer_ids: tuple[str, ...] = ()
    authorization_generation: int | None = None
    previous_authorization_sha256: str | None = None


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
    expected_authorization_generation: int | None = None,
    expected_previous_authorization_sha256: str | None = None,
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
    if value["protocol"] == ITA_AUTHORIZATION_V2_PROTOCOL:
        if expected_authorization_generation is None:
            raise TrustChainError("ITA authorization v2 requires an expected authorization generation")
        if value["authorization_generation"] != expected_authorization_generation:
            raise TrustChainError("ITA authorization generation mismatch")
        if value["previous_authorization_sha256"] != expected_previous_authorization_sha256:
            raise TrustChainError("ITA authorization predecessor digest mismatch")
    elif expected_authorization_generation is not None or expected_previous_authorization_sha256 is not None:
        raise TrustChainError("legacy ITA authorization cannot satisfy v2 generation binding")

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
        root_signer_ids=tuple(sorted(trust_anchor.keys)),
        authorization_generation=value.get("authorization_generation"),
        previous_authorization_sha256=value.get("previous_authorization_sha256"),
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
    signer_ids: tuple[str, ...] = ()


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
    transition_verification_times: Sequence[str] | None = None,
) -> VerifiedApproverRootChain:
    """Reconstruct an approver root from an out-of-band genesis pin.

    Each record is a pair of canonical JSON byte strings: the transition
    payload and its detached signature-record array. Transition sequence
    starts at one; the bundle generation is initial_generation plus the
    number of accepted transitions. The caller supplies the genesis keys,
    threshold, generation, minimum threshold, and trusted verification time.
    When supplied, transition_verification_times gives the historical
    acceptance-time for each record in order; its length must match the chain.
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
    if transition_verification_times is None:
        accepted_times = [verification_time] * len(transition_records)
    else:
        if (not isinstance(transition_verification_times, Sequence)
                or isinstance(transition_verification_times, (str, bytes))
                or len(transition_verification_times) != len(transition_records)):
            raise TrustChainError(
                "transition_verification_times must contain one timestamp per transition"
            )
        accepted_times = list(transition_verification_times)
        for index, accepted_time in enumerate(accepted_times, start=1):
            _timestamp(accepted_time, f"transition_verification_times[{index}]")

    historical_key_material = set(current_keys.values())
    current_threshold = initial_root_threshold
    previous_sequence = 0
    previous_digest: str | None = None
    verified_digests: list[str] = []
    historical_signer_ids = set(current_keys)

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
                verification_time=accepted_times[index - 1],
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
        historical_signer_ids.update(verified.old_approver_ids)
        historical_signer_ids.update(verified.new_approver_ids)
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
        signer_ids=tuple(sorted(historical_signer_ids)),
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


ARCA_PUBLICATION_EVIDENCE_V2_PROTOCOL = "kee.trust.arca.publication_evidence.v2"
ARCA_PUBLICATION_EVIDENCE_V2_DOMAIN = b"KEE:TRUST:ARCA:PUBLICATION_EVIDENCE:V2\0"
ARCA_RETENTION_ATTESTATION_PROTOCOL = "kee.trust.arca.retention_attestation.v1"
ARCA_RETENTION_ATTESTATION_SIGNATURE_DOMAIN = b"KEE:TRUST:ARCA:RETENTION_ATTESTATION:SIGNATURE:V1\0"
ARCA_RECEIPT_OBJECT_DOMAIN = b"KEE:TRUST:ARCA:RECEIPT_OBJECT:V1\0"

_ARCA_AUTH_FIELDS = frozenset({
    "protocol", "ita_id", "authority_key_id", "arca_id", "arca_key_id",
    "public_key", "policy_id", "scope_id", "not_before", "not_after",
    "revoked_at",
})
_ARCA_EVIDENCE_FIELDS_V1 = frozenset({
    "protocol", "receipt", "consistency_proof",
})
_ARCA_EVIDENCE_FIELDS_V2 = frozenset({
    "protocol", "receipt", "consistency_proof", "retention_attestation",
})
_RETENTION_ATTESTATION_FIELDS = frozenset({
    "protocol", "retention_authority_id", "retention_key_id",
    "manifest_sha256", "receipt_object_sha256", "log_id", "tree_size",
    "tree_root_sha256", "retention_policy_id", "issued_at",
    "retention_until", "signature",
})


@dataclass(frozen=True, slots=True)
class VerifiedARCAAuthority:
    arca_id: str
    arca_key_id: str
    public_key: bytes
    authorization_sha256: str
    policy_id: str
    scope_id: str
    not_before: str
    not_after: str | None
    revoked_at: str | None


def verify_arca_authority_authorization(
    authorization_bytes: bytes | str,
    signature: str,
    *,
    chain: VerifiedRootAnchoredTrustChain,
    expected_arca_id: str,
    expected_arca_key_id: str,
    verification_time: str,
) -> VerifiedARCAAuthority:
    """Verify an ARCA signing key authorization signed by the verified ITA."""
    if not isinstance(chain, VerifiedRootAnchoredTrustChain):
        raise TrustChainError("a verified Root-anchored trust chain is required")
    value = _parse_canonical_rotation_record(
        authorization_bytes, label="ARCA authority authorization"
    )
    if not isinstance(value, Mapping) or set(value) != _ARCA_AUTH_FIELDS:
        raise TrustChainError("ARCA authority authorization has an invalid exact schema")
    if value["protocol"] != ARCA_AUTHORIZATION_PROTOCOL:
        raise TrustChainError("unsupported ARCA authority authorization protocol")
    for field in ("ita_id", "authority_key_id", "arca_id", "arca_key_id", "policy_id", "scope_id"):
        _identifier(value[field], field)
    authority = chain.bootstrap.authority
    bundle = chain.bootstrap.bundle
    if value["ita_id"] != authority.ita_id or value["authority_key_id"] != authority.authority_key_id:
        raise TrustChainError("ARCA authorization is not bound to the verified ITA identity")
    if value["arca_id"] != _identifier(expected_arca_id, "expected_arca_id"):
        raise TrustChainError("unexpected ARCA identity")
    if value["arca_key_id"] != _identifier(expected_arca_key_id, "expected_arca_key_id"):
        raise TrustChainError("unexpected ARCA key identity")
    if value["arca_id"] != bundle.arca_id or value["arca_key_id"] != bundle.arca_key_id:
        raise TrustChainError("ARCA authorization identity does not match authenticated bundle")
    if value["policy_id"] != bundle.policy_id or value["scope_id"] != bundle.scope_id:
        raise TrustChainError("ARCA authorization policy or scope mismatch")
    public_key_hex = value["public_key"]
    if (not isinstance(public_key_hex, str) or len(public_key_hex) != 64
            or any(char not in "0123456789abcdef" for char in public_key_hex)):
        raise TrustChainError("ARCA public_key must be 32-byte lowercase hex")
    not_before = _timestamp(value["not_before"], "ARCA not_before")
    not_after = _timestamp(value["not_after"], "ARCA not_after") if value["not_after"] is not None else None
    revoked_at = _timestamp(value["revoked_at"], "ARCA revoked_at") if value["revoked_at"] is not None else None
    if not_after is not None and not_after <= not_before:
        raise TrustChainError("ARCA authorization validity window is empty")
    now = _timestamp(verification_time, "verification_time")
    if now < not_before:
        raise TrustChainError("ARCA authority key is not yet valid")
    if not_after is not None and now >= not_after:
        raise TrustChainError("ARCA authority key has expired")
    if revoked_at is not None and now >= revoked_at:
        raise TrustChainError("ARCA authority key has been revoked")
    if (not isinstance(signature, str) or len(signature) != 128
            or any(char not in "0123456789abcdef" for char in signature)):
        raise TrustChainError("ARCA authorization signature must be 64-byte lowercase hex")
    message = sha256(ARCA_AUTHORIZATION_SIGNATURE_DOMAIN + canonical_json(dict(value))).digest()
    try:
        Ed25519PublicKey.from_public_bytes(authority.public_key).verify(
            bytes.fromhex(signature), message
        )
    except (InvalidSignature, ValueError) as exc:
        raise TrustChainError("ARCA authority authorization signature verification failed") from exc
    digest = sha256(ARCA_AUTHORIZATION_DOMAIN + canonical_json(dict(value))).hexdigest()
    return VerifiedARCAAuthority(
        arca_id=value["arca_id"], arca_key_id=value["arca_key_id"],
        public_key=bytes.fromhex(public_key_hex), authorization_sha256=digest,
        policy_id=value["policy_id"], scope_id=value["scope_id"],
        not_before=value["not_before"], not_after=value["not_after"],
        revoked_at=value["revoked_at"],
    )


def arca_receipt_object_digest(receipt: Mapping[str, object]) -> str:
    if not isinstance(receipt, Mapping):
        raise TrustChainError("publication receipt must be an object")
    return sha256(ARCA_RECEIPT_OBJECT_DOMAIN + canonical_json(dict(receipt))).hexdigest()


def arca_publication_evidence_digest(evidence: Mapping[str, object]) -> str:
    if not isinstance(evidence, Mapping):
        raise TrustChainError("ARCA publication evidence must be an object")
    value = dict(evidence)
    protocol = value.get("protocol")
    if protocol == ARCA_PUBLICATION_EVIDENCE_PROTOCOL:
        if set(value) != _ARCA_EVIDENCE_FIELDS_V1:
            raise TrustChainError("ARCA publication evidence v1 has an invalid exact schema")
        domain = ARCA_PUBLICATION_EVIDENCE_DOMAIN
    elif protocol == ARCA_PUBLICATION_EVIDENCE_V2_PROTOCOL:
        if set(value) != _ARCA_EVIDENCE_FIELDS_V2:
            raise TrustChainError("ARCA publication evidence v2 has an invalid exact schema")
        if not isinstance(value["retention_attestation"], Mapping):
            raise TrustChainError("ARCA retention_attestation must be an object")
        domain = ARCA_PUBLICATION_EVIDENCE_V2_DOMAIN
    else:
        raise TrustChainError("unsupported ARCA publication evidence protocol")
    if not isinstance(value["receipt"], Mapping):
        raise TrustChainError("ARCA publication evidence receipt must be an object")
    proof = value["consistency_proof"]
    if not isinstance(proof, list):
        raise TrustChainError("ARCA consistency_proof must be an array")
    for digest in proof:
        _digest(digest, "consistency proof item")
    return sha256(domain + canonical_json(value)).hexdigest()


@dataclass(frozen=True, slots=True)
class VerifiedRetentionAttestation:
    retention_authority_id: str
    retention_key_id: str
    retention_policy_id: str
    issued_at: str
    retention_until: str
    attestation_sha256: str


@dataclass(frozen=True, slots=True)
class VerifiedARCAEvidence:
    arca_id: str
    arca_key_id: str
    epoch: int
    manifest_sha256: str
    publication_evidence_sha256: str
    log_id: str
    log_key_id: str
    tree_size: int
    tree_root_sha256: str
    consistency_verified: bool
    retention_proven: bool
    scope_id: str
    entry_count: int
    retention_attestation_verified: bool = False
    retention_until: str | None = None
    retention_policy_id: str | None = None
    bundle_revocation_status: VerifiedBundleRevocationStatus | None = None


@dataclass(frozen=True, slots=True)
class VerifiedBundleRevocationStatus:
    checked_at: str
    revocation_records_evaluated: int
    active_objects_checked: int
    future_revocations_matched: int


def enforce_bundle_revocations(
    chain: VerifiedRootAnchoredTrustChain,
    verified_policy: VerifiedRootAnchoredTrustPolicy,
    *,
    arca_key_id: str,
    log_id: str,
    log_key_id: str,
    verification_time: str,
) -> VerifiedBundleRevocationStatus:
    """Apply authenticated bundle revocations to every active trust object.

    Object IDs are: authority_key_id for ita_authority_key; signer IDs for
    root_of_roots_key and approver_key; policy_id for trust_policy;
    "log_id:key_id" for transparency_log_key; and arca_key_id for arca_key.
    A revocation effective at or before verification_time fails closed.
    """
    if not isinstance(chain, VerifiedRootAnchoredTrustChain):
        raise TrustChainError("a verified Root-anchored trust chain is required")
    if not isinstance(verified_policy, VerifiedRootAnchoredTrustPolicy) or verified_policy.chain != chain:
        raise TrustChainError("the policy must be verified against the supplied trust chain")
    now = _timestamp(verification_time, "verification_time")
    authority = chain.bootstrap.authority
    active_objects = {
        "ita_authority_key": {authority.authority_key_id},
        "root_of_roots_key": set(authority.root_signer_ids),
        "approver_key": set(chain.approver_root.signer_ids) | set(verified_policy.policy.approver_ids),
        "trust_policy": {verified_policy.policy.policy_id},
        "transparency_log_key": {f"{_identifier(log_id, 'log_id')}:{_identifier(log_key_id, 'log_key_id')}"},
        "arca_key": {_identifier(arca_key_id, "arca_key_id")},
    }
    active_count = sum(len(values) for values in active_objects.values())
    future_matches = 0
    for object_type, object_id, revoked_at, _reason_sha256 in chain.bootstrap.bundle.revocations:
        if object_id not in active_objects.get(object_type, set()):
            continue
        if _timestamp(revoked_at, "bundle revocation revoked_at") <= now:
            raise TrustChainError(
                f"authenticated bundle revokes active {object_type} {object_id}"
            )
        future_matches += 1
    return VerifiedBundleRevocationStatus(
        checked_at=verification_time,
        revocation_records_evaluated=len(chain.bootstrap.bundle.revocations),
        active_objects_checked=active_count,
        future_revocations_matched=future_matches,
    )


def retention_attestation_signing_digest(attestation: Mapping[str, object]) -> bytes:
    if not isinstance(attestation, Mapping) or set(attestation) != _RETENTION_ATTESTATION_FIELDS:
        raise TrustChainError("retention attestation has an invalid exact schema")
    value = dict(attestation)
    if value["protocol"] != ARCA_RETENTION_ATTESTATION_PROTOCOL:
        raise TrustChainError("unsupported ARCA retention attestation protocol")
    value.pop("signature")
    return sha256(
        ARCA_RETENTION_ATTESTATION_SIGNATURE_DOMAIN + canonical_json(value)
    ).digest()


def _verify_retention_attestation(
    attestation: Mapping[str, object],
    *,
    trusted_retention_keys: Mapping[str, Mapping[str, bytes]],
    expected_retention_authority_id: str,
    expected_retention_key_id: str,
    expected_retention_policy_id: str,
    manifest_sha256: str,
    receipt: Mapping[str, object],
    receipt_payload: Mapping[str, object],
    verification_time: str,
    minimum_retention_until: str,
) -> VerifiedRetentionAttestation:
    if not isinstance(attestation, Mapping) or set(attestation) != _RETENTION_ATTESTATION_FIELDS:
        raise TrustChainError("retention attestation has an invalid exact schema")
    value = dict(attestation)
    if value["protocol"] != ARCA_RETENTION_ATTESTATION_PROTOCOL:
        raise TrustChainError("unsupported ARCA retention attestation protocol")
    for field in ("retention_authority_id", "retention_key_id", "retention_policy_id", "log_id"):
        _identifier(value[field], field)
    if value["retention_authority_id"] != _identifier(
        expected_retention_authority_id, "expected_retention_authority_id"
    ):
        raise TrustChainError("unexpected retention authority identity")
    if value["retention_key_id"] != _identifier(
        expected_retention_key_id, "expected_retention_key_id"
    ):
        raise TrustChainError("unexpected retention authority key identity")
    if value["retention_policy_id"] != _identifier(
        expected_retention_policy_id, "expected_retention_policy_id"
    ):
        raise TrustChainError("unexpected retention policy identity")
    if value["manifest_sha256"] != manifest_sha256:
        raise TrustChainError("retention attestation manifest digest mismatch")
    _digest(value["manifest_sha256"], "retention attestation manifest_sha256")
    _digest(value["receipt_object_sha256"], "receipt_object_sha256")
    _digest(value["tree_root_sha256"], "tree_root_sha256")
    _positive(value["tree_size"], "retention tree_size")
    if value["receipt_object_sha256"] != arca_receipt_object_digest(receipt):
        raise TrustChainError("retention attestation receipt binding mismatch")
    if value["log_id"] != receipt_payload["log_id"]:
        raise TrustChainError("retention attestation log identity mismatch")
    if value["tree_size"] != receipt_payload["tree_size"]:
        raise TrustChainError("retention attestation tree size mismatch")
    if value["tree_root_sha256"] != receipt_payload["tree_root_sha256"]:
        raise TrustChainError("retention attestation tree root mismatch")

    issued = _timestamp(value["issued_at"], "retention issued_at")
    until = _timestamp(value["retention_until"], "retention_until")
    now = _timestamp(verification_time, "verification_time")
    minimum_until = _timestamp(minimum_retention_until, "minimum_retention_until")
    receipt_issued = _timestamp(receipt_payload["issued_at"], "receipt issued_at")
    if issued > now:
        raise TrustChainError("retention attestation is dated in the future")
    if issued < receipt_issued:
        raise TrustChainError("retention attestation predates publication receipt")
    if until <= now or until < minimum_until:
        raise TrustChainError("retention period does not meet verifier minimum")

    signature = value["signature"]
    if (not isinstance(signature, str) or len(signature) != 128
            or any(char not in "0123456789abcdef" for char in signature)):
        raise TrustChainError("retention attestation signature must be 64-byte lowercase hex")
    try:
        public_key = trusted_retention_keys[value["retention_authority_id"]][value["retention_key_id"]]
    except (KeyError, TypeError) as exc:
        raise TrustChainError("retention authority key is not pinned") from exc
    if not isinstance(public_key, bytes) or len(public_key) != 32:
        raise TrustChainError("pinned retention authority key must be 32-byte Ed25519")
    try:
        Ed25519PublicKey.from_public_bytes(public_key).verify(
            bytes.fromhex(signature), retention_attestation_signing_digest(value)
        )
    except (InvalidSignature, ValueError) as exc:
        raise TrustChainError("retention attestation signature verification failed") from exc

    payload = dict(value)
    payload.pop("signature")
    digest = sha256(
        ARCA_RETENTION_ATTESTATION_SIGNATURE_DOMAIN + canonical_json(payload)
    ).hexdigest()
    return VerifiedRetentionAttestation(
        retention_authority_id=value["retention_authority_id"],
        retention_key_id=value["retention_key_id"],
        retention_policy_id=value["retention_policy_id"],
        issued_at=value["issued_at"],
        retention_until=value["retention_until"],
        attestation_sha256=digest,
    )


def verify_arca_evidence_for_policy(
    verified_policy: VerifiedRootAnchoredTrustPolicy,
    arca_authorization_bytes: bytes | str,
    arca_authorization_signature: str,
    signed_manifest_bytes: bytes | str,
    snapshot_entries_bytes: bytes | str,
    publication_evidence_bytes: bytes | str,
    *,
    expected_log_id: str,
    verification_time: str,
    previous_tree_head: Mapping[str, object] | None = None,
    trusted_retention_keys: Mapping[str, Mapping[str, bytes]] | None = None,
    expected_retention_authority_id: str | None = None,
    expected_retention_key_id: str | None = None,
    expected_retention_policy_id: str | None = None,
    minimum_retention_until: str | None = None,
) -> VerifiedARCAEvidence:
    """Verify ARCA key authorization, manifest, entries, receipt and consistency.

    The prior tree head is verifier-supplied external state. With no prior head,
    inclusion is verified but append-only consistency is not established.
    A v2 evidence envelope may include a separately signed retention
    attestation. Its signer key, authority identity, policy identity and
    minimum retention horizon are verifier-supplied. A valid attestation
    authenticates the retention claim; it does not independently prove that
    the storage operator actually enforces WORM controls.
    """
    if not isinstance(verified_policy, VerifiedRootAnchoredTrustPolicy):
        raise TrustChainError("a verified root-anchored trust policy is required")
    chain = verified_policy.chain
    bundle = chain.bootstrap.bundle
    arca_authority = verify_arca_authority_authorization(
        arca_authorization_bytes,
        arca_authorization_signature,
        chain=chain,
        expected_arca_id=bundle.arca_id,
        expected_arca_key_id=bundle.arca_key_id,
        verification_time=verification_time,
    )

    signed_manifest = _parse_canonical_rotation_record(
        signed_manifest_bytes, label="signed ARCA manifest"
    )
    if not isinstance(signed_manifest, Mapping):
        raise TrustChainError("signed ARCA manifest must be a JSON object")
    try:
        manifest = verify_signed_manifest(
            signed_manifest,
            trusted_keys={arca_authority.arca_id: {
                arca_authority.arca_key_id: arca_authority.public_key
            }},
        )
    except (AntiRollbackAuthenticationError, AntiRollbackError) as exc:
        raise TrustChainError(f"ARCA manifest verification failed: {exc}") from exc

    if manifest_digest(manifest) != bundle.arca_manifest_sha256:
        raise TrustChainError("ARCA manifest digest does not match authenticated bundle")
    if manifest["checkpoint_authority_id"] != bundle.arca_id:
        raise TrustChainError("ARCA manifest authority identity mismatch")
    if manifest["authority_key_id"] != bundle.arca_key_id:
        raise TrustChainError("ARCA manifest authority key identity mismatch")
    if manifest["epoch"] != bundle.arca_epoch:
        raise TrustChainError("ARCA manifest epoch does not match authenticated bundle")
    if manifest["policy_id"] != verified_policy.policy.policy_id:
        raise TrustChainError("ARCA manifest policy identity mismatch")
    manifest_created = _timestamp(manifest["created_at"], "ARCA manifest created_at")
    now = _timestamp(verification_time, "verification_time")
    if manifest_created > now:
        raise TrustChainError("ARCA manifest is dated in the future")
    if manifest_created < _timestamp(arca_authority.not_before, "ARCA authorization not_before"):
        raise TrustChainError("ARCA manifest predates authority-key validity")
    if arca_authority.not_after is not None and manifest_created >= _timestamp(
        arca_authority.not_after, "ARCA authorization not_after"
    ):
        raise TrustChainError("ARCA manifest was created after authority-key expiry")
    if arca_authority.revoked_at is not None and manifest_created >= _timestamp(
        arca_authority.revoked_at, "ARCA authorization revoked_at"
    ):
        raise TrustChainError("ARCA manifest was created after authority-key revocation")
    expected_scope = {
        "scope_id": bundle.scope_id,
        "complete": bundle.scope_complete,
        "tenant_streams": [
            {"tenant_ref": tenant_ref, "stream_ref": stream_ref}
            for tenant_ref, stream_ref in bundle.scope_tenant_streams
        ],
    }
    if manifest["scope"] != expected_scope:
        raise TrustChainError("ARCA manifest scope does not exactly match authenticated bundle")

    entries = _parse_canonical_rotation_record(
        snapshot_entries_bytes, label="ARCA snapshot entries"
    )
    if not isinstance(entries, list):
        raise TrustChainError("ARCA snapshot entries must be a JSON array")
    try:
        entries_valid = verify_manifest_entries(manifest, entries)
    except AntiRollbackError as exc:
        raise TrustChainError(f"ARCA snapshot entries rejected: {exc}") from exc
    if not entries_valid:
        raise TrustChainError("ARCA manifest entries count, scope, or Merkle root mismatch")

    evidence = _parse_canonical_rotation_record(
        publication_evidence_bytes, label="ARCA publication evidence"
    )
    if not isinstance(evidence, Mapping):
        raise TrustChainError("ARCA publication evidence must be a JSON object")
    evidence_digest = arca_publication_evidence_digest(evidence)
    if evidence_digest != bundle.arca_publication_evidence_sha256:
        raise TrustChainError("ARCA publication evidence digest does not match authenticated bundle")
    receipt = evidence["receipt"]
    try:
        receipt_payload = verify_publication_receipt(
            receipt,
            expected_log_id=_identifier(expected_log_id, "expected_log_id"),
            expected_manifest_sha256=bundle.arca_manifest_sha256,
            expected_epoch=bundle.arca_epoch,
            trusted_key_registry=verified_policy.policy.log_key_registry,
        )
    except TransparencyLogError as exc:
        raise TrustChainError(f"ARCA publication receipt rejected: {exc}") from exc

    receipt_issued = _timestamp(receipt_payload["issued_at"], "ARCA receipt issued_at")
    if receipt_issued > now:
        raise TrustChainError("ARCA publication receipt is dated in the future")
    if receipt_issued < manifest_created:
        raise TrustChainError("ARCA publication receipt predates the signed manifest")

    consistency_verified = False
    proof = evidence["consistency_proof"]
    if previous_tree_head is None:
        if proof:
            raise TrustChainError("consistency proof cannot be applied without an external previous tree head")
    else:
        if not isinstance(previous_tree_head, Mapping) or set(previous_tree_head) != {
            "log_id", "tree_size", "tree_root_sha256"
        }:
            raise TrustChainError("external previous tree head has an invalid exact schema")
        if previous_tree_head["log_id"] != expected_log_id:
            raise TrustChainError("external previous tree head log identity mismatch")
        try:
            consistency_verified = verify_consistency_proof(
                previous_tree_head["tree_size"],
                receipt_payload["tree_size"],
                previous_tree_head["tree_root_sha256"],
                receipt_payload["tree_root_sha256"],
                proof,
            )
        except TransparencyLogError as exc:
            raise TrustChainError(f"ARCA transparency consistency rejected: {exc}") from exc
        if not consistency_verified:
            raise TrustChainError("ARCA transparency consistency proof is invalid")

    retention_result = None
    if evidence["protocol"] == ARCA_PUBLICATION_EVIDENCE_V2_PROTOCOL:
        if (
            trusted_retention_keys is None
            or expected_retention_authority_id is None
            or expected_retention_key_id is None
            or expected_retention_policy_id is None
            or minimum_retention_until is None
        ):
            raise TrustChainError(
                "v2 ARCA evidence requires externally pinned retention authority and minimum horizon"
            )
        retention_result = _verify_retention_attestation(
            evidence["retention_attestation"],
            trusted_retention_keys=trusted_retention_keys,
            expected_retention_authority_id=expected_retention_authority_id,
            expected_retention_key_id=expected_retention_key_id,
            expected_retention_policy_id=expected_retention_policy_id,
            manifest_sha256=bundle.arca_manifest_sha256,
            receipt=receipt,
            receipt_payload=receipt_payload,
            verification_time=verification_time,
            minimum_retention_until=minimum_retention_until,
        )

    revocation_status = enforce_bundle_revocations(
        chain,
        verified_policy,
        arca_key_id=arca_authority.arca_key_id,
        log_id=receipt_payload["log_id"],
        log_key_id=receipt_payload["log_key_id"],
        verification_time=verification_time,
    )

    return VerifiedARCAEvidence(
        arca_id=arca_authority.arca_id,
        arca_key_id=arca_authority.arca_key_id,
        epoch=bundle.arca_epoch,
        manifest_sha256=bundle.arca_manifest_sha256,
        publication_evidence_sha256=evidence_digest,
        log_id=receipt_payload["log_id"],
        log_key_id=receipt_payload["log_key_id"],
        tree_size=receipt_payload["tree_size"],
        tree_root_sha256=receipt_payload["tree_root_sha256"],
        consistency_verified=consistency_verified,
        retention_proven=False,
        scope_id=bundle.scope_id,
        entry_count=manifest["entry_count"],
        retention_attestation_verified=retention_result is not None,
        retention_until=retention_result.retention_until if retention_result else None,
        retention_policy_id=retention_result.retention_policy_id if retention_result else None,
        bundle_revocation_status=revocation_status,
    )



@dataclass(frozen=True, slots=True)
class VerifiedRotatedRootAnchoredTrustChain:
    """Full trust chain whose Root-of-Roots state was reconstructed from genesis."""

    root_of_roots: VerifiedRootOfRootsChain
    trust_chain: VerifiedRootAnchoredTrustChain


def verify_rotated_root_anchored_trust_chain(
    bundle_bytes: bytes | str,
    bundle_signature: str,
    authorization: Mapping[str, object] | bytes | str,
    authorization_signatures: Sequence[Mapping[str, object]] | bytes | str,
    root_transition_records: Sequence[tuple[bytes | str, bytes | str]],
    approver_transition_records: Sequence[tuple[bytes | str, bytes | str]],
    *,
    genesis_trust_anchor: RootOfRootsTrustAnchor,
    expected_ita_id: str,
    expected_authority_key_id: str,
    required_scope_id: str,
    verification_time: str,
    initial_approver_keys: Mapping[str, bytes],
    initial_approver_root_threshold: int,
    initial_approver_root_generation: int,
    minimum_root_threshold: int | None = None,
    minimum_approver_root_threshold: int = 1,
    previous_bundle_generation: int = 0,
    previous_bundle_sha256: str | None = None,
) -> VerifiedRotatedRootAnchoredTrustChain:
    """Verify Root-of-Roots rotations before authorizing the ITA and bundle.

    The genesis anchor is provisioned out of band. Root rotation records and
    detached signature arrays must be canonical JSON. Bundle root generation
    and digest are only expected commitments; the active root is reconstructed
    from genesis before it authorizes the ITA key.
    """
    if not isinstance(genesis_trust_anchor, RootOfRootsTrustAnchor):
        raise TrustChainError("an externally provisioned Root-of-Roots genesis anchor is required")
    bundle = parse_trust_state_bundle(bundle_bytes)
    if isinstance(authorization_signatures, (bytes, str)):
        parsed_authorization_signatures = _parse_canonical_rotation_record(
            authorization_signatures, label="ITA authorization signatures"
        )
        if not isinstance(parsed_authorization_signatures, list):
            raise TrustChainError("ITA authorization signatures must be a canonical JSON array")
        authorization_signatures = parsed_authorization_signatures
    elif not isinstance(authorization_signatures, Sequence):
        raise TrustChainError("ITA authorization signatures must be a sequence")
    min_root = (
        genesis_trust_anchor.minimum_threshold
        if minimum_root_threshold is None else
        _positive(minimum_root_threshold, "minimum_root_threshold")
    )
    if min_root < genesis_trust_anchor.minimum_threshold:
        raise TrustChainError("minimum Root-of-Roots threshold cannot weaken the genesis pin")

    parsed_records = []
    for index, record in enumerate(root_transition_records, start=1):
        if not isinstance(record, (tuple, list)) or len(record) != 2:
            raise TrustChainError(f"Root-of-Roots transition record {index} must contain payload and signatures")
        transition = _parse_canonical_rotation_record(
            record[0], label=f"Root-of-Roots transition {index}"
        )
        signatures = _parse_canonical_rotation_record(
            record[1], label=f"Root-of-Roots signatures {index}"
        )
        if not isinstance(transition, Mapping) or not isinstance(signatures, list):
            raise TrustChainError(f"Root-of-Roots transition record {index} has invalid JSON types")
        parsed_records.append((transition, signatures))

    try:
        verified_root = verify_root_of_roots_chain(
            parsed_records,
            root_id=genesis_trust_anchor.root_id,
            initial_signer_keys=dict(genesis_trust_anchor.keys),
            initial_root_threshold=genesis_trust_anchor.threshold,
            initial_generation=genesis_trust_anchor.generation,
            expected_generation=bundle["root_of_roots_generation"],
            expected_root_sha256=bundle["root_of_roots_sha256"],
            verification_time=verification_time,
            minimum_threshold=min_root,
        )
    except RootOfRootsRotationError as exc:
        raise TrustChainError(f"Root-of-Roots rotation chain rejected: {exc}") from exc

    active_anchor = RootOfRootsTrustAnchor(
        root_id=verified_root.root_id,
        generation=verified_root.generation,
        keys=dict(verified_root.signer_keys),
        threshold=verified_root.root_threshold,
        pinned_sha256=verified_root.root_sha256,
        minimum_threshold=min_root,
    )
    verified_chain = verify_root_anchored_trust_chain(
        bundle_bytes,
        bundle_signature,
        authorization,
        authorization_signatures,
        approver_transition_records,
        trust_anchor=active_anchor,
        expected_ita_id=expected_ita_id,
        expected_authority_key_id=expected_authority_key_id,
        required_scope_id=required_scope_id,
        verification_time=verification_time,
        initial_approver_keys=initial_approver_keys,
        initial_root_threshold=initial_approver_root_threshold,
        initial_approver_root_generation=initial_approver_root_generation,
        minimum_approver_root_threshold=minimum_approver_root_threshold,
        previous_bundle_generation=previous_bundle_generation,
        previous_bundle_sha256=previous_bundle_sha256,
    )
    authority_with_history = replace(
        verified_chain.bootstrap.authority,
        root_signer_ids=verified_root.signer_ids,
    )
    bootstrap_with_history = replace(
        verified_chain.bootstrap, authority=authority_with_history
    )
    verified_chain = replace(
        verified_chain, bootstrap=bootstrap_with_history
    )
    return VerifiedRotatedRootAnchoredTrustChain(
        root_of_roots=verified_root, trust_chain=verified_chain
    )

__all__ = [
    "ITA_AUTHORIZATION_PROTOCOL", "ITA_AUTHORIZATION_V2_PROTOCOL", "RootOfRootsTrustAnchor",
    "VerifiedITAAuthority", "VerifiedTrustChainBootstrap", "VerifiedApproverRootChain",
    "VerifiedRootAnchoredTrustChain", "VerifiedRootAnchoredTrustPolicy",
    "VerifiedRotatedRootAnchoredTrustChain",
    "TrustChainError", "root_of_roots_digest",
    "validate_ita_authorization", "ita_authorization_digest",
    "ita_authorization_signing_digest", "parse_ita_authorization",
    "verify_ita_authority_authorization", "verify_root_anchored_trust_bundle",
    "verify_approver_root_chain", "verify_root_anchored_trust_chain",
    "verify_rotated_root_anchored_trust_chain",
    "transparency_log_key_registry_digest", "verify_transparency_policy_for_chain",
    "ARCA_AUTHORIZATION_PROTOCOL", "ARCA_PUBLICATION_EVIDENCE_PROTOCOL",
    "ARCA_PUBLICATION_EVIDENCE_V2_PROTOCOL", "ARCA_RETENTION_ATTESTATION_PROTOCOL",
    "VerifiedARCAAuthority", "VerifiedARCAEvidence", "VerifiedRetentionAttestation",
    "VerifiedBundleRevocationStatus", "enforce_bundle_revocations",
    "verify_arca_authority_authorization", "arca_publication_evidence_digest",
    "arca_receipt_object_digest", "retention_attestation_signing_digest",
    "verify_arca_evidence_for_policy",
]
