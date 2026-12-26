"""F7E-B root-of-roots anchored ITA authority authorization primitives.

This first runtime slice authenticates an ITA signing key against an externally
pinned Root-of-Roots snapshot. It does not yet verify root rotations, approver
roots, trust policies, ARCA evidence, or persistent verifier state.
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
from kee.trust_authority_bundle import (
    VerifiedTrustStateBundle,
    parse_trust_state_bundle,
    verify_trust_state_bundle,
)

ITA_AUTHORIZATION_PROTOCOL = "kee.trust.ita.authority_authorization.v1"
ROOT_OF_ROOTS_DOMAIN = b"KEE:TRUST:ROOT_OF_ROOTS:V1\0"
ITA_AUTHORIZATION_DOMAIN = b"KEE:TRUST:ITA:AUTHORIZATION:V1\0"
ITA_AUTHORIZATION_SIGNATURE_DOMAIN = b"KEE:TRUST:ITA:AUTHORIZATION:SIGNATURE:V1\0"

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


__all__ = [
    "ITA_AUTHORIZATION_PROTOCOL", "RootOfRootsTrustAnchor",
    "VerifiedITAAuthority", "VerifiedTrustChainBootstrap", "TrustChainError", "root_of_roots_digest",
    "validate_ita_authorization", "ita_authorization_digest",
    "ita_authorization_signing_digest", "parse_ita_authorization",
    "verify_ita_authority_authorization", "verify_root_anchored_trust_bundle",
]
