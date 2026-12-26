"""F7E-A canonical Independent Trust Authority bundle primitives.

This module validates and verifies a signed trust-state snapshot against an
out-of-band pinned ITA authority key. It does not establish the root-of-roots
authorization chain, persist verifier high-water state, or provide production
key custody or trusted time.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from hashlib import sha256
import re
from typing import Mapping

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from kee.anchor_protocol import canonical_json, strict_json_loads, AnchorProtocolError

TRUST_BUNDLE_PROTOCOL = "kee.trust.ita.bundle.v1"
TRUST_BUNDLE_DIGEST_DOMAIN = b"KEE:TRUST:ITA:BUNDLE:DIGEST:V1\0"
TRUST_BUNDLE_SIGNATURE_DOMAIN = b"KEE:TRUST:ITA:BUNDLE:SIGNATURE:V1\0"
TRUST_BUNDLE_SIGNATURE_ALGORITHM = "Ed25519"
TRUST_BUNDLE_CANONICALIZATION = "kee-canonical-json-v1"

_BUNDLE_FIELDS = frozenset({
    "protocol", "schema_version", "ita_id", "authority_key_id",
    "generation", "previous_bundle_sha256",
    "root_of_roots_generation", "root_of_roots_sha256",
    "approver_root_generation", "approver_root_sha256",
    "policy_id", "policy_sequence", "policy_sha256",
    "log_key_registry_sha256",
    "arca_id", "arca_key_id", "arca_epoch", "arca_manifest_sha256",
    "arca_publication_evidence_sha256",
    "issued_at", "expires_at", "scope", "algorithms", "revocations",
    "audit_change_sha256",
})
_SCOPE_FIELDS = frozenset({"scope_id", "complete", "tenant_streams"})
_SCOPE_ENTRY_FIELDS = frozenset({"tenant_ref", "stream_ref"})
_ALGORITHM_FIELDS = frozenset({"digest", "signature", "canonicalization"})
_REVOCATION_FIELDS = frozenset({
    "object_type", "object_id", "revoked_at", "reason_sha256",
})
_REVOCATION_TYPES = frozenset({
    "ita_authority_key", "root_of_roots_key", "approver_key",
    "trust_policy", "transparency_log_key", "arca_key",
})
_HEX = frozenset("0123456789abcdef")


class TrustBundleError(ValueError):
    """Malformed, unauthorized, stale, or conflicting trust-state bundle."""


class TrustBundleSignatureError(TrustBundleError):
    """Trust-state bundle signature verification failed."""


def _identifier(value: object, field: str) -> str:
    if (not isinstance(value, str) or not value.strip() or len(value) > 256
            or any(ord(char) < 32 or ord(char) == 127 for char in value)):
        raise TrustBundleError(f"{field} must be a valid identifier")
    try:
        value.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        raise TrustBundleError(f"{field} contains invalid Unicode") from exc
    return value


def _positive(value: object, field: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise TrustBundleError(f"{field} must be an integer >= 1")
    return value


def _digest(value: object, field: str, *, nullable: bool = False) -> str | None:
    if nullable and value is None:
        return None
    if (not isinstance(value, str) or len(value) != 64
            or any(char not in _HEX for char in value)):
        raise TrustBundleError(f"{field} must be lowercase SHA-256 hex")
    return value


def _timestamp(value: object, field: str) -> datetime:
    if (not isinstance(value, str)
             or not re.fullmatch(
                r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{6})?Z", value
            )):
        raise TrustBundleError(f"{field} must be canonical UTC seconds or six-digit fractional seconds")
    try:
        parsed = datetime.fromisoformat(value[:-1] + "+00:00")
    except ValueError as exc:
        raise TrustBundleError(f"{field} must be a valid ISO-8601 UTC timestamp") from exc
    if parsed.tzinfo is None or parsed.utcoffset() != timezone.utc.utcoffset(parsed):
        raise TrustBundleError(f"{field} must be UTC")
    return parsed


def _validate_scope(scope: object) -> dict[str, object]:
    if not isinstance(scope, Mapping) or set(scope) != _SCOPE_FIELDS:
        raise TrustBundleError("scope has an invalid exact schema")
    value = dict(scope)
    _identifier(value["scope_id"], "scope_id")
    if not isinstance(value["complete"], bool):
        raise TrustBundleError("scope.complete must be boolean")
    pairs = value["tenant_streams"]
    if not isinstance(pairs, list):
        raise TrustBundleError("scope.tenant_streams must be a list")
    normalized = []
    for pair in pairs:
        if not isinstance(pair, Mapping) or set(pair) != _SCOPE_ENTRY_FIELDS:
            raise TrustBundleError("scope tenant/stream entry has an invalid exact schema")
        normalized.append({
            "tenant_ref": _identifier(pair["tenant_ref"], "tenant_ref"),
            "stream_ref": _identifier(pair["stream_ref"], "stream_ref"),
        })
    keys = [(item["tenant_ref"], item["stream_ref"]) for item in normalized]
    if keys != sorted(keys):
        raise TrustBundleError("scope tenant/stream entries must be sorted")
    if len(keys) != len(set(keys)):
        raise TrustBundleError("scope contains duplicate tenant/stream entries")
    value["tenant_streams"] = normalized
    return value


def _validate_algorithms(algorithms: object) -> dict[str, object]:
    if not isinstance(algorithms, Mapping) or set(algorithms) != _ALGORITHM_FIELDS:
        raise TrustBundleError("algorithms has an invalid exact schema")
    value = dict(algorithms)
    expected = {
        "digest": "SHA-256",
        "signature": TRUST_BUNDLE_SIGNATURE_ALGORITHM,
        "canonicalization": TRUST_BUNDLE_CANONICALIZATION,
    }
    if value != expected:
        raise TrustBundleError("unsupported trust bundle algorithm profile")
    return value


def _validate_revocations(revocations: object) -> list[dict[str, object]]:
    if not isinstance(revocations, list):
        raise TrustBundleError("revocations must be a list")
    normalized = []
    for record in revocations:
        if not isinstance(record, Mapping) or set(record) != _REVOCATION_FIELDS:
            raise TrustBundleError("revocation record has an invalid exact schema")
        item = dict(record)
        if not isinstance(item["object_type"], str) or item["object_type"] not in _REVOCATION_TYPES:
            raise TrustBundleError("revocation object_type is unsupported")
        _identifier(item["object_id"], "revocation.object_id")
        _timestamp(item["revoked_at"], "revocation.revoked_at")
        _digest(item["reason_sha256"], "revocation.reason_sha256")
        normalized.append(item)
    keys = [(item["object_type"], item["object_id"]) for item in normalized]
    if keys != sorted(keys):
        raise TrustBundleError("revocations must be sorted by object type and id")
    if len(keys) != len(set(keys)):
        raise TrustBundleError("duplicate revocation record")
    return normalized


def validate_trust_state_bundle(bundle: Mapping[str, object]) -> dict[str, object]:
    """Validate exact F7E-A schema and return a detached normalized dictionary."""
    if not isinstance(bundle, Mapping) or set(bundle) != _BUNDLE_FIELDS:
        raise TrustBundleError("trust bundle has an invalid exact schema")
    value = dict(bundle)
    if value["protocol"] != TRUST_BUNDLE_PROTOCOL:
        raise TrustBundleError("unsupported trust bundle protocol")
    if isinstance(value["schema_version"], bool) or value["schema_version"] != 1:
        raise TrustBundleError("unsupported trust bundle schema version")
    for field in ("ita_id", "authority_key_id", "policy_id", "arca_id", "arca_key_id"):
        _identifier(value[field], field)
    generation = _positive(value["generation"], "generation")
    previous = _digest(value["previous_bundle_sha256"], "previous_bundle_sha256", nullable=True)
    if (generation == 1) != (previous is None):
        raise TrustBundleError("bundle predecessor does not match generation")
    for field in (
        "root_of_roots_generation", "approver_root_generation",
        "policy_sequence", "arca_epoch",
    ):
        _positive(value[field], field)
    for field in (
        "root_of_roots_sha256", "approver_root_sha256", "policy_sha256",
        "log_key_registry_sha256", "arca_manifest_sha256",
        "arca_publication_evidence_sha256", "audit_change_sha256",
    ):
        _digest(value[field], field)
    issued = _timestamp(value["issued_at"], "issued_at")
    expires = _timestamp(value["expires_at"], "expires_at")
    if expires <= issued:
        raise TrustBundleError("expires_at must be later than issued_at")
    value["scope"] = _validate_scope(value["scope"])
    value["algorithms"] = _validate_algorithms(value["algorithms"])
    value["revocations"] = _validate_revocations(value["revocations"])
    try:
        canonical_json(value)
    except AnchorProtocolError as exc:
        raise TrustBundleError("trust bundle cannot be canonically encoded") from exc
    return value


def trust_state_bundle_digest(bundle: Mapping[str, object]) -> str:
    """Return the domain-separated SHA-256 identity digest of a valid bundle."""
    value = validate_trust_state_bundle(bundle)
    return sha256(TRUST_BUNDLE_DIGEST_DOMAIN + canonical_json(value)).hexdigest()


def trust_state_bundle_signing_digest(bundle: Mapping[str, object]) -> bytes:
    """Return the distinct 32-byte Ed25519 signing digest for a valid bundle."""
    value = validate_trust_state_bundle(bundle)
    return sha256(TRUST_BUNDLE_SIGNATURE_DOMAIN + canonical_json(value)).digest()


def parse_trust_state_bundle(raw: str | bytes) -> dict[str, object]:
    """Parse strict UTF-8 JSON and require byte-for-byte canonical representation."""
    try:
        parsed = strict_json_loads(raw)
    except (AnchorProtocolError, TypeError) as exc:
        raise TrustBundleError(f"invalid trust bundle JSON: {exc}") from exc
    value = validate_trust_state_bundle(parsed)
    raw_bytes = raw.encode("utf-8") if isinstance(raw, str) else raw
    if not isinstance(raw_bytes, bytes) or canonical_json(value) != raw_bytes:
        raise TrustBundleError("trust bundle JSON is not canonical")
    return value


@dataclass(frozen=True, slots=True)
class VerifiedTrustStateBundle:
    ita_id: str
    generation: int
    bundle_sha256: str
    root_of_roots_generation: int
    root_of_roots_sha256: str
    approver_root_generation: int
    approver_root_sha256: str
    policy_id: str
    policy_sequence: int
    policy_sha256: str
    log_key_registry_sha256: str
    arca_id: str
    arca_key_id: str
    arca_epoch: int
    arca_manifest_sha256: str
    arca_publication_evidence_sha256: str
    issued_at: str
    expires_at: str
    scope_id: str
    scope_complete: bool
    scope_tenant_streams: tuple[tuple[str, str], ...] = ()
    revocations: tuple[tuple[str, str, str, str], ...] = ()


def verify_trust_state_bundle(
    bundle: Mapping[str, object],
    signature: str,
    *,
    expected_ita_id: str,
    expected_authority_key_id: str,
    pinned_authority_public_key: bytes,
    previous_generation: int = 0,
    previous_bundle_sha256: str | None = None,
    verification_time: str,
) -> VerifiedTrustStateBundle:
    """Verify a bundle using an out-of-band pinned ITA key and external high-water.

    This verifies only the pinned authority signature and bundle chain position.
    Authorization of that authority key under the root-of-roots is a later F7E-B
    responsibility. High-water arguments must come from independently protected
    verifier state, not from the bundle or ITA response.
    """
    value = validate_trust_state_bundle(bundle)
    expected_ita_id = _identifier(expected_ita_id, "expected_ita_id")
    if value["ita_id"] != expected_ita_id:
        raise TrustBundleError("unexpected ITA identity")
    expected_authority_key_id = _identifier(expected_authority_key_id, "expected_authority_key_id")
    if value["authority_key_id"] != expected_authority_key_id:
        raise TrustBundleError("unexpected ITA authority key identity")
    if not isinstance(pinned_authority_public_key, bytes) or len(pinned_authority_public_key) != 32:
        raise TrustBundleError("pinned ITA Ed25519 public key must be 32 bytes")
    if (isinstance(previous_generation, bool) or not isinstance(previous_generation, int)
            or previous_generation < 0):
        raise TrustBundleError("previous_generation must be an integer >= 0")
    previous = _digest(previous_bundle_sha256, "previous_bundle_sha256", nullable=True)
    generation = value["generation"]
    if previous_generation == 0:
        if generation != 1:
            raise TrustBundleError("trust bundle generation rollback or gap detected")
        if previous is not None or value["previous_bundle_sha256"] is not None:
            raise TrustBundleError("initial trust bundle must not have a predecessor")
    else:
        if previous is None:
            raise TrustBundleError("previous bundle digest is required")
        if generation != previous_generation + 1:
            raise TrustBundleError("trust bundle generation rollback or gap detected")
        if value["previous_bundle_sha256"] != previous:
            raise TrustBundleError("trust bundle predecessor digest mismatch")
    now = _timestamp(verification_time, "verification_time")
    if now < _timestamp(value["issued_at"], "issued_at"):
        raise TrustBundleError("trust bundle is not yet valid")
    if now >= _timestamp(value["expires_at"], "expires_at"):
        raise TrustBundleError("trust bundle has expired")
    if (not isinstance(signature, str) or len(signature) != 128
            or any(char not in _HEX for char in signature)):
        raise TrustBundleSignatureError("trust bundle signature must be 64-byte lowercase hex")
    try:
        Ed25519PublicKey.from_public_bytes(pinned_authority_public_key).verify(
            bytes.fromhex(signature), trust_state_bundle_signing_digest(value)
        )
    except (InvalidSignature, ValueError) as exc:
        raise TrustBundleSignatureError("trust bundle signature verification failed") from exc
    return VerifiedTrustStateBundle(
        ita_id=value["ita_id"], generation=generation,
        bundle_sha256=trust_state_bundle_digest(value),
        root_of_roots_generation=value["root_of_roots_generation"],
        root_of_roots_sha256=value["root_of_roots_sha256"],
        approver_root_generation=value["approver_root_generation"],
        approver_root_sha256=value["approver_root_sha256"],
        policy_id=value["policy_id"], policy_sequence=value["policy_sequence"],
        policy_sha256=value["policy_sha256"],
        log_key_registry_sha256=value["log_key_registry_sha256"],
        arca_id=value["arca_id"], arca_key_id=value["arca_key_id"],
        arca_epoch=value["arca_epoch"],
        arca_manifest_sha256=value["arca_manifest_sha256"],
        arca_publication_evidence_sha256=value["arca_publication_evidence_sha256"],
        issued_at=value["issued_at"], expires_at=value["expires_at"],
        scope_id=value["scope"]["scope_id"],
        scope_complete=value["scope"]["complete"],
        scope_tenant_streams=tuple(
            (item["tenant_ref"], item["stream_ref"])
            for item in value["scope"]["tenant_streams"]
        ),
        revocations=tuple(
            (
                item["object_type"], item["object_id"],
                item["revoked_at"], item["reason_sha256"],
            )
            for item in value["revocations"]
        ),
    )


__all__ = [
    "TRUST_BUNDLE_PROTOCOL", "TRUST_BUNDLE_DIGEST_DOMAIN",
    "TRUST_BUNDLE_SIGNATURE_DOMAIN", "TRUST_BUNDLE_SIGNATURE_ALGORITHM",
    "TRUST_BUNDLE_CANONICALIZATION", "TrustBundleError",
    "TrustBundleSignatureError", "VerifiedTrustStateBundle",
    "validate_trust_state_bundle", "trust_state_bundle_digest",
    "trust_state_bundle_signing_digest", "parse_trust_state_bundle",
    "verify_trust_state_bundle",
]
