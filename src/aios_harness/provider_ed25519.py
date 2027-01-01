"""Optional Ed25519 verification for provider observations.

Install with: pip install kee-engine[crypto]
Public keys must be provisioned out-of-band and bound to a provider identity.
"""
from __future__ import annotations

from datetime import datetime, timezone
import json
from math import isfinite

from .provider_reconciliation import (
    EvidenceVerificationResult,
    ProviderEvidenceTrust,
    ProviderLookupResult,
    ProviderOperationOutcome,
)


def provider_ed25519_signature_payload(observation: ProviderLookupResult) -> bytes:
    """Canonical, domain-separated payload signed by the provider's Ed25519 key."""
    if not isinstance(observation, ProviderLookupResult):
        raise ValueError("observation must be a ProviderLookupResult")
    if not isinstance(observation.provider_operation_ref, str) or not observation.provider_operation_ref.strip():
        raise ValueError("provider_operation_ref is required")
    if not isinstance(observation.provider_key_id, str) or not observation.provider_key_id.strip():
        raise ValueError("provider_key_id is required")
    if observation.observed_at is None:
        raise ValueError("observed_at is required")
    payload = {
        "domain": "AIOS-PROVIDER-OBSERVATION-ED25519-v1",
        "provider_operation_ref": observation.provider_operation_ref,
        "outcome": observation.outcome.value,
        "provider_status_code": observation.provider_status_code,
        "evidence_ref": observation.evidence_ref,
        "observed_at": observation.observed_at.astimezone(timezone.utc).isoformat(),
        "key_id": observation.provider_key_id,
    }
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


class ProviderEd25519SignatureVerifier:
    """Verify provider signatures against an explicitly provisioned public-key set.

    The cryptography package is optional and imported only when verification is
    configured. Missing support, unknown/revoked keys and invalid signatures
    fail closed; this verifier never falls back to HMAC.
    """

    def __init__(
        self,
        *,
        public_keys: dict[str, bytes],
        verifier_identity: str,
        revoked_key_ids: frozenset[str] = frozenset(),
        max_age_seconds: float = 300.0,
    ) -> None:
        if not isinstance(public_keys, dict) or not public_keys:
            raise ValueError("public_keys must be a non-empty key-id mapping")
        if not isinstance(verifier_identity, str) or not verifier_identity.strip():
            raise ValueError("verifier_identity must be a non-empty string")
        if not isinstance(revoked_key_ids, frozenset):
            raise ValueError("revoked_key_ids must be a frozenset")
        if any(not isinstance(key_id, str) or not key_id.strip() for key_id in revoked_key_ids):
            raise ValueError("revoked key ids must be non-empty strings")
        if isinstance(max_age_seconds, bool) or not isinstance(max_age_seconds, (int, float)) or not isfinite(max_age_seconds) or max_age_seconds <= 0:
            raise ValueError("max_age_seconds must be finite and positive")
        normalized: dict[str, bytes] = {}
        for key_id, key in public_keys.items():
            if not isinstance(key_id, str) or not key_id.strip():
                raise ValueError("public key ids must be non-empty strings")
            if not isinstance(key, bytes) or len(key) != 32:
                raise ValueError("Ed25519 public keys must contain exactly 32 bytes")
            normalized[key_id] = bytes(key)
        try:
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        except ImportError as exc:
            raise RuntimeError("Ed25519 support requires the optional 'crypto' extra") from exc
        self._public_keys = {
            key_id: Ed25519PublicKey.from_public_bytes(key)
            for key_id, key in normalized.items()
        }
        self._verifier_identity = verifier_identity
        self._revoked_key_ids = revoked_key_ids
        self._max_age_seconds = float(max_age_seconds)

    def verify(self, observation: ProviderLookupResult) -> EvidenceVerificationResult:
        payload = provider_ed25519_signature_payload(observation)
        key_id = observation.provider_key_id
        if key_id in self._revoked_key_ids:
            raise ValueError("provider Ed25519 key is revoked")
        public_key = self._public_keys.get(key_id)
        if public_key is None:
            raise ValueError("provider Ed25519 key is not trusted")
        signature_hex = observation.provider_signature
        if (
            not isinstance(signature_hex, str)
            or len(signature_hex) != 128
            or any(char not in "0123456789abcdef" for char in signature_hex)
        ):
            raise ValueError("provider Ed25519 signature must be 64-byte lowercase hex")
        if not isinstance(observation.evidence_digest, str) or len(observation.evidence_digest) != 64:
            raise ValueError("provider evidence digest is missing or invalid")
        if not isinstance(observation.adapter_identity, str) or not observation.adapter_identity.strip():
            raise ValueError("adapter identity is missing")
        now = datetime.now(timezone.utc)
        age = (now - observation.observed_at.astimezone(timezone.utc)).total_seconds()
        if age < -5 or age > self._max_age_seconds:
            raise ValueError("provider observation is outside the freshness window")
        try:
            public_key.verify(bytes.fromhex(signature_hex), payload)
        except Exception as exc:
            raise ValueError("provider Ed25519 signature verification failed") from exc
        return EvidenceVerificationResult(
            trust=ProviderEvidenceTrust.PROVIDER_ED25519_AUTHENTICATED,
            verifier_identity=self._verifier_identity,
            verified_at=now,
            evidence_digest=observation.evidence_digest,
            provider_operation_ref=observation.provider_operation_ref,
            adapter_identity=observation.adapter_identity,
            observed_at=observation.observed_at,
        )
