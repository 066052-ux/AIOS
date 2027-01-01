from datetime import datetime, timedelta, timezone

import pytest

from aios_harness.provider_reconciliation import (
    ProviderEvidenceTrust,
    ProviderLookupResult,
    ProviderOperationOutcome,
)
from aios_harness.provider_ed25519 import (
    ProviderEd25519SignatureVerifier,
    provider_ed25519_signature_payload,
)


def _crypto():
    return pytest.importorskip("cryptography.hazmat.primitives.asymmetric.ed25519")


def _signed_observation(private_key, *, key_id="provider-key-1", observed_at=None):
    observed = observed_at or datetime.now(timezone.utc)
    unsigned = ProviderLookupResult(
        outcome=ProviderOperationOutcome.SUCCEEDED,
        provider_status_code="200",
        evidence_ref="opaque-receipt-7",
        adapter_identity="adapter:billing",
        observed_at=observed,
        evidence_digest="a" * 64,
        provider_operation_ref="provider-op:7",
        provider_key_id=key_id,
    )
    signature = private_key.sign(provider_ed25519_signature_payload(unsigned)).hex()
    return ProviderLookupResult(
        outcome=unsigned.outcome,
        provider_status_code=unsigned.provider_status_code,
        evidence_ref=unsigned.evidence_ref,
        adapter_identity=unsigned.adapter_identity,
        observed_at=unsigned.observed_at,
        evidence_digest=unsigned.evidence_digest,
        provider_operation_ref=unsigned.provider_operation_ref,
        provider_key_id=key_id,
        provider_signature=signature,
    )


def test_ed25519_verifies_provider_observation_and_returns_distinct_trust():
    ed = _crypto()
    private = ed.Ed25519PrivateKey.generate()
    public = private.public_key().public_bytes_raw()
    verifier = ProviderEd25519SignatureVerifier(
        public_keys={"provider-key-1": public}, verifier_identity="provider-verifier:prod",
    )
    result = verifier.verify(_signed_observation(private))
    assert result.trust is ProviderEvidenceTrust.PROVIDER_ED25519_AUTHENTICATED
    assert result.verifier_identity == "provider-verifier:prod"


def test_ed25519_rejects_tampered_payload():
    ed = _crypto()
    private = ed.Ed25519PrivateKey.generate()
    verifier = ProviderEd25519SignatureVerifier(
        public_keys={"provider-key-1": private.public_key().public_bytes_raw()},
        verifier_identity="provider-verifier:test",
    )
    signed = _signed_observation(private)
    tampered = ProviderLookupResult(
        outcome=ProviderOperationOutcome.FAILED,
        provider_status_code=signed.provider_status_code,
        evidence_ref=signed.evidence_ref,
        adapter_identity=signed.adapter_identity,
        observed_at=signed.observed_at,
        evidence_digest=signed.evidence_digest,
        provider_operation_ref=signed.provider_operation_ref,
        provider_key_id=signed.provider_key_id,
        provider_signature=signed.provider_signature,
    )
    with pytest.raises(ValueError, match="verification failed"):
        verifier.verify(tampered)


def test_ed25519_rejects_unknown_and_revoked_keys():
    ed = _crypto()
    private = ed.Ed25519PrivateKey.generate()
    public = private.public_key().public_bytes_raw()
    signed = _signed_observation(private)
    unknown = ProviderEd25519SignatureVerifier(
        public_keys={"other": public}, verifier_identity="verifier:test",
    )
    with pytest.raises(ValueError, match="not trusted"):
        unknown.verify(signed)
    revoked = ProviderEd25519SignatureVerifier(
        public_keys={"provider-key-1": public}, verifier_identity="verifier:test",
        revoked_key_ids=frozenset({"provider-key-1"}),
    )
    with pytest.raises(ValueError, match="revoked"):
        revoked.verify(signed)


def test_ed25519_rejects_stale_observation_and_invalid_key_size():
    ed = _crypto()
    private = ed.Ed25519PrivateKey.generate()
    with pytest.raises(ValueError, match="32 bytes"):
        ProviderEd25519SignatureVerifier(
            public_keys={"bad": b"short"}, verifier_identity="verifier:test",
        )
    verifier = ProviderEd25519SignatureVerifier(
        public_keys={"provider-key-1": private.public_key().public_bytes_raw()},
        verifier_identity="verifier:test",
    )
    stale = _signed_observation(private, observed_at=datetime.now(timezone.utc) - timedelta(minutes=10))
    with pytest.raises(ValueError, match="freshness"):
        verifier.verify(stale)


def test_ed25519_signature_cannot_be_replayed_across_operations():
    ed = _crypto()
    private = ed.Ed25519PrivateKey.generate()
    verifier = ProviderEd25519SignatureVerifier(
        public_keys={"provider-key-1": private.public_key().public_bytes_raw()},
        verifier_identity="verifier:test",
    )
    signed = _signed_observation(private)
    rebound = ProviderLookupResult(
        outcome=signed.outcome,
        provider_status_code=signed.provider_status_code,
        evidence_ref=signed.evidence_ref,
        adapter_identity=signed.adapter_identity,
        observed_at=signed.observed_at,
        evidence_digest=signed.evidence_digest,
        provider_operation_ref="provider-op:other",
        provider_key_id=signed.provider_key_id,
        provider_signature=signed.provider_signature,
    )
    with pytest.raises(ValueError, match="verification failed"):
        verifier.verify(rebound)
