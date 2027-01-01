from datetime import datetime, timezone
import hashlib
import hmac

import pytest

from aios_harness.contracts import SideEffectClass
from aios_harness.gateway import ToolGateway, ToolRegistry, ToolSpec, _tool_spec_digest, PermissionDecisionInvalid
from aios_harness.provider_reconciliation import (
    EvidenceVerificationResult,
    ProviderEvidenceTrust,
    ProviderHMACSignatureVerifier,
    ProviderLookupResult,
    ProviderOperationOutcome,
    ProviderVerifierTrustPolicy,
    SQLiteEvidenceReplayStore,
    provider_hmac_signature_payload,
)


def _signed_result(key, *, key_id="provider-key-v1", operation_ref="provider-op:hmac"):
    observed_at = datetime.now(timezone.utc)
    unsigned = ProviderLookupResult(
        outcome=ProviderOperationOutcome.SUCCEEDED,
        provider_status_code="settled",
        evidence_ref="provider-receipt:opaque-77",
        observed_at=observed_at,
        provider_operation_ref=operation_ref,
        provider_key_id=key_id,
    )
    signature = hmac.new(
        key, provider_hmac_signature_payload(unsigned), hashlib.sha256
    ).hexdigest()
    return ProviderLookupResult(
        outcome=unsigned.outcome,
        provider_status_code=unsigned.provider_status_code,
        evidence_ref=unsigned.evidence_ref,
        observed_at=observed_at,
        provider_key_id=key_id,
        provider_signature=signature,
    )


class ReadOnlyAdapter:
    def __init__(self, result):
        self.result = result
        self.invoke_calls = []

    def lookup_operation(self, provider_operation_ref):
        return self.result

    def invoke(self, call, *, timeout_seconds):
        self.invoke_calls.append(call)
        raise AssertionError("verification path must not invoke adapter")


def _gateway(adapter, verifier, store, policy):
    registry = ToolRegistry()
    spec = ToolSpec(
        "billing", "v2", "charge",
        {"type": "object", "properties": {}, "additionalProperties": False},
        side_effect_class=SideEffectClass.CONSEQUENTIAL,
    )
    registry.register(spec, adapter)
    gateway = ToolGateway(
        registry,
        permission_evaluator=type("Allow", (), {"evaluate": lambda self, request: None})(),
        evidence_verifier=verifier,
        evidence_replay_store=store,
        verifier_trust_policy=policy,
    )
    return gateway, spec


def test_provider_hmac_signature_authenticates_exact_operation_observation(tmp_path):
    key = b"k" * 32
    result = _signed_result(key)
    verifier = ProviderHMACSignatureVerifier(
        keys={"provider-key-v1": key},
        verifier_identity="verifier:hmac:v1",
    )
    store = SQLiteEvidenceReplayStore(str(tmp_path / "provider-hmac.sqlite"))
    policy = ProviderVerifierTrustPolicy(
        "verifier:hmac:v1",
        allowed_trust_levels=frozenset({ProviderEvidenceTrust.PROVIDER_HMAC_AUTHENTICATED}),
    )
    adapter = ReadOnlyAdapter(result)
    gateway, spec = _gateway(adapter, verifier, store, policy)
    try:
        verified = gateway.lookup_provider_operation(
            tool_name="billing", tool_version="v2", action="charge",
            tool_spec_digest=_tool_spec_digest(spec),
            provider_operation_ref="provider-op:hmac",
        )
        assert verified.evidence_trust is ProviderEvidenceTrust.PROVIDER_HMAC_AUTHENTICATED
        assert adapter.invoke_calls == []
    finally:
        store.close()


def test_provider_hmac_signature_rejects_tampered_status(tmp_path):
    key = b"k" * 32
    signed = _signed_result(key)
    tampered = ProviderLookupResult(
        outcome=signed.outcome,
        provider_status_code="reversed",
        evidence_ref=signed.evidence_ref,
        observed_at=signed.observed_at,
        provider_key_id=signed.provider_key_id,
        provider_signature=signed.provider_signature,
    )
    verifier = ProviderHMACSignatureVerifier(
        keys={"provider-key-v1": key},
        verifier_identity="verifier:hmac:v1",
    )
    with pytest.raises(ValueError, match="signature mismatch"):
        verifier.verify(
            ProviderLookupResult(
                outcome=tampered.outcome,
                provider_status_code=tampered.provider_status_code,
                evidence_ref=tampered.evidence_ref,
                observed_at=tampered.observed_at,
                provider_operation_ref="provider-op:hmac",
                provider_key_id=tampered.provider_key_id,
                provider_signature=tampered.provider_signature,
                adapter_identity="adapter:test",
                evidence_digest="a" * 64,
            )
        )


def test_provider_hmac_signature_rejects_revoked_and_unknown_keys():
    key = b"r" * 32
    result = _signed_result(key)
    observation = ProviderLookupResult(
        outcome=result.outcome,
        provider_status_code=result.provider_status_code,
        evidence_ref=result.evidence_ref,
        observed_at=result.observed_at,
        provider_operation_ref="provider-op:hmac",
        provider_key_id=result.provider_key_id,
        provider_signature=result.provider_signature,
        adapter_identity="adapter:test",
        evidence_digest="b" * 64,
    )
    revoked = ProviderHMACSignatureVerifier(
        keys={"provider-key-v1": key},
        verifier_identity="verifier:hmac:v1",
        revoked_key_ids=frozenset({"provider-key-v1"}),
    )
    with pytest.raises(ValueError, match="revoked"):
        revoked.verify(observation)
    unknown = ProviderHMACSignatureVerifier(
        keys={"other-key": b"x" * 32},
        verifier_identity="verifier:hmac:v1",
    )
    with pytest.raises(ValueError, match="not trusted"):
        unknown.verify(observation)


def test_provider_hmac_signature_key_rotation_accepts_new_key_id():
    old_key, new_key = b"o" * 32, b"n" * 32
    result = _signed_result(new_key, key_id="provider-key-v2")
    observation = ProviderLookupResult(
        outcome=result.outcome,
        provider_status_code=result.provider_status_code,
        evidence_ref=result.evidence_ref,
        observed_at=result.observed_at,
        provider_operation_ref="provider-op:hmac",
        provider_key_id=result.provider_key_id,
        provider_signature=result.provider_signature,
        adapter_identity="adapter:test",
        evidence_digest="c" * 64,
    )
    verifier = ProviderHMACSignatureVerifier(
        keys={"provider-key-v1": old_key, "provider-key-v2": new_key},
        verifier_identity="verifier:hmac:v1",
    )
    verified = verifier.verify(observation)
    assert verified.trust is ProviderEvidenceTrust.PROVIDER_HMAC_AUTHENTICATED


def test_provider_hmac_signature_rejects_short_secret():
    with pytest.raises(ValueError, match="at least 32 bytes"):
        ProviderHMACSignatureVerifier(
            keys={"provider-key-v1": b"short"},
            verifier_identity="verifier:hmac:v1",
        )
