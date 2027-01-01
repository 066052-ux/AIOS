from datetime import datetime, timezone
import hashlib
import hmac

import pytest

from aios_harness.provider_reconciliation import (
    BusinessOutcome,
    BusinessOutcomeEvidence,
    BusinessOutcomeHMACVerifier,
    business_outcome_signature_payload,
)


def _signed_business_evidence(key, *, outcome=BusinessOutcome.CONFIRMED_SUCCESS,
                              subject_ref="invoice:INV-100", key_id="ledger-key-v1"):
    observed_at = datetime.now(timezone.utc)
    unsigned = BusinessOutcomeEvidence(
        outcome=outcome,
        source_identity="finance-ledger",
        subject_ref=subject_ref,
        observed_at=observed_at,
        key_id=key_id,
        signature="0" * 64,
    )
    signature = hmac.new(
        key,
        business_outcome_signature_payload(
            unsigned, provider_operation_ref="provider-op:business-100"
        ),
        hashlib.sha256,
    ).hexdigest()
    return BusinessOutcomeEvidence(
        outcome=outcome,
        source_identity=unsigned.source_identity,
        subject_ref=subject_ref,
        observed_at=observed_at,
        key_id=key_id,
        signature=signature,
    )


def test_independent_business_outcome_evidence_is_authenticated_and_bound():
    key = b"l" * 32
    evidence = _signed_business_evidence(key)
    verifier = BusinessOutcomeHMACVerifier(
        keys={"ledger-key-v1": key},
        verifier_identity="business-verifier:finance-v1",
    )
    result = verifier.verify(
        evidence, provider_operation_ref="provider-op:business-100"
    )
    assert result.outcome is BusinessOutcome.CONFIRMED_SUCCESS
    assert result.source_identity == "finance-ledger"
    assert result.observed_at == evidence.observed_at
    assert result.provider_operation_ref_digest == hashlib.sha256(
        b"provider-op:business-100"
    ).hexdigest()
    assert result.subject_ref_digest == hashlib.sha256(
        b"invoice:INV-100"
    ).hexdigest()
    assert result.evidence_digest


def test_business_outcome_signature_rejects_changed_provider_operation():
    key = b"l" * 32
    evidence = _signed_business_evidence(key)
    verifier = BusinessOutcomeHMACVerifier(
        keys={"ledger-key-v1": key},
        verifier_identity="business-verifier:finance-v1",
    )
    with pytest.raises(ValueError, match="signature mismatch"):
        verifier.verify(evidence, provider_operation_ref="provider-op:other")


def test_business_outcome_signature_rejects_tampered_business_outcome():
    key = b"l" * 32
    evidence = _signed_business_evidence(key)
    tampered = BusinessOutcomeEvidence(
        outcome=BusinessOutcome.CONFIRMED_FAILURE,
        source_identity=evidence.source_identity,
        subject_ref=evidence.subject_ref,
        observed_at=evidence.observed_at,
        key_id=evidence.key_id,
        signature=evidence.signature,
    )
    verifier = BusinessOutcomeHMACVerifier(
        keys={"ledger-key-v1": key},
        verifier_identity="business-verifier:finance-v1",
    )
    with pytest.raises(ValueError, match="signature mismatch"):
        verifier.verify(tampered, provider_operation_ref="provider-op:business-100")


def test_business_outcome_verifier_rejects_revoked_or_unknown_key():
    key = b"l" * 32
    evidence = _signed_business_evidence(key)
    revoked = BusinessOutcomeHMACVerifier(
        keys={"ledger-key-v1": key},
        verifier_identity="business-verifier:finance-v1",
        revoked_key_ids=frozenset({"ledger-key-v1"}),
    )
    with pytest.raises(ValueError, match="revoked"):
        revoked.verify(evidence, provider_operation_ref="provider-op:business-100")
    unknown = BusinessOutcomeHMACVerifier(
        keys={"other-key": b"x" * 32},
        verifier_identity="business-verifier:finance-v1",
    )
    with pytest.raises(ValueError, match="not trusted"):
        unknown.verify(evidence, provider_operation_ref="provider-op:business-100")


def test_business_outcome_evidence_rejects_unassessed_provider_observation():
    with pytest.raises(ValueError, match="confirmed outcome"):
        BusinessOutcomeEvidence(
            outcome=BusinessOutcome.NOT_ASSESSED,
            source_identity="provider-adapter",
            subject_ref="invoice:INV-100",
            observed_at=datetime.now(timezone.utc),
            key_id="ledger-key-v1",
            signature="0" * 64,
        )


def test_business_outcome_hmac_rejects_short_key():
    with pytest.raises(ValueError, match="at least 32 bytes"):
        BusinessOutcomeHMACVerifier(
            keys={"ledger-key-v1": b"short"},
            verifier_identity="business-verifier:finance-v1",
        )


def test_business_outcome_verifier_rejects_stale_evidence():
    from datetime import timedelta

    key = b"l" * 32
    evidence = _signed_business_evidence(key)
    stale = BusinessOutcomeEvidence(
        outcome=evidence.outcome,
        source_identity=evidence.source_identity,
        subject_ref=evidence.subject_ref,
        observed_at=evidence.observed_at - timedelta(minutes=10),
        key_id=evidence.key_id,
        signature=evidence.signature,
    )
    verifier = BusinessOutcomeHMACVerifier(
        keys={"ledger-key-v1": key},
        verifier_identity="business-verifier:finance-v1",
    )
    with pytest.raises(ValueError, match="freshness"):
        verifier.verify(stale, provider_operation_ref="provider-op:business-100")
