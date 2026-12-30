from __future__ import annotations

import pytest

from aios_harness.contracts import SideEffectClass
from aios_harness.gateway import (
    PermissionUnavailable, PermissionDecisionInvalid, ToolGateway, ToolRegistry,
    ToolSpec, _tool_spec_digest,
)
from aios_harness.provider_reconciliation import (
    ProviderLookupResult, ProviderOperationOutcome,
)


class AllowAll:
    def evaluate(self, request):
        raise AssertionError("provider lookup must not evaluate or execute a tool request")


class LookupAdapter:
    def __init__(self, result=None):
        self.result = result or ProviderLookupResult(ProviderOperationOutcome.PENDING)
        self.lookup_calls = []
        self.invoke_calls = []

    def lookup_operation(self, provider_operation_ref):
        self.lookup_calls.append(provider_operation_ref)
        return self.result

    def invoke(self, call, *, timeout_seconds):
        self.invoke_calls.append(call)
        raise AssertionError("provider lookup must never invoke the adapter")


def _gateway(adapter, *, evidence_verifier=None):
    registry = ToolRegistry()
    spec = ToolSpec(
        "billing", "v2", "charge",
        {"type": "object", "properties": {"amount": {"type": "number"}},
         "required": ["amount"], "additionalProperties": False},
        side_effect_class=SideEffectClass.CONSEQUENTIAL,
    )
    registry.register(spec, adapter)
    return ToolGateway(registry, AllowAll(), evidence_verifier=evidence_verifier), spec


def test_provider_lookup_is_typed_read_only_and_bound_to_exact_tool_spec():
    adapter = LookupAdapter()
    gateway, spec = _gateway(adapter)

    result = gateway.lookup_provider_operation(
        tool_name="billing", tool_version="v2", action="charge",
        tool_spec_digest=_tool_spec_digest(spec),
        provider_operation_ref="provider-op:opaque-123",
    )

    assert result.outcome is ProviderOperationOutcome.PENDING
    assert adapter.lookup_calls == ["provider-op:opaque-123"]
    assert adapter.invoke_calls == []


def test_provider_lookup_rejects_tool_spec_fingerprint_mismatch():
    adapter = LookupAdapter()
    gateway, _ = _gateway(adapter)

    with pytest.raises(PermissionDecisionInvalid):
        gateway.lookup_provider_operation(
            tool_name="billing", tool_version="v2", action="charge",
            tool_spec_digest="0" * 64, provider_operation_ref="provider-op:1",
        )

    assert adapter.lookup_calls == []
    assert adapter.invoke_calls == []


def test_provider_lookup_fails_closed_when_adapter_has_no_lookup_capability():
    class InvokeOnly:
        def invoke(self, call, *, timeout_seconds):
            raise AssertionError("must not invoke")

    gateway, spec = _gateway(InvokeOnly())

    with pytest.raises(PermissionUnavailable):
        gateway.lookup_provider_operation(
            tool_name="billing", tool_version="v2", action="charge",
            tool_spec_digest=_tool_spec_digest(spec), provider_operation_ref="provider-op:1",
        )


def test_provider_lookup_rejects_untyped_adapter_response():
    adapter = LookupAdapter(result="SUCCEEDED")
    gateway, spec = _gateway(adapter)

    with pytest.raises(PermissionDecisionInvalid):
        gateway.lookup_provider_operation(
            tool_name="billing", tool_version="v2", action="charge",
            tool_spec_digest=_tool_spec_digest(spec), provider_operation_ref="provider-op:1",
        )

    assert adapter.invoke_calls == []


def test_gateway_stamps_unverified_evidence_provenance_and_digest():
    from aios_harness.provider_reconciliation import ProviderEvidenceTrust

    adapter = LookupAdapter(ProviderLookupResult(
        ProviderOperationOutcome.SUCCEEDED,
        provider_status_code="200",
        evidence_ref="provider://opaque/operation-7",
        evidence_trust=ProviderEvidenceTrust.PROVIDER_SIGNED,
    ))
    gateway, spec = _gateway(adapter)

    result = gateway.lookup_provider_operation(
        tool_name="billing", tool_version="v2", action="charge",
        tool_spec_digest=_tool_spec_digest(spec),
        provider_operation_ref="provider-op:opaque-123",
    )

    assert result.evidence_trust is ProviderEvidenceTrust.UNVERIFIED
    assert result.adapter_identity.endswith(".LookupAdapter")
    assert result.observed_at is not None and result.observed_at.tzinfo is not None
    assert len(result.evidence_digest) == 64
    assert result.evidence_ref == "provider://opaque/operation-7"


def test_provider_lookup_never_treats_opaque_evidence_ref_as_business_verification():
    from aios_harness.provider_reconciliation import ProviderEvidenceTrust

    adapter = LookupAdapter(ProviderLookupResult(
        ProviderOperationOutcome.SUCCEEDED, evidence_ref="https://provider.invalid/receipt/123",
    ))
    gateway, spec = _gateway(adapter)
    result = gateway.lookup_provider_operation(
        tool_name="billing", tool_version="v2", action="charge",
        tool_spec_digest=_tool_spec_digest(spec), provider_operation_ref="provider-op:1",
    )

    assert result.outcome is ProviderOperationOutcome.SUCCEEDED
    assert result.evidence_trust is ProviderEvidenceTrust.UNVERIFIED
    assert result.evidence_ref is not None
    assert result.evidence_digest is not None


def test_only_independent_verifier_can_upgrade_provider_evidence_trust():
    from aios_harness.provider_reconciliation import ProviderEvidenceTrust

    class IndependentVerifier:
        def __init__(self):
            self.observations = []

        def verify(self, observation):
            self.observations.append(observation)
            assert observation.evidence_trust is ProviderEvidenceTrust.UNVERIFIED
            assert observation.adapter_identity.endswith(".LookupAdapter")
            return ProviderEvidenceTrust.EXTERNALLY_VERIFIED

    verifier = IndependentVerifier()
    adapter = LookupAdapter(ProviderLookupResult(
        ProviderOperationOutcome.SUCCEEDED,
        evidence_trust=ProviderEvidenceTrust.PROVIDER_SIGNED,
    ))
    gateway, spec = _gateway(adapter, evidence_verifier=verifier)
    result = gateway.lookup_provider_operation(
        tool_name="billing", tool_version="v2", action="charge",
        tool_spec_digest=_tool_spec_digest(spec), provider_operation_ref="provider-op:1",
    )
    assert result.evidence_trust is ProviderEvidenceTrust.EXTERNALLY_VERIFIED
    assert len(verifier.observations) == 1
    assert adapter.invoke_calls == []


def test_invalid_independent_verifier_result_fails_closed():
    class InvalidVerifier:
        def verify(self, observation):
            return "EXTERNALLY_VERIFIED"

    adapter = LookupAdapter(ProviderLookupResult(ProviderOperationOutcome.SUCCEEDED))
    gateway, spec = _gateway(adapter, evidence_verifier=InvalidVerifier())
    with pytest.raises(PermissionDecisionInvalid):
        gateway.lookup_provider_operation(
            tool_name="billing", tool_version="v2", action="charge",
            tool_spec_digest=_tool_spec_digest(spec), provider_operation_ref="provider-op:1",
        )
    assert adapter.invoke_calls == []
