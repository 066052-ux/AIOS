from dataclasses import replace

import pytest

from aios_harness.approval import ApprovalService, InMemoryApprovalStore
from aios_harness.contracts import SideEffectClass, ToolOutcome
from aios_harness.gateway import (
    AdapterResult, ApprovalRequired, PermissionDecisionInvalid, PermissionEffect,
    PreparedToolCall, ToolGateway, ToolRegistry, ToolRequest, ToolSpec,
)
from aios_harness.gateway import PermissionDecision
from tests.test_agent_harness_h003 import (
    ApprovalPolicy, FakeAdapter, SCHEMA, decision_for, make_request,
)


class AuthorizedApprover:
    def can_approve(self, actor_ref, record):
        return actor_ref == "approver:1"

    def can_revoke(self, actor_ref, record):
        return actor_ref == "approver:1"


def make_consequential_gateway(approval_service, adapter=None):
    registry = ToolRegistry()
    spec = ToolSpec(
        "crm", "v1", "update_customer", SCHEMA,
        side_effect_class=SideEffectClass.CONSEQUENTIAL,
    )
    adapter = adapter or FakeAdapter()
    registry.register(spec, adapter)
    return ToolGateway(registry, ApprovalPolicy(), approval_verifier=approval_service), adapter


def test_prepare_returns_exact_authorization_without_calling_adapter():
    approvals = ApprovalService(AuthorizedApprover(), store=InMemoryApprovalStore())
    gateway, adapter = make_consequential_gateway(approvals)
    request = make_request(action="update_customer", idempotency_key="idem:1")

    prepared = gateway.prepare(request)

    assert isinstance(prepared, PreparedToolCall)
    assert prepared.permission_request.arguments_digest
    assert prepared.decision.effect is PermissionEffect.REQUIRE_APPROVAL
    assert prepared.permission_request.request_digest == prepared.decision.request_digest
    assert adapter.calls == []


def test_prepared_decision_flows_into_single_use_approval_and_execution():
    approvals = ApprovalService(AuthorizedApprover(), store=InMemoryApprovalStore())
    gateway, adapter = make_consequential_gateway(approvals)
    request = make_request(action="update_customer", idempotency_key="idem:1")
    prepared = gateway.prepare(request)

    record = approvals.create_request(
        prepared.permission_request, prepared.decision,
        requested_by=request.actor_ref,
    )
    approvals.approve(record.approval_ref, approver_ref="approver:1")

    result = gateway.invoke_prepared(prepared, approval_ref=record.approval_ref)

    assert result.result.outcome is ToolOutcome.SUCCEEDED
    assert len(adapter.calls) == 1
    assert result.call.permission_decision_ref == prepared.decision.decision_ref
    assert result.call.approval_ref == record.approval_ref
    assert approvals.get(record.approval_ref).status.value == "consumed"
    with pytest.raises(ApprovalRequired):
        gateway.invoke_prepared(prepared, approval_ref=record.approval_ref)
    assert len(adapter.calls) == 1


def test_prepared_request_argument_mutation_is_rejected_before_adapter():
    approvals = ApprovalService(AuthorizedApprover(), store=InMemoryApprovalStore())
    gateway, adapter = make_consequential_gateway(approvals)
    request = make_request(action="update_customer", idempotency_key="idem:1")
    prepared = gateway.prepare(request)

    request.arguments["customer_id"] = "changed"

    with pytest.raises(PermissionDecisionInvalid, match="changed"):
        gateway.invoke_prepared(prepared, approval_ref="approval:unused")
    assert adapter.calls == []


def test_prepared_call_from_another_gateway_is_rejected():
    approvals = ApprovalService(AuthorizedApprover(), store=InMemoryApprovalStore())
    first, adapter = make_consequential_gateway(approvals)
    second, _ = make_consequential_gateway(approvals)
    prepared = first.prepare(make_request(action="update_customer", idempotency_key="idem:1"))

    with pytest.raises(PermissionDecisionInvalid, match="not issued"):
        second.invoke_prepared(prepared, approval_ref="approval:unused")
    assert adapter.calls == []


def test_fabricated_prepared_call_cannot_bypass_gateway_preparation():
    approvals = ApprovalService(AuthorizedApprover(), store=InMemoryApprovalStore())
    gateway, adapter = make_consequential_gateway(approvals)
    request = make_request(action="update_customer", idempotency_key="idem:1")
    permission_request = gateway.prepare(request).permission_request
    forged_decision = decision_for(permission_request, PermissionEffect.REQUIRE_APPROVAL)
    forged = PreparedToolCall(request, permission_request, forged_decision, "forged:call", object())

    with pytest.raises(PermissionDecisionInvalid, match="not issued"):
        gateway.invoke_prepared(forged, approval_ref="approval:unused")
    assert adapter.calls == []
