from aios_harness.approval import ApprovalService, InMemoryApprovalStore
from aios_harness.contracts import SideEffectClass, ToolOutcome
from aios_harness.gateway import (
    AdapterResult, ApprovalRequired, PermissionDecision, PermissionDecisionInvalid,
    PermissionEffect, PreparedToolCall, ToolGateway, ToolRegistry, ToolRequest, ToolSpec,
)

SCHEMA = {
    "type": "object",
    "properties": {"customer_id": {"type": "string", "minLength": 1}},
    "required": ["customer_id"],
    "additionalProperties": False,
}

class FakeAdapter:
    def __init__(self):
        self.calls = []

    def invoke(self, call, *, timeout_seconds):
        self.calls.append((call, timeout_seconds))
        return AdapterResult(ToolOutcome.SUCCEEDED, normalized_output_ref="artifact:1")

class ApprovalPolicy:
    def evaluate(self, request):
        return decision_for(request, PermissionEffect.REQUIRE_APPROVAL)

def decision_for(request, effect):
    return PermissionDecision(
        decision_ref="decision:prepared:1", effect=effect, reason_code="approval_required",
        request_digest=request.request_digest, plan_id=request.plan_id,
        plan_version=request.plan_version, actor_ref=request.actor_ref,
        scope=request.scope, tool_name=request.tool_name, action=request.action,
        resource_ref=request.resource_ref,
    )

def make_request():
    return ToolRequest(
        task_id="task:1", plan_id="plan:1", plan_version=1, step_id="step:1",
        actor_ref="requester:1", scope="scope:1", tool_name="crm",
        tool_version="v1", action="update_customer",
        arguments={"customer_id": "customer:1"}, resource_ref="customer:1",
        idempotency_key="idem:1",
    )

class AuthorizedApprover:
    def can_approve(self, actor_ref, record):
        return actor_ref == "approver:1"

    def can_revoke(self, actor_ref, record):
        return actor_ref == "approver:1"

def make_gateway(approval_service):
    registry = ToolRegistry()
    spec = ToolSpec(
        "crm", "v1", "update_customer", SCHEMA,
        side_effect_class=SideEffectClass.CONSEQUENTIAL,
    )
    adapter = FakeAdapter()
    registry.register(spec, adapter)
    return ToolGateway(registry, ApprovalPolicy(), approval_verifier=approval_service), adapter

def make_approvals():
    return ApprovalService(AuthorizedApprover(), store=InMemoryApprovalStore())

def test_prepare_returns_exact_authorization_without_calling_adapter():
    gateway, adapter = make_gateway(make_approvals())
    request = make_request()
    prepared = gateway.prepare(request)
    assert isinstance(prepared, PreparedToolCall)
    assert prepared.permission_request.arguments_digest
    assert prepared.decision.effect is PermissionEffect.REQUIRE_APPROVAL
    assert prepared.permission_request.request_digest == prepared.decision.request_digest
    assert adapter.calls == []

def test_prepared_decision_flows_into_single_use_approval_and_execution():
    approvals = make_approvals()
    gateway, adapter = make_gateway(approvals)
    request = make_request()
    prepared = gateway.prepare(request)
    record = approvals.create_request(
        prepared.permission_request, prepared.decision, requested_by=request.actor_ref,
    )
    approvals.approve(record.approval_ref, approver_ref="approver:1")
    result = gateway.invoke_prepared(prepared, approval_ref=record.approval_ref)
    assert result.result.outcome is ToolOutcome.SUCCEEDED
    assert len(adapter.calls) == 1
    assert result.call.permission_decision_ref == prepared.decision.decision_ref
    assert result.call.approval_ref == record.approval_ref
    assert approvals.get(record.approval_ref).status.value == "consumed"
    import pytest
    with pytest.raises(ApprovalRequired):
        gateway.invoke_prepared(prepared, approval_ref=record.approval_ref)
    assert len(adapter.calls) == 1

def test_prepared_request_argument_mutation_is_rejected_before_adapter():
    import pytest
    gateway, adapter = make_gateway(make_approvals())
    request = make_request()
    prepared = gateway.prepare(request)
    request.arguments["customer_id"] = "changed"
    with pytest.raises(PermissionDecisionInvalid, match="changed"):
        gateway.invoke_prepared(prepared, approval_ref="approval:unused")
    assert adapter.calls == []

def test_prepared_call_from_another_gateway_is_rejected():
    import pytest
    approvals = make_approvals()
    first, _ = make_gateway(approvals)
    second, second_adapter = make_gateway(approvals)
    prepared = first.prepare(make_request())
    with pytest.raises(PermissionDecisionInvalid, match="not issued"):
        second.invoke_prepared(prepared, approval_ref="approval:unused")
    assert second_adapter.calls == []

def test_fabricated_prepared_call_cannot_bypass_gateway_preparation():
    import pytest
    gateway, adapter = make_gateway(make_approvals())
    request = make_request()
    valid = gateway.prepare(request)
    forged_decision = decision_for(valid.permission_request, PermissionEffect.REQUIRE_APPROVAL)
    forged = PreparedToolCall(request, valid.permission_request, forged_decision, "forged:call", valid.tool_request_digest, object())
    with pytest.raises(PermissionDecisionInvalid, match="not issued"):
        gateway.invoke_prepared(forged, approval_ref="approval:unused")
    assert adapter.calls == []
def test_prepared_idempotency_key_mutation_is_rejected():
    import pytest
    gateway, adapter = make_gateway(make_approvals())
    request = make_request()
    prepared = gateway.prepare(request)
    object.__setattr__(request, "idempotency_key", "idem:changed")
    with pytest.raises(PermissionDecisionInvalid, match="changed"):
        gateway.invoke_prepared(prepared, approval_ref="approval:unused")
    assert adapter.calls == []
