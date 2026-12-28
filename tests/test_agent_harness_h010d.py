from __future__ import annotations

import pytest

from aios_harness.approval import (
    ApprovalService,
    ApprovalStatus,
    InMemoryApprovalStore,
)
from aios_harness.gateway import (
    AdapterResult,
    ApprovalRequired,
    PermissionDecision,
    PermissionDecisionInvalid,
    PermissionEffect,
    PreparedToolCall,
    ToolGateway,
    ToolRegistry,
    ToolRequest,
    ToolSpec,
)
from aios_harness.contracts import SideEffectClass, ToolOutcome


class _Authorizer:
    def can_approve(self, actor_ref, record):
        return actor_ref == "approver"

    def can_revoke(self, actor_ref, record):
        return actor_ref == "approver"


class _Adapter:
    def __init__(self):
        self.calls = []

    def invoke(self, call, *, timeout_seconds):
        self.calls.append(call)
        return AdapterResult(ToolOutcome.SUCCEEDED, normalized_output_ref="result:1")


class _PermissionEvaluator:
    def __init__(self, effect=PermissionEffect.REQUIRE_APPROVAL):
        self.effect = effect
        self.calls = []

    def evaluate(self, request):
        self.calls.append(request)
        return PermissionDecision(
            decision_ref=f"decision:{len(self.calls)}",
            effect=self.effect,
            reason_code="policy_match",
            request_digest=request.request_digest,
            plan_id=request.plan_id,
            plan_version=request.plan_version,
            actor_ref=request.actor_ref,
            scope=request.scope,
            tool_name=request.tool_name,
            action=request.action,
            resource_ref=request.resource_ref,
        )


def _request(**overrides):
    values = dict(
        task_id="task-1",
        plan_id="plan-1",
        plan_version=1,
        step_id="step-1",
        actor_ref="requester",
        scope="customer:42",
        tool_name="crm",
        tool_version="1",
        action="update_customer",
        arguments={"customer_id": "42", "credit_limit": 5000},
        resource_ref="customer:42",
    )
    values.update(overrides)
    return ToolRequest(**values)


def _gateway(effect=PermissionEffect.REQUIRE_APPROVAL, *, max_prepared_calls=256):
    registry = ToolRegistry()
    adapter = _Adapter()
    registry.register(
        ToolSpec(
            tool_name="crm",
            tool_version="1",
            action="update_customer",
            argument_schema={
                "type": "object",
                "properties": {
                    "customer_id": {"type": "string"},
                    "credit_limit": {"type": "integer", "minimum": 0},
                },
                "required": ["customer_id", "credit_limit"],
                "additionalProperties": False,
            },
            side_effect_class=SideEffectClass.CONSEQUENTIAL,
        ),
        adapter,
    )
    evaluator = _PermissionEvaluator(effect)
    service = ApprovalService(_Authorizer(), store=InMemoryApprovalStore())
    gateway = ToolGateway(
        registry, evaluator, approval_verifier=service,
        max_prepared_calls=max_prepared_calls,
    )
    return gateway, evaluator, adapter, service


def test_prepare_evaluates_permission_without_invoking_adapter():
    gateway, evaluator, adapter, _ = _gateway()
    prepared = gateway.prepare(_request())

    assert isinstance(prepared, PreparedToolCall)
    assert len(evaluator.calls) == 1
    assert adapter.calls == []
    assert prepared.permission_request.request_digest == prepared.decision.request_digest


def test_approval_uses_exact_prepared_decision_and_invokes_once():
    gateway, evaluator, adapter, service = _gateway()
    prepared = gateway.prepare(_request())

    approval = service.create_request(
        prepared.permission_request,
        prepared.decision,
        requested_by=prepared.request.actor_ref,
    )
    service.approve(approval.approval_ref, approver_ref="approver")

    result = gateway.invoke_prepared(prepared, approval_ref=approval.approval_ref)

    assert result.result.outcome is ToolOutcome.SUCCEEDED
    assert len(evaluator.calls) == 1
    assert len(adapter.calls) == 1
    assert service.get(approval.approval_ref).status is ApprovalStatus.CONSUMED
    with pytest.raises(PermissionDecisionInvalid):
        gateway.invoke_prepared(prepared, approval_ref=approval.approval_ref)
    assert len(adapter.calls) == 1


def test_missing_approval_does_not_invoke_and_prepared_call_can_resume_after_approval():
    gateway, _, adapter, service = _gateway()
    prepared = gateway.prepare(_request())

    with pytest.raises(ApprovalRequired):
        gateway.invoke_prepared(prepared)
    assert adapter.calls == []

    approval = service.create_request(
        prepared.permission_request,
        prepared.decision,
        requested_by=prepared.request.actor_ref,
    )
    service.approve(approval.approval_ref, approver_ref="approver")
    result = gateway.invoke_prepared(prepared, approval_ref=approval.approval_ref)

    assert result.result.outcome is ToolOutcome.SUCCEEDED
    assert len(adapter.calls) == 1


def test_nested_argument_mutation_invalidates_prepared_binding():
    gateway, _, adapter, _ = _gateway()
    prepared = gateway.prepare(_request())
    prepared.request.arguments["credit_limit"] = 9000

    with pytest.raises(PermissionDecisionInvalid):
        gateway.invoke_prepared(prepared, approval_ref="approval:any")
    assert adapter.calls == []


def test_prepared_call_cannot_be_used_by_another_gateway_instance():
    gateway, _, _, _ = _gateway()
    other, _, other_adapter, _ = _gateway()
    prepared = gateway.prepare(_request())

    with pytest.raises(PermissionDecisionInvalid):
        other.invoke_prepared(prepared, approval_ref="approval:any")
    assert other_adapter.calls == []


def test_legacy_invoke_releases_unapproved_prepared_call():
    gateway, _, adapter, _ = _gateway(max_prepared_calls=1)

    with pytest.raises(ApprovalRequired):
        gateway.invoke(_request())
    with pytest.raises(ApprovalRequired):
        gateway.invoke(_request())
    assert adapter.calls == []


def test_schema_invalid_arguments_fail_before_permission_evaluation():
    gateway, evaluator, adapter, _ = _gateway()

    with pytest.raises(Exception):
        gateway.prepare(_request(arguments={"customer_id": "42", "credit_limit": "five"}))
    assert evaluator.calls == []
    assert adapter.calls == []
