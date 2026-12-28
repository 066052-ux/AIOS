from dataclasses import replace

import pytest

from aios_harness.contracts import SideEffectClass, ToolOutcome
from aios_harness.gateway import (
    AdapterFailure, AdapterResult, AdapterTimeout, ApprovalRequired,
    GatewayError, PermissionDecision, PermissionDecisionInvalid,
    PermissionDenied, PermissionEffect, PermissionRequest, PermissionUnavailable,
    ToolGateway, ToolNotFound, ToolRegistry, ToolRequest, ToolSchemaError, ToolSpec,
)


SCHEMA = {
    "type": "object",
    "properties": {
        "customer_id": {"type": "string", "minLength": 1},
        "amount": {"type": "number", "minimum": 0},
        "labels": {"type": "array", "items": {"type": "string"}, "maxItems": 3},
    },
    "required": ["customer_id"],
    "additionalProperties": False,
}


class FakeAdapter:
    def __init__(self, result=None, error=None):
        self.result = result or AdapterResult(ToolOutcome.SUCCEEDED, normalized_output_ref="artifact:1")
        self.error = error
        self.calls = []

    def invoke(self, call, *, timeout_seconds):
        self.calls.append((call, timeout_seconds))
        if self.error:
            raise self.error
        return self.result


class AllowPolicy:
    def evaluate(self, request):
        return decision_for(request, PermissionEffect.ALLOW)


class DenyPolicy:
    def evaluate(self, request):
        return decision_for(request, PermissionEffect.DENY, reason="POLICY_DENIED")


class ApprovalPolicy:
    def evaluate(self, request):
        return decision_for(request, PermissionEffect.REQUIRE_APPROVAL, reason="APPROVAL_REQUIRED")


class FailingPolicy:
    def evaluate(self, request):
        raise RuntimeError("sensitive policy backend detail")


class GoodApproval:
    def verify(self, approval_ref, request, decision):
        return approval_ref == "approval:valid"


class BadApproval:
    def verify(self, approval_ref, request, decision):
        return False


def decision_for(request, effect, reason="POLICY_ALLOWED"):
    return PermissionDecision(
        decision_ref="decision:123",
        effect=effect,
        reason_code=reason,
        request_digest=request.arguments_digest,
        plan_id=request.plan_id,
        plan_version=request.plan_version,
        actor_ref=request.actor_ref,
        scope=request.scope,
        tool_name=request.tool_name,
        action=request.action,
        resource_ref=request.resource_ref,
    )


class MismatchedPolicy:
    def evaluate(self, request):
        return replace(decision_for(request, PermissionEffect.ALLOW), scope="other-project")


def make_request(**overrides):
    values = dict(
        task_id="task:1", plan_id="plan:1", plan_version=1,
        step_id="step:1", actor_ref="user:1",
        scope="project:1", tool_name="crm", tool_version="v1",
        action="read_customer", arguments={"customer_id": "c-1"},
        resource_ref="customer:c-1",
    )
    values.update(overrides)
    return ToolRequest(**values)


def make_gateway(policy=None, adapter=None, spec=None, approval=None):
    registry = ToolRegistry()
    spec = spec or ToolSpec("crm", "v1", "read_customer", SCHEMA)
    adapter = adapter or FakeAdapter()
    registry.register(spec, adapter)
    return ToolGateway(registry, policy or AllowPolicy(), approval_verifier=approval), adapter


def test_registered_adapter_is_called_once_after_permission_and_schema_validation():
    gateway, adapter = make_gateway()
    result = gateway.invoke(make_request())
    assert len(adapter.calls) == 1
    call, timeout = adapter.calls[0]
    assert call.permission_decision_ref == "decision:123"
    assert call.task_id == "task:1"
    assert timeout == 30.0
    assert result.result.outcome is ToolOutcome.SUCCEEDED
    assert result.result.normalized_output_ref == "artifact:1"
    assert result.result.retryable is False


def test_unknown_tool_and_duplicate_registration_are_rejected():
    registry = ToolRegistry()
    spec = ToolSpec("crm", "v1", "read_customer", SCHEMA)
    adapter = FakeAdapter()
    registry.register(spec, adapter)
    with pytest.raises(ValueError, match="already registered"):
        registry.register(spec, FakeAdapter())
    gateway = ToolGateway(registry, AllowPolicy())
    with pytest.raises(ToolNotFound):
        gateway.invoke(make_request(tool_name="missing"))


@pytest.mark.parametrize("arguments", [
    {},
    {"customer_id": ""},
    {"customer_id": "c-1", "unexpected": True},
    {"customer_id": "c-1", "amount": -1},
    {"customer_id": "c-1", "labels": ["a", "b", "c", "d"]},
])
def test_invalid_tool_arguments_are_rejected_before_adapter_invocation(arguments):
    gateway, adapter = make_gateway()
    with pytest.raises(ToolSchemaError):
        gateway.invoke(make_request(arguments=arguments))
    assert adapter.calls == []


def test_non_json_arguments_are_rejected():
    gateway, adapter = make_gateway()
    with pytest.raises(ToolSchemaError):
        gateway.invoke(make_request(arguments={"customer_id": object()}))
    assert adapter.calls == []


def test_permission_deny_blocks_adapter():
    gateway, adapter = make_gateway(policy=DenyPolicy())
    with pytest.raises(PermissionDenied):
        gateway.invoke(make_request())
    assert adapter.calls == []


def test_permission_backend_failure_fails_closed():
    gateway, adapter = make_gateway(policy=FailingPolicy())
    with pytest.raises(PermissionUnavailable):
        gateway.invoke(make_request())
    assert adapter.calls == []


def test_mismatched_permission_decision_fails_closed():
    gateway, adapter = make_gateway(policy=MismatchedPolicy())
    with pytest.raises(PermissionDecisionInvalid):
        gateway.invoke(make_request())
    assert adapter.calls == []


def test_approval_required_without_verifier_or_reference_blocks_effect():
    spec = ToolSpec(
        "crm", "v1", "update_customer", SCHEMA,
        side_effect_class=SideEffectClass.CONSEQUENTIAL,
    )
    gateway, adapter = make_gateway(policy=ApprovalPolicy(), spec=spec)
    with pytest.raises(ApprovalRequired):
        gateway.invoke(make_request(action="update_customer"))
    assert adapter.calls == []


def test_action_scoped_approval_is_verified_before_adapter_call():
    spec = ToolSpec(
        "crm", "v1", "update_customer", SCHEMA,
        side_effect_class=SideEffectClass.CONSEQUENTIAL,
    )
    gateway, adapter = make_gateway(
        policy=ApprovalPolicy(), spec=spec, approval=GoodApproval()
    )
    result = gateway.invoke(make_request(
        action="update_customer", approval_ref="approval:valid",
        idempotency_key="idem:1",
    ))
    assert len(adapter.calls) == 1
    assert result.call.approval_ref == "approval:valid"


def test_invalid_approval_blocks_adapter():
    spec = ToolSpec(
        "crm", "v1", "update_customer", SCHEMA,
        side_effect_class=SideEffectClass.CONSEQUENTIAL,
    )
    gateway, adapter = make_gateway(
        policy=ApprovalPolicy(), spec=spec, approval=BadApproval()
    )
    with pytest.raises(ApprovalRequired):
        gateway.invoke(make_request(
            action="update_customer", approval_ref="approval:wrong"
        ))
    assert adapter.calls == []


def test_idempotency_key_required_when_adapter_declares_support():
    spec = ToolSpec(
        "crm", "v1", "update_customer", SCHEMA,
        side_effect_class=SideEffectClass.REVERSIBLE,
        idempotency_supported=True,
    )
    gateway, adapter = make_gateway(spec=spec)
    with pytest.raises(ToolSchemaError, match="idempotency_key"):
        gateway.invoke(make_request(action="update_customer"))
    assert adapter.calls == []


def test_read_only_adapter_timeout_is_failed_not_unknown():
    gateway, _ = make_gateway(adapter=FakeAdapter(error=AdapterTimeout("timeout")))
    result = gateway.invoke(make_request())
    assert result.result.outcome is ToolOutcome.FAILED
    assert result.result.retryable is False
    assert result.result.error_code == "TOOL_TIMEOUT"


def test_side_effecting_timeout_becomes_unknown_and_is_not_retryable():
    spec = ToolSpec(
        "crm", "v1", "update_customer", SCHEMA,
        side_effect_class=SideEffectClass.REVERSIBLE,
    )
    gateway, _ = make_gateway(spec=spec, adapter=FakeAdapter(error=AdapterTimeout("timeout")))
    result = gateway.invoke(make_request(action="update_customer"))
    assert result.result.outcome is ToolOutcome.UNKNOWN
    assert result.result.retryable is False


def test_side_effecting_unclassified_exception_becomes_unknown():
    spec = ToolSpec(
        "crm", "v1", "update_customer", SCHEMA,
        side_effect_class=SideEffectClass.REVERSIBLE,
    )
    gateway, _ = make_gateway(spec=spec, adapter=FakeAdapter(error=RuntimeError("private detail")))
    result = gateway.invoke(make_request(action="update_customer"))
    assert result.result.outcome is ToolOutcome.UNKNOWN
    assert result.result.error_code == "ADAPTER_ERROR"
    assert result.result.retryable is False


def test_read_only_retryable_adapter_failure_is_normalized():
    gateway, _ = make_gateway(adapter=FakeAdapter(error=AdapterFailure("TEMPORARY", retryable=True)))
    result = gateway.invoke(make_request())
    assert result.result.outcome is ToolOutcome.FAILED
    assert result.result.retryable is True
    assert result.result.error_code == "TEMPORARY"


@pytest.mark.parametrize("outcome", [ToolOutcome.UNKNOWN, ToolOutcome.PARTIAL])
def test_unknown_or_partial_adapter_outcome_cannot_be_retryable(outcome):
    gateway, _ = make_gateway(
        adapter=FakeAdapter(result=AdapterResult(outcome, retryable=True))
    )
    result = gateway.invoke(make_request())
    assert result.result.outcome is outcome
    assert result.result.retryable is False


def test_permission_request_binds_arguments_and_resource():
    seen = {}
    class CapturePolicy:
        def evaluate(self, request):
            seen["request"] = request
            return decision_for(request, PermissionEffect.ALLOW)
    gateway, _ = make_gateway(policy=CapturePolicy())
    gateway.invoke(make_request(arguments={"customer_id": "different"}))
    request = seen["request"]
    assert request.resource_ref == "customer:c-1"
    assert len(request.arguments_digest) == 64

def test_consequential_effect_cannot_bypass_approval_with_allow_decision():
    spec = ToolSpec(
        "crm", "v1", "update_customer", SCHEMA,
        side_effect_class=SideEffectClass.CONSEQUENTIAL,
    )
    gateway, adapter = make_gateway(policy=AllowPolicy(), spec=spec)
    with pytest.raises(PermissionDecisionInvalid, match="must require explicit approval"):
        gateway.invoke(make_request(action="update_customer"))
    assert adapter.calls == []


def test_successful_adapter_result_is_never_marked_retryable():
    gateway, _ = make_gateway(
        adapter=FakeAdapter(result=AdapterResult(
            ToolOutcome.SUCCEEDED, normalized_output_ref="artifact:ok", retryable=True
        ))
    )
    result = gateway.invoke(make_request())
    assert result.result.outcome is ToolOutcome.SUCCEEDED
    assert result.result.retryable is False

def test_permission_decision_is_bound_to_exact_plan_version():
    class MismatchedPlanPolicy:
        def evaluate(self, request):
            return replace(
                decision_for(request, PermissionEffect.ALLOW),
                plan_version=request.plan_version + 1,
            )
    gateway, adapter = make_gateway(policy=MismatchedPlanPolicy())
    with pytest.raises(PermissionDecisionInvalid):
        gateway.invoke(make_request(plan_version=2))
    assert adapter.calls == []
