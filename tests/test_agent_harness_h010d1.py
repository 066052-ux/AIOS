import hashlib

import pytest

from aios_harness.contracts import SideEffectClass, ToolOutcome
from aios_harness.gateway import (
    AdapterResult, ApprovalRequired, PermissionDecision, PermissionDenied,
    PermissionEffect, PermissionDecisionInvalid, PermissionUnavailable,
    ToolGateway, ToolNotFound, ToolRegistry, ToolRequest, ToolSpec,
)

SCHEMA = {
    "type": "object",
    "properties": {"customer_id": {"type": "string"}, "meta": {"type": "object", "properties": {"tag": {"type": "string"}}, "required": ["tag"], "additionalProperties": False}},
    "required": ["customer_id"],
    "additionalProperties": False,
}

class Adapter:
    def __init__(self): self.calls = []
    def invoke(self, call, *, timeout_seconds):
        self.calls.append(call)
        return AdapterResult(ToolOutcome.SUCCEEDED, normalized_output_ref="out:1")

class Policy:
    def __init__(self, effect=PermissionEffect.ALLOW): self.effect=effect; self.calls=[]
    def evaluate(self, request):
        self.calls.append(request)
        return PermissionDecision(
            decision_ref=f"decision:{len(self.calls)}", effect=self.effect,
            reason_code="test", request_digest=request.request_digest,
            plan_id=request.plan_id, plan_version=request.plan_version,
            actor_ref=request.actor_ref, scope=request.scope,
            tool_name=request.tool_name, action=request.action,
            resource_ref=request.resource_ref,
        )

class Verifier:
    def __init__(self, valid=True): self.valid=valid; self.calls=[]
    def verify(self, approval_ref, request, decision):
        self.calls.append((approval_ref, request, decision))
        return self.valid and approval_ref == "approval:ok"

class RestoreAuthorizer:
    def __init__(self, valid=True): self.valid=valid; self.calls=[]
    def authorize_restore(self, recovery_record_id, request, permission_request, decision, *, tool_spec_digest, idempotency_key_digest):
        self.calls.append((recovery_record_id, request, permission_request, decision, tool_spec_digest, idempotency_key_digest))
        return (
            self.valid and recovery_record_id == "recovery:1"
            and len(tool_spec_digest) == 64
            and idempotency_key_digest == hashlib.sha256(b"idem:1").hexdigest()
        )

def make_request(**updates):
    values=dict(task_id="task:1", plan_id="plan:1", plan_version=1,
        step_id="step:1", actor_ref="actor:1", scope="scope:1",
        tool_name="crm", tool_version="v1", action="update",
        arguments={"customer_id":"c1", "meta":{"tag":"original"}},
        resource_ref="customer:c1", idempotency_key="idem:1")
    values.update(updates)
    return ToolRequest(**values)

def make_gateway(effect=PermissionEffect.ALLOW, verifier=None, side_effect=SideEffectClass.NONE, restore_authorizer=None):
    registry=ToolRegistry(); adapter=Adapter(); policy=Policy(effect)
    registry.register(ToolSpec("crm", "v1", "update", SCHEMA, side_effect_class=side_effect), adapter)
    return ToolGateway(
        registry, policy, approval_verifier=verifier,
        prepared_call_restore_authorizer=restore_authorizer,
    ), adapter, policy

def test_prepare_authorizes_once_without_adapter_execution():
    gateway, adapter, policy=make_gateway()
    prepared=gateway.prepare(make_request())
    assert prepared.requires_approval is False
    assert prepared.permission_decision.decision_ref == "decision:1"
    assert len(policy.calls)==1
    assert adapter.calls==[]

def test_prepared_snapshot_is_immune_to_nested_caller_mutation():
    gateway, adapter, _=make_gateway()
    request=make_request()
    prepared=gateway.prepare(request)
    request.arguments["meta"]["tag"]="tampered"
    gateway.invoke_prepared(prepared.prepared_call_ref)
    assert adapter.calls[0].arguments["meta"]["tag"]=="original"

def test_denied_decision_never_creates_executable_prepared_call():
    gateway, adapter, _=make_gateway(PermissionEffect.DENY)
    with pytest.raises(PermissionDenied): gateway.prepare(make_request())
    assert adapter.calls==[]

def test_approval_required_prepares_authoritative_binding_then_executes_after_verification():
    verifier=Verifier()
    gateway, adapter, policy=make_gateway(PermissionEffect.REQUIRE_APPROVAL, verifier, SideEffectClass.CONSEQUENTIAL)
    prepared=gateway.prepare(make_request())
    assert prepared.requires_approval is True
    assert prepared.permission_request.request_digest == prepared.permission_decision.request_digest
    assert adapter.calls==[]
    result=gateway.invoke_prepared(prepared.prepared_call_ref, approval_ref="approval:ok")
    assert result.result.outcome is ToolOutcome.SUCCEEDED
    assert len(policy.calls)==1
    assert len(verifier.calls)==1
    assert adapter.calls[0].permission_decision_ref==prepared.permission_decision.decision_ref

def test_missing_or_invalid_approval_blocks_adapter_and_does_not_consume_prepared_call():
    verifier=Verifier(valid=False)
    gateway, adapter, _=make_gateway(PermissionEffect.REQUIRE_APPROVAL, verifier, SideEffectClass.CONSEQUENTIAL)
    prepared=gateway.prepare(make_request())
    with pytest.raises(ApprovalRequired): gateway.invoke_prepared(prepared.prepared_call_ref)
    with pytest.raises(ApprovalRequired): gateway.invoke_prepared(prepared.prepared_call_ref, approval_ref="approval:bad")
    assert adapter.calls==[]

def test_prepared_handle_is_single_use_and_unknown_handle_fails_closed():
    gateway, adapter, _=make_gateway()
    prepared=gateway.prepare(make_request())
    gateway.invoke_prepared(prepared.prepared_call_ref)
    with pytest.raises(ApprovalRequired): gateway.invoke_prepared(prepared.prepared_call_ref)
    with pytest.raises(ApprovalRequired): gateway.invoke_prepared("prepared:unknown")
    assert len(adapter.calls)==1

def test_legacy_invoke_remains_backward_compatible():
    gateway, adapter, policy=make_gateway()
    result=gateway.invoke(make_request())
    assert result.result.outcome is ToolOutcome.SUCCEEDED
    assert len(adapter.calls)==1 and len(policy.calls)==1



def test_discard_prepared_destroys_handle_without_adapter_invocation():
    gateway, adapter, _ = make_gateway()
    prepared = gateway.prepare(make_request())
    assert gateway.discard_prepared(prepared.prepared_call_ref) is True
    assert gateway.discard_prepared(prepared.prepared_call_ref) is False
    with pytest.raises(ApprovalRequired):
        gateway.invoke_prepared(prepared.prepared_call_ref)
    assert adapter.calls == []


def test_restore_prepared_requires_configured_authenticated_authorizer():
    gateway, adapter, _ = make_gateway()
    request = make_request()
    prepared = gateway.prepare(request)
    gateway.discard_prepared(prepared.prepared_call_ref)
    with pytest.raises(PermissionUnavailable):
        gateway.restore_prepared(
            request, prepared.permission_decision, recovery_record_id="recovery:1",
        )
    assert adapter.calls == []


def test_restore_prepared_reuses_original_decision_without_re_evaluating_policy():
    authorizer = RestoreAuthorizer()
    gateway, adapter, policy = make_gateway(
        PermissionEffect.REQUIRE_APPROVAL, verifier=Verifier(),
        side_effect=SideEffectClass.CONSEQUENTIAL, restore_authorizer=authorizer,
    )
    request = make_request()
    original = gateway.prepare(request)
    gateway.discard_prepared(original.prepared_call_ref)
    restored = gateway.restore_prepared(
        request, original.permission_decision, recovery_record_id="recovery:1",
    )
    assert restored.permission_decision == original.permission_decision
    assert restored.permission_request == original.permission_request
    assert restored.requires_approval is True
    assert len(policy.calls) == 1
    assert len(authorizer.calls) == 1
    assert adapter.calls == []
    result = gateway.invoke_prepared(restored.prepared_call_ref, approval_ref="approval:ok")
    assert result.result.outcome is ToolOutcome.SUCCEEDED
    assert len(adapter.calls) == 1


def test_restore_prepared_rejects_changed_arguments_and_authorizer_denial():
    authorizer = RestoreAuthorizer()
    gateway, adapter, _ = make_gateway(
        PermissionEffect.REQUIRE_APPROVAL, side_effect=SideEffectClass.CONSEQUENTIAL,
        restore_authorizer=authorizer,
    )
    request = make_request()
    original = gateway.prepare(request)
    gateway.discard_prepared(original.prepared_call_ref)
    changed = make_request(arguments={"customer_id": "other"})
    with pytest.raises(PermissionDecisionInvalid):
        gateway.restore_prepared(
            changed, original.permission_decision, recovery_record_id="recovery:1",
        )
    authorizer.valid = False
    with pytest.raises(PermissionDecisionInvalid):
        gateway.restore_prepared(
            request, original.permission_decision, recovery_record_id="recovery:1",
        )
    assert adapter.calls == []


def test_restore_prepared_requires_approval_decision_and_registered_version():
    gateway, adapter, _ = make_gateway(
        PermissionEffect.ALLOW, side_effect=SideEffectClass.REVERSIBLE,
        restore_authorizer=RestoreAuthorizer(),
    )
    request = make_request()
    allowed = gateway.prepare(request)
    gateway.discard_prepared(allowed.prepared_call_ref)
    with pytest.raises(PermissionDecisionInvalid):
        gateway.restore_prepared(
            request, allowed.permission_decision, recovery_record_id="recovery:1",
        )
    with pytest.raises(ToolNotFound):
        gateway.restore_prepared(
            make_request(tool_version="v2"), allowed.permission_decision,
            recovery_record_id="recovery:1",
        )
    assert adapter.calls == []


def test_restore_prepared_rejects_caller_supplied_approval_reference():
    gateway, adapter, _ = make_gateway(
        PermissionEffect.REQUIRE_APPROVAL, side_effect=SideEffectClass.CONSEQUENTIAL,
        restore_authorizer=RestoreAuthorizer(),
    )
    request = make_request()
    original = gateway.prepare(request)
    gateway.discard_prepared(original.prepared_call_ref)
    with pytest.raises(PermissionDecisionInvalid):
        gateway.restore_prepared(
            make_request(approval_ref="approval:forged"),
            original.permission_decision, recovery_record_id="recovery:1",
        )
    assert adapter.calls == []
