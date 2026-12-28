import pytest

from aios_harness.approval import (
    ApprovalAuthorizationDenied, ApprovalService, InMemoryApprovalStore,
)
from aios_harness.contracts import (
    Plan, PlanStep, RiskTier, SideEffectClass, TaskClass, TaskEnvelope, ToolOutcome,
)
from aios_harness.gateway import (
    AdapterResult, PermissionDecision, PermissionEffect, ToolGateway,
    ToolRegistry, ToolRequest, ToolSpec,
)
from aios_harness.kernel import ExecutionBudget, InMemoryCheckpointStore
from aios_harness.state import RunState, StepState
from aios_harness.tool_runtime import (
    ApprovalGatedToolRuntime, ToolRunRequest, ToolRuntimeIdentityError,
    ToolRuntimePolicyError,
)


class Adapter:
    def __init__(self, outcome=ToolOutcome.SUCCEEDED):
        self.calls = []
        self.outcome = outcome

    def invoke(self, call, *, timeout_seconds):
        self.calls.append(call)
        return AdapterResult(self.outcome, normalized_output_ref="result:customer:1")


class Policy:
    def evaluate(self, request):
        return PermissionDecision(
            decision_ref="decision:d2:1", effect=PermissionEffect.REQUIRE_APPROVAL,
            reason_code="explicit_approval_required",
            request_digest=request.request_digest, plan_id=request.plan_id,
            plan_version=request.plan_version, actor_ref=request.actor_ref,
            scope=request.scope, tool_name=request.tool_name, action=request.action,
            resource_ref=request.resource_ref,
        )


class Authorizer:
    def __init__(self, allowed=True):
        self.allowed = allowed

    def can_approve(self, actor_ref, record):
        return self.allowed and actor_ref == "approver:1"

    def can_revoke(self, actor_ref, record):
        return self.allowed and actor_ref == "approver:1"


def make_runtime(tmp_path=None, outcome=ToolOutcome.SUCCEEDED, authorizer_allowed=True):
    approval = ApprovalService(
        Authorizer(authorizer_allowed), store=InMemoryApprovalStore(),
    )
    registry = ToolRegistry()
    adapter = Adapter(outcome)
    registry.register(ToolSpec(
        "crm", "v1", "update_customer",
        {
            "type": "object",
            "properties": {"customer_id": {"type": "string"}},
            "required": ["customer_id"],
            "additionalProperties": False,
        },
        side_effect_class=SideEffectClass.CONSEQUENTIAL,
    ), adapter)
    gateway = ToolGateway(registry, Policy(), approval_verifier=approval)
    checkpoints = InMemoryCheckpointStore()
    runtime = ApprovalGatedToolRuntime(
        tool_gateway=gateway, approval_service=approval,
        checkpoint_store=checkpoints,
    )
    task = TaskEnvelope(
        task_id="task:d2", actor_ref="requester:1", scope="crm:tenant:1",
        objective="Update one customer record", task_class=TaskClass.EXECUTION,
    )
    step = PlanStep(
        step_id="step:d2", kind="tool",
        required_capability=("crm", "update_customer"),
        side_effect_class=SideEffectClass.CONSEQUENTIAL,
    )
    plan = Plan(
        plan_id="plan:d2", task_id=task.task_id, version=1, steps=(step,),
        risk_tier=RiskTier.HIGH,
        required_capabilities=(("crm", "update_customer"),),
    )
    tool = ToolRequest(
        task_id=task.task_id, plan_id=plan.plan_id, plan_version=plan.version,
        step_id=step.step_id, actor_ref=task.actor_ref, scope=task.scope,
        tool_name="crm", tool_version="v1", action="update_customer",
        arguments={"customer_id": "customer:1"}, resource_ref="customer:1",
    )
    request = ToolRunRequest(
        task=task, plan=plan, run_id="run:d2", step_id=step.step_id,
        tool_request=tool, budget=ExecutionBudget(max_tool_calls=1),
    )
    return runtime, approval, adapter, checkpoints, request


def test_prepare_persists_approval_wait_without_invoking_adapter(tmp_path):
    runtime, approval, adapter, checkpoints, request = make_runtime(tmp_path)
    result = runtime.prepare(request)
    stored = checkpoints.load(request.run_id)
    assert result.pending_approval is True
    assert result.approval_ref
    assert stored.run.state is RunState.AWAITING_APPROVAL
    assert stored.steps[0].state is StepState.AWAITING_APPROVAL
    assert approval.get(result.approval_ref).requested_by == "requester:1"
    assert adapter.calls == []


def test_approval_roundtrip_executes_exactly_once_and_persists_result(tmp_path):
    runtime, approval, adapter, checkpoints, request = make_runtime(tmp_path)
    pending = runtime.prepare(request)
    result = runtime.approve(
        request.run_id, pending.approval_ref, approver_ref="approver:1",
    )
    stored = checkpoints.load(request.run_id)
    assert result.completed is True
    assert result.gateway_result.result.outcome is ToolOutcome.SUCCEEDED
    assert stored.run.state is RunState.SUCCEEDED
    assert stored.steps[0].state is StepState.SUCCEEDED
    assert stored.usage.tool_calls == 1
    assert len(adapter.calls) == 1
    assert approval.get(pending.approval_ref).status.value == "consumed"


def test_rejection_cancels_run_without_adapter_execution(tmp_path):
    runtime, approval, adapter, checkpoints, request = make_runtime(tmp_path)
    pending = runtime.prepare(request)
    result = runtime.reject(
        request.run_id, pending.approval_ref, approver_ref="approver:1",
    )
    assert result.checkpoint.run.state is RunState.CANCELLED
    assert result.checkpoint.steps[0].state is StepState.CANCELLED
    assert approval.get(pending.approval_ref).status.value == "rejected"
    assert adapter.calls == []


def test_unauthorized_approver_cannot_execute_tool(tmp_path):
    runtime, approval, adapter, checkpoints, request = make_runtime(
        tmp_path, authorizer_allowed=False,
    )
    pending = runtime.prepare(request)
    with pytest.raises(ApprovalAuthorizationDenied):
        runtime.approve(request.run_id, pending.approval_ref, approver_ref="approver:1")
    assert adapter.calls == []
    assert checkpoints.load(request.run_id).run.state is RunState.AWAITING_APPROVAL


def test_unknown_side_effect_is_marked_unknown_and_reconciliation_required(tmp_path):
    runtime, approval, adapter, checkpoints, request = make_runtime(
        tmp_path, outcome=ToolOutcome.UNKNOWN,
    )
    pending = runtime.prepare(request)
    result = runtime.approve(
        request.run_id, pending.approval_ref, approver_ref="approver:1",
    )
    assert result.checkpoint.steps[0].state is StepState.UNKNOWN
    assert result.recovery.action.value == "reconcile_side_effect"
    assert len(adapter.calls) == 1


def test_process_restart_cannot_reconstruct_prepared_handle(tmp_path):
    runtime, approval, adapter, checkpoints, request = make_runtime(tmp_path)
    pending = runtime.prepare(request)
    restarted = ApprovalGatedToolRuntime(
        tool_gateway=runtime.tool_gateway, approval_service=approval,
        checkpoint_store=checkpoints,
    )
    with pytest.raises(ToolRuntimePolicyError):
        restarted.approve(
            request.run_id, pending.approval_ref, approver_ref="approver:1",
        )
    assert checkpoints.load(request.run_id).run.state is RunState.AWAITING_APPROVAL
    assert adapter.calls == []


def test_tool_request_identity_and_plan_capability_are_enforced(tmp_path):
    runtime, approval, adapter, checkpoints, request = make_runtime(tmp_path)
    bad_tool = ToolRequest(
        task_id=request.tool_request.task_id, plan_id=request.tool_request.plan_id,
        plan_version=request.tool_request.plan_version, step_id=request.tool_request.step_id,
        actor_ref=request.tool_request.actor_ref, scope="other-scope",
        tool_name="crm", tool_version="v1", action="update_customer",
        arguments={"customer_id": "customer:1"}, resource_ref="customer:1",
    )
    bad = ToolRunRequest(
        task=request.task, plan=request.plan, run_id="run:bad",
        step_id=request.step_id, tool_request=bad_tool,
        budget=ExecutionBudget(max_tool_calls=1),
    )
    with pytest.raises(ToolRuntimeIdentityError):
        runtime.prepare(bad)
    assert adapter.calls == []
