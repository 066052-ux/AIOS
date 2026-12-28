from __future__ import annotations

import pytest

from aios_harness.approval import (
    ApprovalService, ApprovalStatus, SQLiteApprovalStore,
)
from aios_harness.contracts import (
    Plan, PlanStep, RiskTier, SideEffectClass, TaskClass, TaskEnvelope, ToolOutcome,
)
from aios_harness.gateway import (
    AdapterResult, PermissionDecision, PermissionEffect, ToolGateway,
    ToolRegistry, ToolRequest, ToolSpec,
)
from aios_harness.kernel import ExecutionBudget, InMemoryCheckpointStore
from aios_harness.recovery import (
    HMACSHA256RecordProtector, PreparedCallState, SQLitePreparedCallRecoveryStore,
)
from aios_harness.recovery_runtime import (
    PreparedCallRecoveryCoordinator, SQLitePreparedCallRestoreAuthorizer,
)
from aios_harness.state import RunState, StepState
from aios_harness.tool_runtime import ApprovalGatedToolRuntime, ToolRunRequest


class Policy:
    def __init__(self):
        self.calls = 0

    def evaluate(self, request):
        self.calls += 1
        return PermissionDecision(
            decision_ref="decision:d3e1:1",
            effect=PermissionEffect.REQUIRE_APPROVAL,
            reason_code="approval_required",
            request_digest=request.request_digest,
            plan_id=request.plan_id, plan_version=request.plan_version,
            actor_ref=request.actor_ref, scope=request.scope,
            tool_name=request.tool_name, action=request.action,
            resource_ref=request.resource_ref,
        )


class ActorAuthorizer:
    def can_approve(self, actor_ref, record):
        return actor_ref == "approver:1"

    def can_revoke(self, actor_ref, record):
        return actor_ref == "approver:1"


class Adapter:
    def __init__(self, outcome=ToolOutcome.SUCCEEDED):
        self.calls = []
        self.outcome = outcome

    def invoke(self, call, *, timeout_seconds):
        self.calls.append(call)
        return AdapterResult(self.outcome, normalized_output_ref="result:d3e1:1")


def make_runtime(tmp_path, *, outcome=ToolOutcome.SUCCEEDED):
    recovery_store = SQLitePreparedCallRecoveryStore(
        str(tmp_path / "recovery.db"),
        protector=HMACSHA256RecordProtector(b"r" * 32),
    )
    approval_store = SQLiteApprovalStore(tmp_path / "approval.db")
    approval = ApprovalService(ActorAuthorizer(), store=approval_store)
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
    policy = Policy()
    restore_authorizer = SQLitePreparedCallRestoreAuthorizer(recovery_store, approval)
    gateway = ToolGateway(
        registry, policy, approval_verifier=approval,
        prepared_call_restore_authorizer=restore_authorizer,
    )
    coordinator = PreparedCallRecoveryCoordinator(
        recovery_store=recovery_store, approval_service=approval,
        tool_gateway=gateway, restore_authorizer=restore_authorizer,
    )
    checkpoints = InMemoryCheckpointStore()
    runtime = ApprovalGatedToolRuntime(
        tool_gateway=gateway, approval_service=approval,
        checkpoint_store=checkpoints, recovery_coordinator=coordinator,
        recovery_policy_version="policy:d3e1:v1",
    )
    task = TaskEnvelope(
        task_id="task:d3e1", actor_ref="requester:1", scope="crm:tenant:1",
        objective="Update one customer record", task_class=TaskClass.EXECUTION,
    )
    step = PlanStep(
        step_id="step:d3e1", kind="tool",
        required_capability=("crm", "update_customer"),
        side_effect_class=SideEffectClass.CONSEQUENTIAL,
    )
    plan = Plan(
        plan_id="plan:d3e1", task_id=task.task_id, version=1, steps=(step,),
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
        task=task, plan=plan, run_id="run:d3e1", step_id=step.step_id,
        tool_request=tool, budget=ExecutionBudget(max_tool_calls=1),
    )
    return runtime, approval, adapter, policy, checkpoints, recovery_store, request


def test_durable_bridge_persists_recovery_and_approval_before_returning_pending(tmp_path):
    runtime, approval, adapter, policy, checkpoints, recovery, request = make_runtime(tmp_path)

    result = runtime.prepare(request)

    assert result.pending_approval is True
    assert result.approval_ref is not None
    record = recovery.get_by_run_step(request.run_id, request.step_id) if hasattr(recovery, "get_by_run_step") else None
    if record is None:
        records = recovery.list_records(limit=20) if hasattr(recovery, "list_records") else ()
        record = next(item for item in records if item.run_id == request.run_id)
    assert record.state is PreparedCallState.AWAITING_APPROVAL
    assert record.approval_ref == result.approval_ref
    assert approval.get(result.approval_ref).status is ApprovalStatus.PENDING
    assert checkpoints.load(request.run_id).run.state is RunState.AWAITING_APPROVAL
    assert policy.calls == 1
    assert adapter.calls == []


def test_durable_bridge_approval_executes_via_recovery_coordinator_once(tmp_path):
    runtime, approval, adapter, policy, checkpoints, recovery, request = make_runtime(tmp_path)
    pending = runtime.prepare(request)

    result = runtime.approve(
        request.run_id, pending.approval_ref, approver_ref="approver:1",
    )

    assert result.completed is True
    assert result.gateway_result.result.outcome is ToolOutcome.SUCCEEDED
    assert result.checkpoint.run.state is RunState.SUCCEEDED
    assert result.checkpoint.steps[0].state is StepState.SUCCEEDED
    assert approval.get(pending.approval_ref).status is ApprovalStatus.CONSUMED
    records = recovery.list_records(limit=20) if hasattr(recovery, "list_records") else ()
    record = next(item for item in records if item.run_id == request.run_id)
    assert record.state is PreparedCallState.SUCCEEDED
    assert policy.calls == 1
    assert len(adapter.calls) == 1


def test_durable_bridge_rejection_is_mirrored_without_adapter_execution(tmp_path):
    runtime, approval, adapter, policy, checkpoints, recovery, request = make_runtime(tmp_path)
    pending = runtime.prepare(request)

    result = runtime.reject(
        request.run_id, pending.approval_ref, approver_ref="approver:1",
    )

    assert result.checkpoint.run.state is RunState.CANCELLED
    assert result.checkpoint.steps[0].state is StepState.CANCELLED
    assert approval.get(pending.approval_ref).status is ApprovalStatus.REJECTED
    records = recovery.list_records(limit=20) if hasattr(recovery, "list_records") else ()
    record = next(item for item in records if item.run_id == request.run_id)
    assert record.state is PreparedCallState.REJECTED
    assert adapter.calls == []
