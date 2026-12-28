from __future__ import annotations

from dataclasses import replace

import pytest

from aios_harness.approval import ApprovalService, ApprovalStatus, SQLiteApprovalStore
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
from aios_harness.reconciliation import (
    RestartBindingError, RestartRecoveryClass, RestartRecoveryReconciler,
)
from aios_harness.state import RunState, StepState, transition_run, transition_step
from aios_harness.tool_runtime import ApprovalGatedToolRuntime, ToolRunRequest


class Policy:
    def __init__(self):
        self.calls = 0

    def evaluate(self, request):
        self.calls += 1
        return PermissionDecision(
            decision_ref="decision:e2:1", effect=PermissionEffect.REQUIRE_APPROVAL,
            reason_code="approval_required", request_digest=request.request_digest,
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
    def __init__(self):
        self.calls = []

    def invoke(self, call, *, timeout_seconds):
        self.calls.append(call)
        return AdapterResult(ToolOutcome.SUCCEEDED, normalized_output_ref="result:e2")


def make_case(tmp_path):
    recovery = SQLitePreparedCallRecoveryStore(
        str(tmp_path / "recovery.db"),
        protector=HMACSHA256RecordProtector(b"e" * 32),
    )
    approval = ApprovalService(
        ActorAuthorizer(), store=SQLiteApprovalStore(tmp_path / "approval.db"),
    )
    registry = ToolRegistry()
    adapter = Adapter()
    registry.register(ToolSpec(
        "crm", "v1", "update_customer",
        {"type": "object", "properties": {"customer_id": {"type": "string"}},
         "required": ["customer_id"], "additionalProperties": False},
        side_effect_class=SideEffectClass.CONSEQUENTIAL,
    ), adapter)
    policy = Policy()
    restore_authorizer = SQLitePreparedCallRestoreAuthorizer(recovery, approval)
    gateway = ToolGateway(
        registry, policy, approval_verifier=approval,
        prepared_call_restore_authorizer=restore_authorizer,
    )
    coordinator = PreparedCallRecoveryCoordinator(
        recovery_store=recovery, approval_service=approval,
        tool_gateway=gateway, restore_authorizer=restore_authorizer,
    )
    checkpoints = InMemoryCheckpointStore()
    runtime = ApprovalGatedToolRuntime(
        tool_gateway=gateway, approval_service=approval,
        checkpoint_store=checkpoints, recovery_coordinator=coordinator,
        recovery_policy_version="policy:e2:v1",
    )
    task = TaskEnvelope(
        task_id="task:e2", actor_ref="requester:1", scope="crm:tenant:1",
        objective="Update one customer", task_class=TaskClass.EXECUTION,
    )
    step = PlanStep(
        step_id="step:e2", kind="tool",
        required_capability=("crm", "update_customer"),
        side_effect_class=SideEffectClass.CONSEQUENTIAL,
    )
    plan = Plan(
        plan_id="plan:e2", task_id=task.task_id, version=1, steps=(step,),
        risk_tier=RiskTier.HIGH,
        required_capabilities=(("crm", "update_customer"),),
    )
    tool = ToolRequest(
        task_id=task.task_id, plan_id=plan.plan_id, plan_version=1,
        step_id=step.step_id, actor_ref=task.actor_ref, scope=task.scope,
        tool_name="crm", tool_version="v1", action="update_customer",
        arguments={"customer_id": "customer:1"}, resource_ref="customer:1",
    )
    request = ToolRunRequest(
        task=task, plan=plan, run_id="run:e2", step_id=step.step_id,
        tool_request=tool, budget=ExecutionBudget(max_tool_calls=1),
    )
    pending = runtime.prepare(request)
    record = recovery.get(pending.recovery_record_id)
    reconciler = RestartRecoveryReconciler(
        recovery_store=recovery, approval_service=approval,
        checkpoint_store=checkpoints,
    )
    return runtime, approval, adapter, policy, recovery, checkpoints, request, pending, record, reconciler


def reconcile(case):
    _, _, _, _, _, _, request, pending, record, reconciler = case
    return reconciler.reconcile(
        pending.recovery_record_id, request.tool_request,
        tool_spec_digest=record.tool_spec_digest, policy_version="policy:e2:v1",
    )


def test_restart_pending_approval_is_read_only_and_waits(tmp_path):
    case = make_case(tmp_path)
    result = reconcile(case)

    assert result.classification is RestartRecoveryClass.WAITING
    assert result.approval_status is ApprovalStatus.PENDING
    assert result.checkpoint_state is RunState.AWAITING_APPROVAL
    assert result.checkpoint_repaired is False
    assert case[2].calls == []
    assert case[3].calls == 1


def test_approved_h004_is_synchronized_but_never_executed_in_e2(tmp_path):
    case = make_case(tmp_path)
    _, approval, adapter, policy, recovery, _, request, pending, record, reconciler = case
    approval.approve(pending.approval_ref, approver_ref="approver:1")

    result = reconcile(case)

    assert result.classification is RestartRecoveryClass.APPROVED_WAITING_EXECUTION
    assert recovery.get(pending.recovery_record_id).state is PreparedCallState.APPROVED
    assert result.checkpoint_state is RunState.AWAITING_APPROVAL
    assert adapter.calls == []
    assert policy.calls == 1


def test_interrupted_claim_becomes_unknown_and_is_not_replayed(tmp_path):
    case = make_case(tmp_path)
    _, approval, adapter, _, recovery, _, request, pending, record, reconciler = case
    approval.approve(pending.approval_ref, approver_ref="approver:1")
    recovery.transition(
        pending.recovery_record_id, expected_version=2,
        new_state=PreparedCallState.APPROVED, reason_code="approved",
    )
    recovery.transition(
        pending.recovery_record_id, expected_version=3,
        new_state=PreparedCallState.EXECUTION_CLAIMED, reason_code="claimed",
    )

    result = reconcile(case)

    assert result.classification is RestartRecoveryClass.UNKNOWN_RECONCILE
    assert recovery.get(pending.recovery_record_id).state is PreparedCallState.UNKNOWN
    assert adapter.calls == []
    again = reconcile(case)
    assert again.classification is RestartRecoveryClass.UNKNOWN_RECONCILE
    assert adapter.calls == []


def test_terminal_success_repairs_stale_checkpoint_without_adapter(tmp_path):
    case = make_case(tmp_path)
    _, approval, adapter, _, recovery, checkpoints, request, pending, record, reconciler = case
    approval.approve(pending.approval_ref, approver_ref="approver:1")
    recovery.transition(
        pending.recovery_record_id, expected_version=2,
        new_state=PreparedCallState.APPROVED, reason_code="approved",
    )
    recovery.transition(
        pending.recovery_record_id, expected_version=3,
        new_state=PreparedCallState.EXECUTION_CLAIMED, reason_code="claimed",
    )
    assert approval.verify(
        pending.approval_ref, approval.get(pending.approval_ref).permission_request,
        PermissionDecision(
            decision_ref=record.decision_ref, effect=PermissionEffect.REQUIRE_APPROVAL,
            reason_code=record.decision_reason_code,
            request_digest=record.decision_request_digest, plan_id=record.plan_id,
            plan_version=record.plan_version, actor_ref=record.actor_ref,
            scope=record.scope, tool_name=record.tool_name, action=record.action,
            resource_ref=record.resource_ref,
        ),
    )
    recovery.transition(
        pending.recovery_record_id, expected_version=4,
        new_state=PreparedCallState.SUCCEEDED, reason_code="adapter_succeeded",
    )
    checkpoint = checkpoints.load(request.run_id)
    now_run = transition_run(
        checkpoint.run, RunState.READY, actor="test", reason="test_ready",
        expected_version=checkpoint.run.version,
    )
    now_run = transition_run(
        now_run, RunState.RUNNING, actor="test", reason="test_running",
        expected_version=now_run.version,
    )
    step = checkpoint.steps[0]
    step = transition_step(step, StepState.READY, actor="test", reason="test_ready", expected_version=step.version)
    step = transition_step(step, StepState.RUNNING, actor="test", reason="test_running", expected_version=step.version)
    checkpoints.save(
        replace(checkpoint, run=now_run, steps=(step,), checkpoint_version=checkpoint.checkpoint_version + 1),
        expected_version=checkpoint.checkpoint_version,
    )

    result = reconcile(case)

    assert result.classification is RestartRecoveryClass.SUCCEEDED
    assert result.checkpoint_repaired is True
    assert result.checkpoint_state is RunState.SUCCEEDED
    assert checkpoints.load(request.run_id).steps[0].state is StepState.SUCCEEDED
    assert adapter.calls == []


def test_changed_request_binding_fails_closed(tmp_path):
    case = make_case(tmp_path)
    _, _, adapter, _, _, _, request, pending, record, reconciler = case
    changed = replace(request.tool_request, resource_ref="customer:other")

    with pytest.raises(RestartBindingError):
        reconciler.reconcile(
            pending.recovery_record_id, changed,
            tool_spec_digest=record.tool_spec_digest, policy_version="policy:e2:v1",
        )
    assert adapter.calls == []
