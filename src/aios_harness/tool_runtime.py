"""H010-D2 approval-gated tool orchestration with opt-in D3-E1 recovery bridging.

The default path remains process-local. When a durable recovery coordinator is
injected, preparation and same-process approval execution are mirrored into the
authenticated recovery store. Restart continuation is intentionally not enabled
in this slice.
"""
from __future__ import annotations

from dataclasses import dataclass, replace
from datetime import datetime, timezone
from threading import RLock
from typing import Any

from .approval import ApprovalRecord, ApprovalService, ApprovalStatus
from .contracts import Plan, SideEffectClass, TaskClass, TaskEnvelope, ToolOutcome
from .evaluator import (
    DeterministicEvaluator, EvaluationInput, EvaluationProfile, EvaluationReport,
    RecoveryPlan, RecoveryPlanner, ToolExecutionObservation,
)
from .gateway import (
    GatewayResult, PermissionEffect, PreparedToolCall, ToolGateway, ToolRequest,
)
from .kernel import (
    CheckpointStore, ExecutionBudget, ExecutionCheckpoint, ExecutionUsage,
    InMemoryCheckpointStore,
)
from .recovery import PreparedCallState
from .reconciliation import RestartRecoveryClass, RestartRecoveryReconciler
from .state import (
    RunRecord, RunState, StepRecord, StepState, transition_run, transition_step,
)


class ToolRuntimeError(RuntimeError):
    """Base error for approval-gated tool orchestration."""


class ToolRuntimeIdentityError(ToolRuntimeError):
    """Raised when a tool request is not bound to its task and plan."""


class ToolRuntimePolicyError(ToolRuntimeError):
    """Raised when a request is outside the supported H010-D2 slice."""


@dataclass(frozen=True)
class ToolRunRequest:
    task: TaskEnvelope
    plan: Plan
    run_id: str
    step_id: str
    tool_request: ToolRequest
    budget: ExecutionBudget = ExecutionBudget()

    def __post_init__(self) -> None:
        if not isinstance(self.task, TaskEnvelope) or not isinstance(self.plan, Plan):
            raise ValueError("task and plan must be typed contracts")
        if not isinstance(self.run_id, str) or not self.run_id.strip():
            raise ValueError("run_id must be a non-empty string")
        if not isinstance(self.step_id, str) or not self.step_id.strip():
            raise ValueError("step_id must be a non-empty string")
        if not isinstance(self.tool_request, ToolRequest):
            raise ValueError("tool_request must be a ToolRequest")
        if not isinstance(self.budget, ExecutionBudget):
            raise ValueError("budget must be an ExecutionBudget")


@dataclass(frozen=True)
class ToolRunResult:
    run_id: str
    checkpoint: ExecutionCheckpoint
    pending_approval: bool
    approval_ref: str | None = None
    gateway_result: GatewayResult | None = None
    evaluation: EvaluationReport | None = None
    recovery: RecoveryPlan | None = None
    completed: bool = False
    recovery_record_id: str | None = None


@dataclass(frozen=True)
class _PendingTool:
    request: ToolRunRequest
    prepared: PreparedToolCall
    approval: ApprovalRecord
    recovery_record_id: str | None = None


class ApprovalGatedToolRuntime:
    """Coordinates D1 prepare, H004 approval, D1 execution, H006 and H008.

    Only one consequential tool step is accepted. The ApprovalService passed
    here must also be the verifier configured on ToolGateway. Prepared handles
    are process-local; no cross-process continuation is claimed.
    """

    def __init__(
        self,
        *,
        tool_gateway: ToolGateway,
        approval_service: ApprovalService,
        checkpoint_store: CheckpointStore | None = None,
        evaluator: DeterministicEvaluator | None = None,
        recovery_planner: RecoveryPlanner | None = None,
        recovery_coordinator: Any | None = None,
        recovery_policy_version: str | None = None,
    ) -> None:
        if not callable(getattr(tool_gateway, "prepare", None)) or not callable(
            getattr(tool_gateway, "invoke_prepared", None)
        ):
            raise ValueError("tool_gateway must implement prepare and invoke_prepared")
        if not callable(getattr(approval_service, "create_request", None)) or not callable(
            getattr(approval_service, "approve", None)
        ) or not callable(getattr(approval_service, "verify", None)):
            raise ValueError("approval_service does not implement the H004 approval contract")
        self.tool_gateway = tool_gateway
        self.approval_service = approval_service
        self.checkpoint_store = checkpoint_store or InMemoryCheckpointStore()
        if not all(callable(getattr(self.checkpoint_store, name, None)) for name in ("load", "save")):
            raise ValueError("checkpoint_store must implement load and save")
        self.evaluator = evaluator or DeterministicEvaluator()
        self.recovery_planner = recovery_planner or RecoveryPlanner()
        if recovery_coordinator is not None:
            required = ("create_record", "bind_approval", "synchronize_approval", "execute_approved")
            if not all(callable(getattr(recovery_coordinator, name, None)) for name in required):
                raise ValueError("recovery_coordinator does not implement the D3-E1 bridge contract")
            if not isinstance(recovery_policy_version, str) or not recovery_policy_version.strip():
                raise ValueError("recovery_policy_version is required with a durable recovery coordinator")
        elif recovery_policy_version is not None:
            raise ValueError("recovery_policy_version requires recovery_coordinator")
        self.recovery_coordinator = recovery_coordinator
        self.recovery_policy_version = recovery_policy_version
        self._pending: dict[str, _PendingTool] = {}
        self._lock = RLock()

    def prepare(self, request: ToolRunRequest) -> ToolRunResult:
        if not isinstance(request, ToolRunRequest):
            raise ValueError("request must be a ToolRunRequest")
        task, plan, tool = request.task, request.plan, request.tool_request
        if plan.task_id != task.task_id:
            raise ToolRuntimeIdentityError("plan task_id does not match task")
        if task.task_class is not TaskClass.EXECUTION:
            raise ToolRuntimePolicyError("H010-D2 tool orchestration requires an EXECUTION task")
        steps = tuple(step for step in plan.steps if step.step_id == request.step_id)
        if len(plan.steps) != 1 or len(steps) != 1:
            raise ToolRuntimePolicyError("H010-D2 currently supports exactly one tool step")
        step = steps[0]
        if step.side_effect_class is SideEffectClass.NONE:
            raise ToolRuntimePolicyError("H010-D2 is limited to approval-gated side-effecting steps")
        capability = (tool.tool_name, tool.action)
        if step.required_capability != capability or capability not in plan.required_capabilities:
            raise ToolRuntimePolicyError("PlanStep and Plan required capabilities must match tool and action")
        if (tool.task_id, tool.plan_id, tool.plan_version, tool.step_id,
            tool.actor_ref, tool.scope) != (
            task.task_id, plan.plan_id, plan.version, step.step_id, task.actor_ref, task.scope
        ):
            raise ToolRuntimeIdentityError("ToolRequest identity does not match task, plan, step, actor and scope")
        if tool.approval_ref is not None:
            raise ToolRuntimePolicyError("approval_ref is issued by H004, not supplied by the caller")
        if request.budget.max_tool_calls < 1:
            raise ToolRuntimePolicyError("execution budget must allow at least one tool call")
        if self.checkpoint_store.load(request.run_id) is not None:
            raise ToolRuntimePolicyError("run_id already exists; duplicate preparation is blocked")

        prepared = self.tool_gateway.prepare(tool)
        permission = prepared.permission_request
        if permission.side_effect_class is not step.side_effect_class:
            self.tool_gateway.discard_prepared(prepared.prepared_call_ref)
            raise ToolRuntimePolicyError("registered ToolSpec side-effect class differs from PlanStep")
        if prepared.permission_decision.effect is not PermissionEffect.REQUIRE_APPROVAL or not prepared.requires_approval:
            self.tool_gateway.discard_prepared(prepared.prepared_call_ref)
            raise ToolRuntimePolicyError("all side-effecting H010-D2 calls must require explicit approval")

        recovery_record = None
        if self.recovery_coordinator is not None:
            try:
                recovery_record = self.recovery_coordinator.create_record(
                    run_id=request.run_id, prepared=prepared,
                    policy_version=self.recovery_policy_version,
                )
            except Exception:
                self.tool_gateway.discard_prepared(prepared.prepared_call_ref)
                raise
        try:
            approval = self.approval_service.create_request(
                permission, prepared.permission_decision, requested_by=task.actor_ref,
            )
            if recovery_record is not None:
                self.recovery_coordinator.bind_approval(
                    recovery_record.record_id, approval.approval_ref,
                )
        except Exception:
            self.tool_gateway.discard_prepared(prepared.prepared_call_ref)
            # Approval creation and durable binding span H004 and D3 stores.
            # If binding fails, compensate the still-pre-execution D3 record
            # to ABORTED so a partially prepared call cannot remain restorable.
            if recovery_record is not None:
                try:
                    current = self.recovery_coordinator.recovery_store.get(
                        recovery_record.record_id,
                    )
                    if current.state in {
                        PreparedCallState.PREPARED,
                        PreparedCallState.AWAITING_APPROVAL,
                        PreparedCallState.APPROVED,
                    }:
                        self.recovery_coordinator.recovery_store.transition(
                            recovery_record.record_id,
                            expected_version=current.version,
                            new_state=PreparedCallState.ABORTED,
                            reason_code="prepare_approval_setup_failed",
                        )
                except Exception:
                    # Preserve the original preparation error. If compensation
                    # itself fails, reconciliation must treat the record as
                    # unresolved; never attempt execution from this path.
                    pass
            raise
        now = datetime.now(timezone.utc)
        run = RunRecord(request.run_id, task.task_id, state=RunState.PLANNING, updated_at=now)
        step_record = StepRecord(step.step_id, request.run_id, updated_at=now)
        run = transition_run(
            run, RunState.AWAITING_APPROVAL, actor="h010d2", reason="tool_approval_requested",
            expected_version=run.version, at=now,
        )
        step_record = transition_step(
            step_record, StepState.READY, actor="h010d2", reason="tool_prepared",
            expected_version=step_record.version, at=now,
        )
        step_record = transition_step(
            step_record, StepState.RUNNING, actor="h010d2", reason="permission_evaluated",
            expected_version=step_record.version, at=now,
        )
        step_record = transition_step(
            step_record, StepState.AWAITING_APPROVAL, actor="h010d2",
            reason="explicit_approval_required", expected_version=step_record.version, at=now,
        )
        checkpoint = ExecutionCheckpoint(
            run=run, plan=plan, steps=(step_record,), outputs={},
            usage=ExecutionUsage(), checkpoint_version=1, budget=request.budget,
        )
        # Persist the approval wait before returning a user-visible approval reference.
        try:
            self.checkpoint_store.save(checkpoint, expected_version=None)
        except Exception:
            self.tool_gateway.discard_prepared(prepared.prepared_call_ref)
            raise
        with self._lock:
            self._pending[request.run_id] = _PendingTool(
                request, prepared, approval,
                recovery_record.record_id if recovery_record is not None else None,
            )
        return ToolRunResult(
            run_id=request.run_id, checkpoint=checkpoint, pending_approval=True,
            approval_ref=approval.approval_ref,
            recovery_record_id=recovery_record.record_id if recovery_record is not None else None,
        )

    def approve(self, run_id: str, approval_ref: str, *, approver_ref: str) -> ToolRunResult:
        with self._lock:
            pending = self._pending.get(run_id)
        if pending is None:
            raise ToolRuntimePolicyError(
                "prepared tool handle is unavailable; process restart or unknown run requires reconciliation"
            )
        if pending.approval.approval_ref != approval_ref:
            raise ToolRuntimeIdentityError("approval_ref does not match the pending run")
        record = self.approval_service.get(approval_ref)
        if (record.permission_request != pending.prepared.permission_request
            or record.decision_ref != pending.prepared.permission_decision.decision_ref
            or record.requested_by != pending.request.task.actor_ref):
            raise ToolRuntimeIdentityError("approval binding differs from the prepared tool call")
        self.approval_service.approve(approval_ref, approver_ref=approver_ref)
        if self.recovery_coordinator is not None:
            if pending.recovery_record_id is None:
                raise ToolRuntimePolicyError("durable recovery record is missing for this run")
            # H004 is authoritative. Synchronize its committed decision before
            # writing RUNNING or asking the recovery coordinator to claim execution.
            self.recovery_coordinator.synchronize_approval(pending.recovery_record_id)

        checkpoint = self.checkpoint_store.load(run_id)
        if checkpoint is None or checkpoint.run.state is not RunState.AWAITING_APPROVAL:
            raise ToolRuntimePolicyError("durable approval-wait checkpoint is missing or in the wrong state")
        now = datetime.now(timezone.utc)
        run = transition_run(
            checkpoint.run, RunState.READY, actor="h010d2", reason="approval_granted",
            expected_version=checkpoint.run.version, at=now,
        )
        run = transition_run(
            run, RunState.RUNNING, actor="h010d2", reason="tool_execution_started",
            expected_version=run.version, at=now,
        )
        step = transition_step(
            checkpoint.steps[0], StepState.READY, actor="h010d2", reason="approval_granted",
            expected_version=checkpoint.steps[0].version, at=now,
        )
        step = transition_step(
            step, StepState.RUNNING, actor="h010d2", reason="tool_execution_started",
            expected_version=step.version, at=now,
        )
        running = replace(
            checkpoint, run=run, steps=(step,),
            checkpoint_version=checkpoint.checkpoint_version + 1,
        )
        # Write-ahead checkpoint: if this save fails, the adapter is never invoked.
        self.checkpoint_store.save(running, expected_version=checkpoint.checkpoint_version)

        if self.recovery_coordinator is not None:
            from .recovery_runtime import RecoveryExecutionUncertain

            # The original D2 handle is no longer needed: D3-D restores a fresh
            # process-local capability from the authenticated durable record.
            self.tool_gateway.discard_prepared(pending.prepared.prepared_call_ref)
            try:
                recovered = self.recovery_coordinator.execute_approved(
                    pending.recovery_record_id, pending.request.tool_request,
                )
            except RecoveryExecutionUncertain as exc:
                return self._finish_uncertain(pending, running, type(exc).__name__)
            result = recovered.gateway_result
        else:
            try:
                result = self.tool_gateway.invoke_prepared(
                    pending.prepared.prepared_call_ref, approval_ref=approval_ref,
                )
            except Exception as exc:
                # The approval may already have been consumed. Never retry an uncertain side effect.
                return self._finish_uncertain(pending, running, type(exc).__name__)

        return self._finish_result(pending, running, result)

    def resume_approved(
        self, request: ToolRunRequest, *, recovery_record_id: str,
        tool_spec_digest: str, policy_version: str,
        authorize_restart: Any,
    ) -> ToolRunResult:
        """Continue one approved call after restart with fresh H003 capability.

        The host must supply authenticated request identity, current ToolSpec and
        policy fingerprints, and an independent current-policy authorization
        callback. A claimed call is never replayed.
        """
        if self.recovery_coordinator is None:
            raise ToolRuntimePolicyError("restart continuation requires the durable D3 recovery coordinator")
        if not callable(authorize_restart):
            raise ValueError("authorize_restart must be a trusted host callback")
        task, plan, tool = request.task, request.plan, request.tool_request
        if plan.task_id != task.task_id or task.task_class is not TaskClass.EXECUTION:
            raise ToolRuntimeIdentityError("restart task and plan identity is invalid")
        steps = tuple(step for step in plan.steps if step.step_id == request.step_id)
        if len(plan.steps) != 1 or len(steps) != 1:
            raise ToolRuntimePolicyError("restart continuation supports exactly one tool step")
        step = steps[0]
        if step.side_effect_class is SideEffectClass.NONE or step.required_capability != (tool.tool_name, tool.action):
            raise ToolRuntimePolicyError("restart step capability or side-effect class is invalid")
        if (tool.task_id, tool.plan_id, tool.plan_version, tool.step_id, tool.actor_ref, tool.scope) != (
            task.task_id, plan.plan_id, plan.version, step.step_id, task.actor_ref, task.scope
        ) or tool.approval_ref is not None:
            raise ToolRuntimeIdentityError("restart ToolRequest does not match trusted task and plan identity")
        if authorize_restart(request) is not True:
            raise ToolRuntimePolicyError("current host policy denied restart continuation")

        durable_before = self.recovery_coordinator.recovery_store.get(recovery_record_id)
        if durable_before.run_id != request.run_id or durable_before.state not in {
            PreparedCallState.AWAITING_APPROVAL, PreparedCallState.APPROVED,
        }:
            raise ToolRuntimePolicyError("recovery record is not an eligible unclaimed restart candidate")

        reconciler = RestartRecoveryReconciler(
            recovery_store=self.recovery_coordinator.recovery_store,
            approval_service=self.approval_service,
            checkpoint_store=self.checkpoint_store,
        )
        inspected = reconciler.reconcile(
            recovery_record_id, tool, tool_spec_digest=tool_spec_digest,
            policy_version=policy_version,
        )
        if inspected.classification is not RestartRecoveryClass.APPROVED_WAITING_EXECUTION:
            raise ToolRuntimePolicyError(
                f"restart call is not eligible: {inspected.classification.value}:{inspected.reason_code}"
            )

        restored = self.recovery_coordinator.restore(recovery_record_id, tool)
        try:
            approval = self.approval_service.expire_if_due(restored.record.approval_ref)
        except Exception:
            self.tool_gateway.discard_prepared(restored.prepared.prepared_call_ref)
            raise
        if approval.status is ApprovalStatus.EXPIRED:
            self.tool_gateway.discard_prepared(restored.prepared.prepared_call_ref)
            reconciler.reconcile(
                recovery_record_id, tool, tool_spec_digest=tool_spec_digest,
                policy_version=policy_version,
            )
            raise ToolRuntimePolicyError("H004 approval expired before restart execution")
        if restored.approval_status is not ApprovalStatus.APPROVED or approval.status is not ApprovalStatus.APPROVED:
            self.tool_gateway.discard_prepared(restored.prepared.prepared_call_ref)
            raise ToolRuntimePolicyError("H004 approval changed before restart execution")

        try:
            claimed = self.recovery_coordinator.recovery_store.transition(
                recovery_record_id, expected_version=restored.record.version,
                new_state=PreparedCallState.EXECUTION_CLAIMED,
                reason_code="restart_execution_claimed_before_approval_consumption",
            )
        except Exception:
            self.tool_gateway.discard_prepared(restored.prepared.prepared_call_ref)
            raise

        try:
            checkpoint = self.checkpoint_store.load(request.run_id)
        except Exception:
            self.tool_gateway.discard_prepared(restored.prepared.prepared_call_ref)
            self.recovery_coordinator.recovery_store.transition(
                recovery_record_id, expected_version=claimed.version,
                new_state=PreparedCallState.UNKNOWN,
                reason_code="restart_checkpoint_read_failed_after_claim",
            )
            raise
        if checkpoint is None or checkpoint.run.state not in {RunState.AWAITING_APPROVAL, RunState.READY}:
            self.tool_gateway.discard_prepared(restored.prepared.prepared_call_ref)
            self.recovery_coordinator.recovery_store.transition(
                recovery_record_id, expected_version=claimed.version,
                new_state=PreparedCallState.UNKNOWN,
                reason_code="restart_checkpoint_unavailable_after_claim",
            )
            raise ToolRuntimePolicyError("checkpoint unavailable after durable claim; execution was not attempted")
        checkpoint_steps = [item for item in checkpoint.steps if item.step_id == request.step_id]
        if (len(checkpoint_steps) != 1 or checkpoint.run.task_id != task.task_id
            or checkpoint.plan != plan or checkpoint.run.run_id != request.run_id
            or checkpoint_steps[0].run_id != request.run_id):
            self.tool_gateway.discard_prepared(restored.prepared.prepared_call_ref)
            self.recovery_coordinator.recovery_store.transition(
                recovery_record_id, expected_version=claimed.version,
                new_state=PreparedCallState.UNKNOWN,
                reason_code="restart_checkpoint_binding_changed_after_claim",
            )
            raise ToolRuntimeIdentityError("checkpoint binding changed after durable claim")

        step_record = checkpoint_steps[0]
        if step_record.state not in {StepState.AWAITING_APPROVAL, StepState.READY}:
            self.tool_gateway.discard_prepared(restored.prepared.prepared_call_ref)
            self.recovery_coordinator.recovery_store.transition(
                recovery_record_id, expected_version=claimed.version,
                new_state=PreparedCallState.UNKNOWN,
                reason_code="restart_checkpoint_step_state_not_executable",
            )
            raise ToolRuntimePolicyError(
                "checkpoint step is not in an approval-waiting or ready state"
            )

        now = datetime.now(timezone.utc)
        run = checkpoint.run
        if run.state is RunState.AWAITING_APPROVAL:
            run = transition_run(run, RunState.READY, actor="h010d3e3", reason="restart_approval_confirmed", expected_version=run.version, at=now)
        if step_record.state is StepState.AWAITING_APPROVAL:
            step_record = transition_step(step_record, StepState.READY, actor="h010d3e3", reason="restart_approval_confirmed", expected_version=step_record.version, at=now)
        if run.state is RunState.READY:
            run = transition_run(run, RunState.RUNNING, actor="h010d3e3", reason="restart_execution_claimed", expected_version=run.version, at=now)
        if step_record.state is StepState.READY:
            step_record = transition_step(step_record, StepState.RUNNING, actor="h010d3e3", reason="restart_execution_claimed", expected_version=step_record.version, at=now)
        running = replace(
            checkpoint, run=run,
            steps=tuple(step_record if item.step_id == request.step_id else item for item in checkpoint.steps),
            checkpoint_version=checkpoint.checkpoint_version + 1,
        )
        try:
            self.checkpoint_store.save(running, expected_version=checkpoint.checkpoint_version)
        except Exception:
            self.tool_gateway.discard_prepared(restored.prepared.prepared_call_ref)
            self.recovery_coordinator.recovery_store.transition(
                recovery_record_id, expected_version=claimed.version,
                new_state=PreparedCallState.UNKNOWN,
                reason_code="restart_running_checkpoint_persist_failed_after_claim",
            )
            raise

        pending = _PendingTool(request, restored.prepared, approval, recovery_record_id)
        try:
            gateway_result = self.tool_gateway.invoke_prepared(
                restored.prepared.prepared_call_ref, approval_ref=approval.approval_ref,
            )
        except Exception as exc:
            self.tool_gateway.discard_prepared(restored.prepared.prepared_call_ref)
            self.recovery_coordinator.recovery_store.transition(
                recovery_record_id, expected_version=claimed.version,
                new_state=PreparedCallState.UNKNOWN,
                reason_code=f"restart_execution_uncertain_{type(exc).__name__}",
            )
            return self._finish_uncertain(pending, running, type(exc).__name__)

        outcome = gateway_result.result.outcome
        durable_state = (
            PreparedCallState.SUCCEEDED if outcome is ToolOutcome.SUCCEEDED else
            PreparedCallState.FAILED if outcome in {ToolOutcome.FAILED, ToolOutcome.REJECTED} else
            PreparedCallState.UNKNOWN
        )
        self.recovery_coordinator.recovery_store.transition(
            recovery_record_id, expected_version=claimed.version,
            new_state=durable_state, reason_code=f"restart_adapter_{outcome.value}",
        )
        return self._finish_result(pending, running, gateway_result)

    def reject(self, run_id: str, approval_ref: str, *, approver_ref: str) -> ToolRunResult:
        with self._lock:
            pending = self._pending.get(run_id)
        if pending is None or pending.approval.approval_ref != approval_ref:
            raise ToolRuntimeIdentityError("approval does not match an in-process pending run")
        self.approval_service.reject(approval_ref, approver_ref=approver_ref)
        if self.recovery_coordinator is not None:
            if pending.recovery_record_id is None:
                raise ToolRuntimePolicyError("durable recovery record is missing for this run")
            self.recovery_coordinator.synchronize_approval(pending.recovery_record_id)
        checkpoint = self.checkpoint_store.load(run_id)
        if checkpoint is None or checkpoint.run.state is not RunState.AWAITING_APPROVAL:
            raise ToolRuntimePolicyError("approval-wait checkpoint is missing or invalid")
        now = datetime.now(timezone.utc)
        run = transition_run(
            checkpoint.run, RunState.CANCELLED, actor=approver_ref,
            reason="approval_rejected", expected_version=checkpoint.run.version, at=now,
        )
        step = transition_step(
            checkpoint.steps[0], StepState.CANCELLED, actor=approver_ref,
            reason="approval_rejected", expected_version=checkpoint.steps[0].version, at=now,
        )
        final = replace(
            checkpoint, run=run, steps=(step,),
            checkpoint_version=checkpoint.checkpoint_version + 1,
        )
        self.checkpoint_store.save(final, expected_version=checkpoint.checkpoint_version)
        with self._lock:
            self._pending.pop(run_id, None)
        return ToolRunResult(run_id, final, pending_approval=False, approval_ref=approval_ref)

    def _finish_uncertain(
        self, pending: _PendingTool, checkpoint: ExecutionCheckpoint, reason: str,
    ) -> ToolRunResult:
        now = datetime.now(timezone.utc)
        run = transition_run(
            checkpoint.run, RunState.FAILED, actor="h010d2",
            reason="tool_execution_outcome_unknown", expected_version=checkpoint.run.version, at=now,
        )
        step = transition_step(
            checkpoint.steps[0], StepState.UNKNOWN, actor="h010d2",
            reason="tool_execution_outcome_unknown", expected_version=checkpoint.steps[0].version, at=now,
        )
        final = replace(
            checkpoint, run=run, steps=(step,),
            checkpoint_version=checkpoint.checkpoint_version + 1,
        )
        self.checkpoint_store.save(final, expected_version=checkpoint.checkpoint_version)
        observation = ToolExecutionObservation(
            call_id=f"{pending.request.run_id}:{pending.request.step_id}",
            side_effect_class=pending.prepared.permission_request.side_effect_class,
            outcome=ToolOutcome.UNKNOWN, retryable=False,
        )
        report = self.evaluator.evaluate(
            EvaluationInput(checkpoint=final, output=None, tool_observations=(observation,)),
            EvaluationProfile(require_context=False, require_output_non_empty=False),
        )
        recovery = self.recovery_planner.plan(final, (observation,), report)
        with self._lock:
            self._pending.pop(pending.request.run_id, None)
        return ToolRunResult(pending.request.run_id, final, False,
                             pending.approval.approval_ref, evaluation=report, recovery=recovery)

    def _finish_result(
        self, pending: _PendingTool, checkpoint: ExecutionCheckpoint, result: GatewayResult,
    ) -> ToolRunResult:
        outcome = result.result.outcome
        target = StepState.SUCCEEDED if outcome is ToolOutcome.SUCCEEDED else (
            StepState.UNKNOWN if outcome in {ToolOutcome.UNKNOWN, ToolOutcome.PARTIAL} else StepState.FAILED
        )
        run_target = RunState.SUCCEEDED if target is StepState.SUCCEEDED else RunState.FAILED
        now = datetime.now(timezone.utc)
        run = transition_run(
            checkpoint.run, run_target, actor="h010d2", reason=f"tool_{outcome.value}",
            expected_version=checkpoint.run.version, at=now,
        )
        step = transition_step(
            checkpoint.steps[0], target, actor="h010d2", reason=f"tool_{outcome.value}",
            expected_version=checkpoint.steps[0].version, at=now,
        )
        output_ref = result.result.normalized_output_ref
        outputs = {pending.request.step_id: output_ref} if output_ref is not None else {}
        usage = replace(checkpoint.usage, tool_calls=checkpoint.usage.tool_calls + 1)
        final = replace(
            checkpoint, run=run, steps=(step,), outputs=outputs, usage=usage,
            checkpoint_version=checkpoint.checkpoint_version + 1,
        )
        # If this save fails, the preceding RUNNING checkpoint remains. It is not replayable.
        self.checkpoint_store.save(final, expected_version=checkpoint.checkpoint_version)
        observation = ToolExecutionObservation(
            call_id=result.call.call_id,
            side_effect_class=pending.prepared.permission_request.side_effect_class,
            outcome=outcome, retryable=False,
        )
        report = self.evaluator.evaluate(
            EvaluationInput(checkpoint=final, output=output_ref, tool_observations=(observation,)),
            EvaluationProfile(require_context=False, require_output_non_empty=False),
        )
        recovery = self.recovery_planner.plan(final, (observation,), report)
        with self._lock:
            self._pending.pop(pending.request.run_id, None)
        return ToolRunResult(
            pending.request.run_id, final, False, pending.approval.approval_ref,
            gateway_result=result, evaluation=report, recovery=recovery,
            completed=outcome is ToolOutcome.SUCCEEDED and report.verdict.value == "accept",
        )
