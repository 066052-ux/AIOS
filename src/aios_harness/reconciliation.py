"""Read-only restart inspection and safe durable-state reconciliation (H010-D3-E2).

This module never restores a prepared H003 capability, consumes an H004
approval, claims execution, or invokes an adapter.
"""
from __future__ import annotations

from dataclasses import dataclass, replace
from datetime import datetime, timezone
from enum import Enum
import hashlib
import json
from typing import Any

from .approval import ApprovalNotFound, ApprovalService, ApprovalStatus
from .gateway import ToolRequest
from .kernel import CheckpointConflict, CheckpointStore, ExecutionCheckpoint
from .recovery import (
    PreparedCallRecoveryRecord, PreparedCallState,
    RecoveryRecordNotFound, RecoveryVersionConflict, SQLitePreparedCallRecoveryStore,
)
from .state import RunState, StepState, transition_run, transition_step


class RestartReconciliationError(RuntimeError):
    """Base error for fail-closed restart reconciliation."""


class RestartBindingError(RestartReconciliationError):
    """The submitted request or durable stores do not share one exact binding."""


class RestartRecoveryClass(str, Enum):
    WAITING = "waiting"
    ORPHAN_PREPARED = "orphan_prepared"
    APPROVED_WAITING_EXECUTION = "approved_waiting_execution"
    REJECTED = "rejected"
    EXPIRED = "expired"
    REVOKED = "revoked"
    ABORTED = "aborted"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    UNKNOWN_RECONCILE = "unknown_reconcile"
    RECONCILED = "reconciled"
    CONFLICT = "conflict"


@dataclass(frozen=True)
class RestartRecoveryResult:
    recovery_record_id: str
    recovery_state: PreparedCallState
    recovery_version: int
    approval_status: ApprovalStatus | None
    checkpoint_state: RunState | None
    classification: RestartRecoveryClass
    reason_code: str
    checkpoint_repaired: bool = False


def _digest(value: Any) -> str:
    try:
        encoded = json.dumps(
            value, sort_keys=True, separators=(",", ":"),
            ensure_ascii=False, allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise RestartBindingError("tool arguments are not canonical JSON data") from exc
    return hashlib.sha256(encoded).hexdigest()


def _optional_digest(value: str | None) -> str | None:
    return hashlib.sha256(value.encode("utf-8")).hexdigest() if value is not None else None


class RestartRecoveryReconciler:
    """Reconcile authenticated D3, H004 and H002 state without tool execution.

    The caller supplies the current ToolSpec fingerprint and policy version from
    trusted host configuration. This class does not access H003's registry or
    permission evaluator and never creates a prepared capability.
    """

    def __init__(
        self, *, recovery_store: SQLitePreparedCallRecoveryStore,
        approval_service: ApprovalService, checkpoint_store: CheckpointStore,
    ) -> None:
        for obj, methods, label in (
            (recovery_store, ("get", "transition"), "recovery_store"),
            (approval_service, ("get", "expire_if_due"), "approval_service"),
            (checkpoint_store, ("load", "save"), "checkpoint_store"),
        ):
            if any(not callable(getattr(obj, method, None)) for method in methods):
                raise ValueError(f"{label} does not implement the required durable interface")
        self.recovery_store = recovery_store
        self.approval_service = approval_service
        self.checkpoint_store = checkpoint_store

    def reconcile(
        self, recovery_record_id: str, request: ToolRequest, *,
        tool_spec_digest: str, policy_version: str,
    ) -> RestartRecoveryResult:
        if not isinstance(request, ToolRequest):
            raise ValueError("request must be a ToolRequest")
        if not isinstance(tool_spec_digest, str) or not tool_spec_digest.strip():
            raise ValueError("tool_spec_digest must be non-empty")
        if not isinstance(policy_version, str) or not policy_version.strip():
            raise ValueError("policy_version must be non-empty")

        record = self.recovery_store.get(recovery_record_id)
        self._verify_request(record, request, tool_spec_digest, policy_version)

        if record.state is PreparedCallState.PREPARED and record.approval_ref is None:
            return self._result(
                record, None, None, RestartRecoveryClass.ORPHAN_PREPARED,
                "prepared_record_has_no_durable_approval_binding", False,
            )

        checkpoint = self.checkpoint_store.load(record.run_id)
        if checkpoint is None:
            return self._result(
                record, None, None, RestartRecoveryClass.CONFLICT,
                "checkpoint_missing_no_plan_reconstruction", False,
            )
        self._verify_checkpoint(record, checkpoint)

        try:
            approval = self.approval_service.get(record.approval_ref) if record.approval_ref else None
            if approval is not None:
                approval = self.approval_service.expire_if_due(record.approval_ref)
        except ApprovalNotFound:
            approval = None

        if record.state is PreparedCallState.EXECUTION_CLAIMED:
            if approval is not None and not self._approval_binding_matches(record, approval):
                return self._result(
                    record, approval.status, checkpoint,
                    RestartRecoveryClass.CONFLICT, "claimed_approval_binding_mismatch", False,
                )
            try:
                updated = self.recovery_store.transition(
                    record.record_id, expected_version=record.version,
                    new_state=PreparedCallState.UNKNOWN,
                    reason_code="process_restart_during_execution_claim",
                )
            except RecoveryVersionConflict:
                latest = self.recovery_store.get(record.record_id)
                if latest.state not in {
                    PreparedCallState.UNKNOWN,
                    PreparedCallState.SUCCEEDED,
                    PreparedCallState.FAILED,
                    PreparedCallState.RECONCILED,
                }:
                    raise
                updated = latest
            if updated.state is PreparedCallState.UNKNOWN:
                repaired = self._repair_unknown_checkpoint(checkpoint, updated)
                fresh = self.checkpoint_store.load(record.run_id)
                return self._result(
                    updated, None if approval is None else approval.status, fresh,
                    RestartRecoveryClass.UNKNOWN_RECONCILE,
                    "explicit_reconciliation_required" if repaired is None
                    else "interrupted_claim_marked_unknown_no_replay",
                    False if repaired is None else repaired,
                )
            # A concurrent executor may have committed an authenticated terminal
            # outcome after this reconciler read EXECUTION_CLAIMED. Continue
            # through the normal terminal-state checks and checkpoint repair.
            record = updated

        if record.state is PreparedCallState.UNKNOWN:
            repaired = self._repair_unknown_checkpoint(checkpoint, record)
            fresh = self.checkpoint_store.load(record.run_id)
            already_repaired = (
                fresh is not None
                and fresh.run.state is RunState.FAILED
                and any(
                    step.step_id == record.step_id and step.state is StepState.UNKNOWN
                    for step in fresh.steps
                )
            )
            return self._result(
                record, None if approval is None else approval.status, fresh,
                RestartRecoveryClass.UNKNOWN_RECONCILE,
                "explicit_reconciliation_required" if repaired is None
                else "unknown_checkpoint_repaired_without_replay" if repaired
                else "unknown_checkpoint_already_repaired_no_replay" if already_repaired
                else "explicit_reconciliation_required",
                False if repaired is None else repaired,
            )

        if record.state is PreparedCallState.RECONCILED:
            if (
                approval is None
                or approval.status is not ApprovalStatus.CONSUMED
                or not self._approval_binding_matches(record, approval)
            ):
                return self._result(
                    record, None if approval is None else approval.status, checkpoint,
                    RestartRecoveryClass.CONFLICT,
                    "reconciled_record_requires_matching_consumed_approval", False,
                )
            return self._result(
                record, approval.status, checkpoint, RestartRecoveryClass.RECONCILED,
                "reconciled_record_is_terminal_checkpoint_outcome_not_persisted", False,
            )

        if record.state is PreparedCallState.ABORTED and approval is None:
            pass
        elif approval is None or not self._approval_binding_matches(record, approval):
            return self._result(
                record, None if approval is None else approval.status, checkpoint,
                RestartRecoveryClass.CONFLICT, "approval_missing_or_binding_mismatch", False,
            )

        if record.state is PreparedCallState.AWAITING_APPROVAL:
            target = {
                ApprovalStatus.APPROVED: PreparedCallState.APPROVED,
                ApprovalStatus.REJECTED: PreparedCallState.REJECTED,
                ApprovalStatus.REVOKED: PreparedCallState.REVOKED,
                ApprovalStatus.EXPIRED: PreparedCallState.EXPIRED,
            }.get(approval.status)
            if approval.status is ApprovalStatus.PENDING:
                if checkpoint.run.state is not RunState.AWAITING_APPROVAL:
                    return self._result(
                        record, approval.status, checkpoint, RestartRecoveryClass.CONFLICT,
                        "pending_approval_checkpoint_state_mismatch", False,
                    )
                return self._result(
                    record, approval.status, checkpoint, RestartRecoveryClass.WAITING,
                    "approval_still_pending", False,
                )
            if target is None:
                return self._result(
                    record, approval.status, checkpoint, RestartRecoveryClass.CONFLICT,
                    "unsupported_approval_state_for_pending_recovery", False,
                )
            record = self.recovery_store.transition(
                record.record_id, expected_version=record.version,
                new_state=target, reason_code=f"h004_{approval.status.value}",
            )

        if record.state is PreparedCallState.APPROVED and approval.status is ApprovalStatus.EXPIRED:
            record = self.recovery_store.transition(
                record.record_id, expected_version=record.version,
                new_state=PreparedCallState.EXPIRED, reason_code="h004_expired",
            )

        if record.state is PreparedCallState.APPROVED:
            if approval.status is not ApprovalStatus.APPROVED:
                return self._result(
                    record, approval.status, checkpoint, RestartRecoveryClass.CONFLICT,
                    "recovery_approved_but_h004_not_approved", False,
                )
            if checkpoint.run.state not in {RunState.AWAITING_APPROVAL, RunState.READY}:
                return self._result(
                    record, approval.status, checkpoint, RestartRecoveryClass.CONFLICT,
                    "approved_checkpoint_state_mismatch", False,
                )
            return self._result(
                record, approval.status, checkpoint,
                RestartRecoveryClass.APPROVED_WAITING_EXECUTION,
                "approval_synchronized_execution_not_enabled_in_e2", False,
            )

        terminal_approval = {
            PreparedCallState.REJECTED: ApprovalStatus.REJECTED,
            PreparedCallState.REVOKED: ApprovalStatus.REVOKED,
            PreparedCallState.EXPIRED: ApprovalStatus.EXPIRED,
            PreparedCallState.SUCCEEDED: ApprovalStatus.CONSUMED,
            PreparedCallState.FAILED: ApprovalStatus.CONSUMED,
            PreparedCallState.ABORTED: None,
        }
        if record.state in terminal_approval:
            expected = terminal_approval[record.state]
            if expected is not None and approval.status is not expected:
                return self._result(
                    record, approval.status, checkpoint, RestartRecoveryClass.CONFLICT,
                    "terminal_approval_state_mismatch", False,
                )
            repaired = self._repair_terminal_checkpoint(checkpoint, record)
            fresh = self.checkpoint_store.load(record.run_id)
            expected_run, expected_step = {
                PreparedCallState.REJECTED: (RunState.CANCELLED, StepState.CANCELLED),
                PreparedCallState.REVOKED: (RunState.CANCELLED, StepState.CANCELLED),
                PreparedCallState.EXPIRED: (RunState.EXPIRED, StepState.CANCELLED),
                PreparedCallState.SUCCEEDED: (RunState.SUCCEEDED, StepState.SUCCEEDED),
                PreparedCallState.FAILED: (RunState.FAILED, StepState.FAILED),
                PreparedCallState.ABORTED: (RunState.CANCELLED, StepState.CANCELLED),
            }[record.state]
            fresh_steps = [] if fresh is None else [
                step for step in fresh.steps if step.step_id == record.step_id
            ]
            if (
                fresh is None or fresh.run.state is not expected_run
                or len(fresh_steps) != 1 or fresh_steps[0].state is not expected_step
            ):
                return self._result(
                    record, None if approval is None else approval.status, fresh,
                    RestartRecoveryClass.CONFLICT,
                    "terminal_recovery_checkpoint_state_mismatch", False,
                )
            classification = {
                PreparedCallState.REJECTED: RestartRecoveryClass.REJECTED,
                PreparedCallState.REVOKED: RestartRecoveryClass.REVOKED,
                PreparedCallState.EXPIRED: RestartRecoveryClass.EXPIRED,
                PreparedCallState.SUCCEEDED: RestartRecoveryClass.SUCCEEDED,
                PreparedCallState.FAILED: RestartRecoveryClass.FAILED,
                PreparedCallState.ABORTED: RestartRecoveryClass.ABORTED,
            }[record.state]
            return self._result(
                record, None if approval is None else approval.status, fresh, classification,
                "checkpoint_repaired_from_authenticated_terminal_record" if repaired
                else "terminal_state_already_consistent", repaired,
            )

        return self._result(
            record, approval.status, checkpoint, RestartRecoveryClass.CONFLICT,
            "unlisted_state_combination_fail_closed", False,
        )

    @staticmethod
    def _verify_request(
        record: PreparedCallRecoveryRecord, request: ToolRequest,
        tool_spec_digest: str, policy_version: str,
    ) -> None:
        binding = (
            record.task_id == request.task_id
            and record.plan_id == request.plan_id
            and record.plan_version == request.plan_version
            and record.step_id == request.step_id
            and record.actor_ref == request.actor_ref
            and record.scope == request.scope
            and record.tool_name == request.tool_name
            and record.tool_version == request.tool_version
            and record.action == request.action
            and record.resource_ref == request.resource_ref
            and record.argument_digest == _digest(request.arguments)
            and record.idempotency_key_digest == _optional_digest(request.idempotency_key)
            and record.tool_spec_digest == tool_spec_digest
            and record.policy_version == policy_version
            and (request.approval_ref is None or request.approval_ref == record.approval_ref)
        )
        if not binding:
            raise RestartBindingError("request, ToolSpec or policy does not match the authenticated recovery record")

    @staticmethod
    def _approval_binding_matches(record: PreparedCallRecoveryRecord, approval: Any) -> bool:
        request = approval.permission_request
        return (
            approval.approval_ref == record.approval_ref
            and approval.requested_by == record.actor_ref
            and approval.decision_ref == record.decision_ref
            and request.task_id == record.task_id
            and request.plan_id == record.plan_id
            and request.plan_version == record.plan_version
            and request.step_id == record.step_id
            and request.actor_ref == record.actor_ref
            and request.scope == record.scope
            and request.tool_name == record.tool_name
            and request.tool_version == record.tool_version
            and request.action == record.action
            and request.resource_ref == record.resource_ref
            and request.side_effect_class.value == record.side_effect_class
            and request.arguments_digest == record.argument_digest
            and request.request_digest == record.decision_request_digest
        )

    @staticmethod
    def _verify_checkpoint(record: PreparedCallRecoveryRecord, checkpoint: ExecutionCheckpoint) -> None:
        steps = [step for step in checkpoint.steps if step.step_id == record.step_id]
        if (
            checkpoint.run.run_id != record.run_id
            or checkpoint.run.task_id != record.task_id
            or checkpoint.plan.task_id != record.task_id
            or checkpoint.plan.plan_id != record.plan_id
            or checkpoint.plan.version != record.plan_version
            or len(steps) != 1
            or steps[0].run_id != record.run_id
        ):
            raise RestartBindingError("H002 checkpoint identity does not match the recovery record")

    def _repair_unknown_checkpoint(
        self, checkpoint: ExecutionCheckpoint, record: PreparedCallRecoveryRecord,
    ) -> bool | None:
        steps = [step for step in checkpoint.steps if step.step_id == record.step_id]
        if checkpoint.run.state is RunState.FAILED and len(steps) == 1 and steps[0].state is StepState.UNKNOWN:
            return False
        if checkpoint.run.state is not RunState.RUNNING or len(steps) != 1 or steps[0].state is not StepState.RUNNING:
            return False
        now = datetime.now(timezone.utc)
        run = transition_run(
            checkpoint.run, RunState.FAILED, actor="h010d3e2",
            reason="interrupted_tool_execution_unknown",
            expected_version=checkpoint.run.version, at=now,
        )
        updated_step = transition_step(
            steps[0], StepState.UNKNOWN, actor="h010d3e2",
            reason="interrupted_tool_execution_unknown",
            expected_version=steps[0].version, at=now,
        )
        updated = replace(
            checkpoint, run=run,
            steps=tuple(updated_step if s.step_id == record.step_id else s for s in checkpoint.steps),
            checkpoint_version=checkpoint.checkpoint_version + 1,
        )
        try:
            self.checkpoint_store.save(updated, expected_version=checkpoint.checkpoint_version)
        except CheckpointConflict:
            latest = self.checkpoint_store.load(record.run_id)
            if latest is not None:
                latest_steps = [s for s in latest.steps if s.step_id == record.step_id]
                if (
                    latest.run.state is RunState.FAILED
                    and len(latest_steps) == 1
                    and latest_steps[0].state is StepState.UNKNOWN
                ):
                    return False
            return None
        return True

    def _repair_terminal_checkpoint(
        self, checkpoint: ExecutionCheckpoint, record: PreparedCallRecoveryRecord,
    ) -> bool:
        matching_steps = [s for s in checkpoint.steps if s.step_id == record.step_id]
        if len(matching_steps) != 1:
            return False
        step = matching_steps[0]
        if record.state in {PreparedCallState.SUCCEEDED, PreparedCallState.FAILED}:
            target_run = RunState.SUCCEEDED if record.state is PreparedCallState.SUCCEEDED else RunState.FAILED
            target_step = StepState.SUCCEEDED if record.state is PreparedCallState.SUCCEEDED else StepState.FAILED
            if checkpoint.run.state is target_run and step.state is target_step:
                return False
            if checkpoint.run.state is not RunState.RUNNING or step.state is not StepState.RUNNING:
                return False
        else:
            target_run = RunState.EXPIRED if record.state is PreparedCallState.EXPIRED else RunState.CANCELLED
            target_step = StepState.CANCELLED
            if checkpoint.run.state is target_run and step.state is target_step:
                return False
            if checkpoint.run.state is not RunState.AWAITING_APPROVAL or step.state is not StepState.AWAITING_APPROVAL:
                return False
        now = datetime.now(timezone.utc)
        run = transition_run(
            checkpoint.run, target_run, actor="h010d3e2",
            reason=f"reconciled_{record.state.value}",
            expected_version=checkpoint.run.version, at=now,
        )
        updated_step = transition_step(
            step, target_step, actor="h010d3e2",
            reason=f"reconciled_{record.state.value}",
            expected_version=step.version, at=now,
        )
        updated = replace(
            checkpoint, run=run,
            steps=tuple(updated_step if s.step_id == record.step_id else s for s in checkpoint.steps),
            checkpoint_version=checkpoint.checkpoint_version + 1,
        )
        try:
            self.checkpoint_store.save(updated, expected_version=checkpoint.checkpoint_version)
        except CheckpointConflict:
            latest = self.checkpoint_store.load(record.run_id)
            if latest is not None:
                latest_steps = [s for s in latest.steps if s.step_id == record.step_id]
                if (
                    latest.run.state is target_run
                    and len(latest_steps) == 1
                    and latest_steps[0].state is target_step
                ):
                    return False
            return False
        return True

    @staticmethod
    def _result(
        record: PreparedCallRecoveryRecord, approval_status: ApprovalStatus | None,
        checkpoint: ExecutionCheckpoint | None, classification: RestartRecoveryClass,
        reason_code: str, repaired: bool,
    ) -> RestartRecoveryResult:
        return RestartRecoveryResult(
            recovery_record_id=record.record_id, recovery_state=record.state,
            recovery_version=record.version, approval_status=approval_status,
            checkpoint_state=checkpoint.run.state if checkpoint else None,
            classification=classification, reason_code=reason_code,
            checkpoint_repaired=repaired,
        )
