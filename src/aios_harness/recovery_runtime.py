"""H010-D3-D durable prepared-call recovery coordinator.

Joins authenticated recovery records, H003 prepared-call restoration, and H004
single-use approvals. A claimed call is never replayed after process restart.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import uuid

from .approval import ApprovalService, ApprovalStatus
from .gateway import (
    GatewayResult, PermissionDecision, PermissionEffect, PermissionRequest,
    PreparedToolCall, ToolGateway, ToolRequest,
)
from .recovery import (
    PreparedCallRecoveryRecord, PreparedCallState,
    SQLitePreparedCallRecoveryStore,
)


class RecoveryCoordinatorError(RuntimeError):
    """Base error for durable prepared-call recovery orchestration."""


class RecoveryBindingError(RecoveryCoordinatorError):
    """Raised when H003, H004 and the authenticated recovery record disagree."""


class RecoveryExecutionUncertain(RecoveryCoordinatorError):
    """Execution may have reached an external adapter; reconcile, never replay."""


@dataclass(frozen=True)
class RestoredPreparedCall:
    record: PreparedCallRecoveryRecord
    prepared: PreparedToolCall
    approval_status: ApprovalStatus


@dataclass(frozen=True)
class RecoveryExecutionResult:
    record: PreparedCallRecoveryRecord
    gateway_result: GatewayResult


class SQLitePreparedCallRestoreAuthorizer:
    """Authorize H003 restoration against authenticated D3-B and H004 records."""

    def __init__(
        self, recovery_store: SQLitePreparedCallRecoveryStore,
        approval_service: ApprovalService,
    ) -> None:
        if not callable(getattr(recovery_store, "get", None)):
            raise ValueError("recovery_store must implement get")
        if not callable(getattr(approval_service, "get", None)):
            raise ValueError("approval_service must implement get")
        self.recovery_store = recovery_store
        self.approval_service = approval_service

    def authorize_restore(
        self, recovery_record_id: str, request: ToolRequest,
        permission_request: PermissionRequest, decision: PermissionDecision, *,
        tool_spec_digest: str, idempotency_key_digest: str | None,
    ) -> bool:
        try:
            record = self.recovery_store.get(recovery_record_id)
            if record.state not in {
                PreparedCallState.AWAITING_APPROVAL, PreparedCallState.APPROVED,
            } or not record.approval_ref:
                return False
            approval = self.approval_service.get(record.approval_ref)
            expected_status = (
                ApprovalStatus.PENDING
                if record.state is PreparedCallState.AWAITING_APPROVAL
                else ApprovalStatus.APPROVED
            )
            return (
                approval.status is expected_status
                and approval.approval_ref == record.approval_ref
                and approval.requested_by == record.actor_ref
                and approval.permission_request == permission_request
                and approval.decision_ref == record.decision_ref
                and record.task_id == request.task_id == permission_request.task_id
                and record.plan_id == request.plan_id == permission_request.plan_id
                and record.plan_version == request.plan_version == permission_request.plan_version
                and record.step_id == request.step_id == permission_request.step_id
                and record.actor_ref == request.actor_ref == permission_request.actor_ref
                and record.scope == request.scope == permission_request.scope
                and record.tool_name == request.tool_name == permission_request.tool_name
                and record.tool_version == request.tool_version == permission_request.tool_version
                and record.action == request.action == permission_request.action
                and record.resource_ref == request.resource_ref == permission_request.resource_ref
                and record.side_effect_class == permission_request.side_effect_class.value
                and record.argument_digest == permission_request.arguments_digest
                and record.decision_ref == decision.decision_ref
                and record.decision_effect == decision.effect.value == PermissionEffect.REQUIRE_APPROVAL.value
                and record.decision_reason_code == decision.reason_code
                and record.decision_request_digest == decision.request_digest == permission_request.request_digest
                and record.tool_spec_digest == tool_spec_digest
                and record.idempotency_key_digest == idempotency_key_digest
            )
        except Exception:
            return False


class PreparedCallRecoveryCoordinator:
    """Durable state coordinator; H003 must use the same H004 verifier instance."""

    def __init__(
        self, *, recovery_store: SQLitePreparedCallRecoveryStore,
        approval_service: ApprovalService, tool_gateway: ToolGateway,
        restore_authorizer: SQLitePreparedCallRestoreAuthorizer,
    ) -> None:
        if not callable(getattr(tool_gateway, "restore_prepared", None)) or not callable(
            getattr(tool_gateway, "invoke_prepared", None)
        ) or not callable(getattr(tool_gateway, "discard_prepared", None)):
            raise ValueError("tool_gateway must implement restore_prepared, invoke_prepared and discard_prepared")
        if not isinstance(restore_authorizer, SQLitePreparedCallRestoreAuthorizer):
            raise ValueError("restore_authorizer must be a SQLitePreparedCallRestoreAuthorizer")
        if (
            restore_authorizer.recovery_store is not recovery_store
            or restore_authorizer.approval_service is not approval_service
            or not tool_gateway.uses_approval_verifier(approval_service)
            or not tool_gateway.uses_prepared_call_restore_authorizer(restore_authorizer)
        ):
            raise ValueError("ToolGateway, restore authorizer, recovery store and ApprovalService must share exact instances")
        self.recovery_store = recovery_store
        self.approval_service = approval_service
        self.tool_gateway = tool_gateway
        self.restore_authorizer = restore_authorizer

    def create_record(
        self, *, run_id: str, prepared: PreparedToolCall, policy_version: str,
        record_id: str | None = None,
    ) -> PreparedCallRecoveryRecord:
        if not isinstance(prepared, PreparedToolCall):
            raise ValueError("prepared must be a PreparedToolCall")
        if not isinstance(run_id, str) or not run_id.strip():
            raise ValueError("run_id must be a non-empty string")
        if not isinstance(policy_version, str) or not policy_version.strip():
            raise ValueError("policy_version must be a non-empty string")
        permission, decision = prepared.permission_request, prepared.permission_decision
        if not prepared.requires_approval or decision.effect is not PermissionEffect.REQUIRE_APPROVAL:
            raise RecoveryBindingError("only approval-gated prepared calls can enter durable recovery")
        now = datetime.now(timezone.utc).isoformat()
        record = PreparedCallRecoveryRecord(
            record_id=record_id or f"recovery:{uuid.uuid4().hex}",
            run_id=run_id, task_id=permission.task_id, plan_id=permission.plan_id,
            plan_version=permission.plan_version, step_id=permission.step_id,
            actor_ref=permission.actor_ref, scope=permission.scope,
            tool_name=permission.tool_name, tool_version=permission.tool_version,
            action=permission.action, resource_ref=permission.resource_ref,
            tool_spec_digest=prepared.tool_spec_digest,
            argument_digest=permission.arguments_digest,
            idempotency_key_digest=prepared.idempotency_key_digest,
            side_effect_class=permission.side_effect_class.value,
            decision_ref=decision.decision_ref, decision_effect=decision.effect.value,
            decision_reason_code=decision.reason_code,
            decision_request_digest=decision.request_digest,
            approval_ref=None, policy_version=policy_version,
            state=PreparedCallState.PREPARED, version=1,
            created_at=now, updated_at=now,
        )
        try:
            self.recovery_store.create(record)
        except Exception:
            self.tool_gateway.discard_prepared(prepared.prepared_call_ref)
            raise
        return record

    def bind_approval(self, record_id: str, approval_ref: str) -> PreparedCallRecoveryRecord:
        record = self.recovery_store.get(record_id)
        approval = self.approval_service.get(approval_ref)
        if (
            approval.status is not ApprovalStatus.PENDING
            or approval.permission_request.request_digest != record.decision_request_digest
            or approval.decision_ref != record.decision_ref
            or approval.requested_by != record.actor_ref
        ):
            raise RecoveryBindingError("H004 pending approval does not match the durable permission decision")
        return self.recovery_store.transition(
            record_id, expected_version=record.version,
            new_state=PreparedCallState.AWAITING_APPROVAL,
            reason_code="approval_bound", approval_ref=approval_ref,
        )

    def synchronize_approval(self, record_id: str) -> PreparedCallRecoveryRecord:
        """Reflect an H004 transition that committed before a process crash."""
        record = self.recovery_store.get(record_id)
        if record.state is not PreparedCallState.AWAITING_APPROVAL:
            return record
        if not record.approval_ref:
            raise RecoveryBindingError("awaiting-approval recovery record has no approval_ref")
        approval = self.approval_service.get(record.approval_ref)
        if (
            approval.permission_request.request_digest != record.decision_request_digest
            or approval.decision_ref != record.decision_ref
        ):
            raise RecoveryBindingError("H004 approval no longer matches the durable recovery record")
        target = {
            ApprovalStatus.APPROVED: PreparedCallState.APPROVED,
            ApprovalStatus.REJECTED: PreparedCallState.REJECTED,
            ApprovalStatus.REVOKED: PreparedCallState.REVOKED,
            ApprovalStatus.EXPIRED: PreparedCallState.EXPIRED,
        }.get(approval.status)
        if target is None:
            if approval.status is not ApprovalStatus.PENDING:
                raise RecoveryBindingError("H004 approval is consumed or in an unsupported state")
            return record
        return self.recovery_store.transition(
            record_id, expected_version=record.version,
            new_state=target, reason_code=f"h004_{approval.status.value}",
        )

    @staticmethod
    def _decision(record: PreparedCallRecoveryRecord) -> PermissionDecision:
        return PermissionDecision(
            decision_ref=record.decision_ref,
            effect=PermissionEffect(record.decision_effect),
            reason_code=record.decision_reason_code,
            request_digest=record.decision_request_digest,
            plan_id=record.plan_id, plan_version=record.plan_version,
            actor_ref=record.actor_ref, scope=record.scope,
            tool_name=record.tool_name, action=record.action,
            resource_ref=record.resource_ref,
        )

    def restore(self, record_id: str, request: ToolRequest) -> RestoredPreparedCall:
        record = self.synchronize_approval(record_id)
        if record.state not in {
            PreparedCallState.AWAITING_APPROVAL, PreparedCallState.APPROVED,
        }:
            raise RecoveryBindingError(f"recovery record is not restorable in state {record.state.value}")
        if not record.approval_ref:
            raise RecoveryBindingError("recovery record has no H004 approval reference")
        approval = self.approval_service.get(record.approval_ref)
        prepared = self.tool_gateway.restore_prepared(
            request, self._decision(record), recovery_record_id=record_id,
        )
        return RestoredPreparedCall(record, prepared, approval.status)

    def execute_approved(self, record_id: str, request: ToolRequest) -> RecoveryExecutionResult:
        restored = self.restore(record_id, request)
        if (
            restored.record.state is not PreparedCallState.APPROVED
            or restored.approval_status is not ApprovalStatus.APPROVED
        ):
            self.tool_gateway.discard_prepared(restored.prepared.prepared_call_ref)
            raise RecoveryBindingError("execution requires both durable and H004 approval states")
        try:
            claimed = self.recovery_store.transition(
                record_id, expected_version=restored.record.version,
                new_state=PreparedCallState.EXECUTION_CLAIMED,
                reason_code="execution_claimed_before_adapter",
            )
        except Exception:
            self.tool_gateway.discard_prepared(restored.prepared.prepared_call_ref)
            raise
        try:
            result = self.tool_gateway.invoke_prepared(
                restored.prepared.prepared_call_ref, approval_ref=claimed.approval_ref,
            )
        except Exception as exc:
            self.tool_gateway.discard_prepared(restored.prepared.prepared_call_ref)
            try:
                self.recovery_store.transition(
                    record_id, expected_version=claimed.version,
                    new_state=PreparedCallState.UNKNOWN,
                    reason_code=f"execution_exception_{type(exc).__name__}",
                )
            except Exception as persist_exc:
                raise RecoveryExecutionUncertain(
                    "adapter outcome is unknown and UNKNOWN state could not be persisted; manual reconciliation required"
                ) from persist_exc
            raise RecoveryExecutionUncertain(
                "adapter outcome is unknown; automatic replay is prohibited"
            ) from exc
        target = {
            "succeeded": PreparedCallState.SUCCEEDED,
            "failed": PreparedCallState.FAILED,
            "rejected": PreparedCallState.FAILED,
            "unknown": PreparedCallState.UNKNOWN,
            "partial": PreparedCallState.UNKNOWN,
        }[result.result.outcome.value]
        try:
            final = self.recovery_store.transition(
                record_id, expected_version=claimed.version,
                new_state=target, reason_code=f"adapter_{result.result.outcome.value}",
            )
        except Exception as exc:
            raise RecoveryExecutionUncertain(
                "adapter returned but terminal recovery state was not persisted; reconcile and never replay"
            ) from exc
        return RecoveryExecutionResult(final, result)

    def mark_interrupted_claim_unknown(self, record_id: str) -> PreparedCallRecoveryRecord:
        """Close a crash-left EXECUTION_CLAIMED record without invoking the adapter."""
        record = self.recovery_store.get(record_id)
        if record.state is not PreparedCallState.EXECUTION_CLAIMED:
            raise RecoveryBindingError("only an interrupted EXECUTION_CLAIMED record can be marked UNKNOWN")
        return self.recovery_store.transition(
            record_id, expected_version=record.version,
            new_state=PreparedCallState.UNKNOWN,
            reason_code="process_restart_during_execution_claim",
        )
