"""H010-D3-D durable prepared-call recovery coordinator.

This module joins authenticated recovery records, H003 prepared-call restoration,
and H004 single-use approvals. It deliberately never replays a claimed call.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
import uuid

from .approval import ApprovalService, ApprovalStatus
from .gateway import (
    GatewayResult, PermissionDecision, PermissionEffect, PermissionRequest,
    PreparedToolCall, ToolGateway, ToolRequest,
)
from .recovery import (
    PreparedCallRecoveryRecord, PreparedCallState,
    RecoveryStoreError, SQLitePreparedCallRecoveryStore,
)
from .provider_reconciliation import BusinessOutcome, ProviderLookupResult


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


@dataclass(frozen=True)
class ProviderReconciliationResult:
    record: PreparedCallRecoveryRecord
    lookup_result: ProviderLookupResult
    business_outcome: BusinessOutcome = BusinessOutcome.NOT_ASSESSED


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
            }:
                return False
            if not record.approval_ref:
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
            # Any missing, malformed, unauthenticated, or unavailable record fails closed.
            return False


class PreparedCallRecoveryCoordinator:
    """Durable state coordinator; requires H003 to use the same H004 verifier."""

    def __init__(
        self, *, recovery_store: SQLitePreparedCallRecoveryStore,
        approval_service: ApprovalService, tool_gateway: ToolGateway,
    ) -> None:
        if not callable(getattr(tool_gateway, "restore_prepared", None)) or not callable(
            getattr(tool_gateway, "invoke_prepared", None)
        ) or not callable(getattr(tool_gateway, "discard_prepared", None)):
            raise ValueError("tool_gateway must implement restore_prepared, invoke_prepared and discard_prepared")
        self.recovery_store = recovery_store
        self.approval_service = approval_service
        self.tool_gateway = tool_gateway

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
        permission = prepared.permission_request
        decision = prepared.permission_decision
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
        self.recovery_store.create(record)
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

    def cancel_before_execution(
        self, record_id: str, *, actor_ref: str,
    ) -> PreparedCallRecoveryRecord:
        """Cancel only before an execution claim; never imply in-flight effects were stopped."""
        if not isinstance(actor_ref, str) or not actor_ref.strip():
            raise ValueError("actor_ref must be a non-empty string")
        record = self.recovery_store.get(record_id)
        if record.state is PreparedCallState.PREPARED:
            if actor_ref != record.actor_ref:
                raise RecoveryBindingError("only the task actor may cancel before an approval is bound")
            return self.recovery_store.transition(
                record_id, expected_version=record.version,
                new_state=PreparedCallState.ABORTED,
                reason_code="cancelled_before_approval",
            )
        if record.state not in {
            PreparedCallState.AWAITING_APPROVAL, PreparedCallState.APPROVED,
        }:
            raise RecoveryBindingError(
                f"cancellation is only supported before execution claim; current state is {record.state.value}"
            )
        if not record.approval_ref:
            raise RecoveryBindingError("pre-execution cancellation requires a bound approval")
        # Revoke first: if the recovery CAS loses a race, the approval remains closed.
        # If execution consumed it first, revoke fails and cancellation is not reported.
        self.approval_service.revoke(
            record.approval_ref, actor_ref=actor_ref,
            reason_code="task_cancelled_before_execution",
        )
        current = self.recovery_store.get(record_id)
        if current.state is PreparedCallState.AWAITING_APPROVAL:
            return self.synchronize_approval(record_id)
        if current.state is PreparedCallState.REVOKED:
            return current
        if current.state is PreparedCallState.APPROVED:
            return self.recovery_store.transition(
                record_id, expected_version=current.version,
                new_state=PreparedCallState.REVOKED,
                reason_code="approval_revoked_before_execution",
            )
        raise RecoveryBindingError(
            f"execution state changed during cancellation; current state is {current.state.value}"
        )
    def synchronize_approval(self, record_id: str) -> PreparedCallRecoveryRecord:
        """Reflect an H004 approval transition that committed before a process crash."""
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

    def restore(
        self, record_id: str, request: ToolRequest,
    ) -> RestoredPreparedCall:
        record = self.synchronize_approval(record_id)
        if record.state not in {
            PreparedCallState.AWAITING_APPROVAL, PreparedCallState.APPROVED,
        }:
            raise RecoveryBindingError(
                f"recovery record is not restorable in state {record.state.value}"
            )
        if not record.approval_ref:
            raise RecoveryBindingError("recovery record has no H004 approval reference")
        approval = self.approval_service.get(record.approval_ref)
        prepared = self.tool_gateway.restore_prepared(
            request, self._decision(record), recovery_record_id=record_id,
        )
        return RestoredPreparedCall(record, prepared, approval.status)

    def execute_approved(
        self, record_id: str, request: ToolRequest,
    ) -> RecoveryExecutionResult:
        restored = self.restore(record_id, request)
        if (
            restored.record.state is not PreparedCallState.APPROVED
            or restored.approval_status is not ApprovalStatus.APPROVED
        ):
            self.tool_gateway.discard_prepared(restored.prepared.prepared_call_ref)
            raise RecoveryBindingError("execution requires both durable and H004 approval states")
        claimed = self.recovery_store.transition(
            record_id, expected_version=restored.record.version,
            new_state=PreparedCallState.EXECUTION_CLAIMED,
            reason_code="execution_claimed_before_adapter",
        )
        try:
            result = self.tool_gateway.invoke_prepared(
                restored.prepared.prepared_call_ref,
                approval_ref=claimed.approval_ref,
            )
        except Exception as exc:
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

        if result.result.provider_operation_ref is not None:
            try:
                claimed = self.recovery_store.record_provider_operation_ref(
                    record_id, expected_version=claimed.version,
                    provider_operation_ref=result.result.provider_operation_ref,
                )
            except Exception as exc:
                raise RecoveryExecutionUncertain(
                    "adapter returned a provider operation reference but it could not be persisted; reconcile and never replay"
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

    def reconcile_provider_operation(
        self, record_id: str, request: ToolRequest,
    ) -> ProviderReconciliationResult:
        """Read provider state and persist its typed observation; never invoke the tool."""
        if not isinstance(request, ToolRequest):
            raise ValueError("request must be a ToolRequest")
        record = self.recovery_store.get(record_id)
        if record.state not in {PreparedCallState.UNKNOWN, PreparedCallState.EXECUTION_CLAIMED}:
            raise RecoveryBindingError("provider reconciliation requires UNKNOWN or interrupted EXECUTION_CLAIMED state")
        if not record.provider_operation_ref:
            raise RecoveryBindingError("provider operation reference is unavailable; manual reconciliation required")
        arguments_digest = hashlib.sha256(json.dumps(
            request.arguments, sort_keys=True, separators=(",", ":"),
            ensure_ascii=False, allow_nan=False,
        ).encode("utf-8")).hexdigest()
        expected = (
            record.task_id, record.plan_id, record.plan_version, record.step_id,
            record.actor_ref, record.scope, record.tool_name, record.tool_version,
            record.action, record.resource_ref, record.argument_digest,
        )
        actual = (
            request.task_id, request.plan_id, request.plan_version, request.step_id,
            request.actor_ref, request.scope, request.tool_name, request.tool_version,
            request.action, request.resource_ref, arguments_digest,
        )
        if actual != expected:
            raise RecoveryBindingError("provider reconciliation request does not match the durable task and argument binding")
        key_digest = hashlib.sha256(request.idempotency_key.encode("utf-8")).hexdigest() if request.idempotency_key else None
        if key_digest != record.idempotency_key_digest:
            raise RecoveryBindingError("provider reconciliation idempotency binding mismatch")
        if not record.approval_ref:
            raise RecoveryBindingError("provider reconciliation requires the original approval binding")
        approval = self.approval_service.get(record.approval_ref)
        if (
            approval.status is not ApprovalStatus.CONSUMED
            or approval.permission_request.request_digest != record.decision_request_digest
            or approval.decision_ref != record.decision_ref
            or approval.requested_by != record.actor_ref
        ):
            raise RecoveryBindingError("provider reconciliation approval binding is not consumed and exact")
        if record.state is PreparedCallState.EXECUTION_CLAIMED:
            record = self.recovery_store.transition(
                record_id, expected_version=record.version,
                new_state=PreparedCallState.UNKNOWN,
                reason_code="provider_reconciliation_started_after_interrupted_claim",
            )
        try:
            lookup = self.tool_gateway.lookup_provider_operation(
                tool_name=record.tool_name, tool_version=record.tool_version,
                action=record.action, tool_spec_digest=record.tool_spec_digest,
                provider_operation_ref=record.provider_operation_ref,
            )
        except Exception as exc:
            raise RecoveryExecutionUncertain(
                "provider lookup failed; recovery remains UNKNOWN and automatic replay is prohibited"
            ) from exc
        digest_payload = {
            "outcome": lookup.outcome.value,
            "provider_status_code": lookup.provider_status_code,
            "evidence_ref": lookup.evidence_ref,
            "adapter_identity": lookup.adapter_identity,
            "observed_at": lookup.observed_at.isoformat() if lookup.observed_at else None,
            "evidence_digest": lookup.evidence_digest,
            "evidence_trust": lookup.evidence_trust.value,
        }
        result_digest = hashlib.sha256(json.dumps(
            digest_payload, sort_keys=True, separators=(",", ":"),
            ensure_ascii=False, allow_nan=False,
        ).encode("utf-8")).hexdigest()
        # A provider-side status is only an observation. Until an independent
        # verifier upgrades its trust, it must not finalize the business recovery
        # state—even when the provider reports SUCCEEDED or FAILED.
        # Persist the provider's observation verbatim; the recovery store keeps
        # the execution state UNKNOWN independently of this observation.
        persisted_outcome = lookup.outcome.value
        try:
            persisted = self.recovery_store.record_provider_reconciliation(
                record_id, expected_version=record.version,
                provider_operation_ref=record.provider_operation_ref,
                outcome=persisted_outcome, result_digest=result_digest,
            )
        except Exception as exc:
            raise RecoveryExecutionUncertain(
                "provider observation was obtained but could not be persisted; recovery remains uncertain and must not replay"
            ) from exc
        return ProviderReconciliationResult(persisted, lookup)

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
