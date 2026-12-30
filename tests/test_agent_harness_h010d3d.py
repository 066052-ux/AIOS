import sqlite3
import pytest
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

from aios_harness.approval import (
    ApprovalService, ApprovalStatus, ApprovalStateError, SQLiteApprovalStore,
)
from aios_harness.contracts import SideEffectClass, ToolOutcome
from aios_harness.gateway import (
    AdapterResult, AdapterTimeout, PermissionDecision, PermissionDecisionInvalid, PermissionEffect, ToolGateway,
    ToolSchemaError,
    ToolRegistry, ToolRequest, ToolSpec,
)
from aios_harness.recovery import (
    HMACSHA256RecordProtector, PreparedCallState, RecoveryIntegrityError, RecoveryVersionConflict,
    SQLitePreparedCallRecoveryStore,
)
from aios_harness.recovery_runtime import (
    PreparedCallRecoveryCoordinator, RecoveryBindingError, RecoveryExecutionUncertain,
    SQLitePreparedCallRestoreAuthorizer,
)
from aios_harness.provider_reconciliation import ProviderLookupResult, ProviderOperationOutcome


class Policy:
    def __init__(self):
        self.calls = 0

    def evaluate(self, request):
        self.calls += 1
        return PermissionDecision(
            decision_ref="decision:d3d:1",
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
        self.lookup_calls = []
        self.lookup_result = ProviderLookupResult(ProviderOperationOutcome.PENDING)

    def invoke(self, call, *, timeout_seconds):
        self.calls.append(call)
        return AdapterResult(self.outcome, normalized_output_ref="result:1", provider_operation_ref="provider-op:1")

    def lookup_operation(self, provider_operation_ref):
        self.lookup_calls.append(provider_operation_ref)
        return self.lookup_result


def request(**updates):
    values = dict(
        task_id="task:d3d", plan_id="plan:d3d", plan_version=1,
        step_id="step:d3d", actor_ref="requester:1", scope="crm:tenant:1",
        tool_name="crm", tool_version="v1", action="update_customer",
        arguments={"customer_id": "customer:1"}, resource_ref="customer:1",
    )
    values.update(updates)
    return ToolRequest(**values)


def make_stack(tmp_path, *, outcome=ToolOutcome.SUCCEEDED, key=b"k" * 32, schema=None, idempotency_supported=False):
    recovery_store = SQLitePreparedCallRecoveryStore(
        str(tmp_path / "recovery.db"),
        protector=HMACSHA256RecordProtector(key),
    )
    approval_store = SQLiteApprovalStore(tmp_path / "approval.db")
    approval = ApprovalService(ActorAuthorizer(), store=approval_store)
    registry = ToolRegistry()
    adapter = Adapter(outcome)
    spec = ToolSpec(
        "crm", "v1", "update_customer",
        schema or {
            "type": "object",
            "properties": {"customer_id": {"type": "string"}},
            "required": ["customer_id"],
            "additionalProperties": False,
        },
        side_effect_class=SideEffectClass.CONSEQUENTIAL,
        idempotency_supported=idempotency_supported,
    )
    registry.register(spec, adapter)
    policy = Policy()
    authorizer = SQLitePreparedCallRestoreAuthorizer(recovery_store, approval)
    gateway = ToolGateway(
        registry, policy, approval_verifier=approval,
        prepared_call_restore_authorizer=authorizer,
    )
    coordinator = PreparedCallRecoveryCoordinator(
        recovery_store=recovery_store, approval_service=approval,
        tool_gateway=gateway,
    )
    return recovery_store, approval_store, approval, registry, adapter, policy, gateway, coordinator


def test_durable_restore_after_restart_consumes_original_approval_once(tmp_path):
    recovery, approval_store, approval, registry, adapter, policy, gateway, coordinator = make_stack(tmp_path)
    tool = request()
    prepared = gateway.prepare(tool)
    record = coordinator.create_record(
        run_id="run:d3d", prepared=prepared, policy_version="policy:v1",
    )
    approval_record = approval.create_request(
        prepared.permission_request, prepared.permission_decision,
        requested_by=tool.actor_ref,
    )
    coordinator.bind_approval(record.record_id, approval_record.approval_ref)
    approval.approve(approval_record.approval_ref, approver_ref="approver:1")

    # Simulate a new process: fresh approval service, gateway, and empty prepared registry.
    approval_store.close()
    approval2 = ApprovalService(
        ActorAuthorizer(), store=SQLiteApprovalStore(tmp_path / "approval.db"),
    )
    authorizer2 = SQLitePreparedCallRestoreAuthorizer(recovery, approval2)
    gateway2 = ToolGateway(
        registry, policy, approval_verifier=approval2,
        prepared_call_restore_authorizer=authorizer2,
    )
    coordinator2 = PreparedCallRecoveryCoordinator(
        recovery_store=recovery, approval_service=approval2,
        tool_gateway=gateway2,
    )
    result = coordinator2.execute_approved(record.record_id, tool)

    assert result.record.state is PreparedCallState.SUCCEEDED
    assert result.gateway_result.result.outcome is ToolOutcome.SUCCEEDED
    assert approval2.get(approval_record.approval_ref).status is ApprovalStatus.CONSUMED
    assert len(adapter.calls) == 1
    assert policy.calls == 1  # restoration does not re-run permission evaluation
    assert recovery.get(record.record_id).state is PreparedCallState.SUCCEEDED
    approval_store2 = approval2._store
    approval_store2._connection.close()
    recovery.close()


def test_pending_approval_can_be_restored_but_not_executed(tmp_path):
    recovery, approval_store, approval, registry, adapter, policy, gateway, coordinator = make_stack(tmp_path)
    tool = request()
    prepared = gateway.prepare(tool)
    record = coordinator.create_record(run_id="run:pending", prepared=prepared, policy_version="policy:v1")
    approval_record = approval.create_request(
        prepared.permission_request, prepared.permission_decision, requested_by=tool.actor_ref,
    )
    coordinator.bind_approval(record.record_id, approval_record.approval_ref)
    restored = coordinator.restore(record.record_id, tool)
    assert restored.approval_status is ApprovalStatus.PENDING
    assert adapter.calls == []
    with pytest.raises(RecoveryBindingError):
        coordinator.execute_approved(record.record_id, tool)
    assert adapter.calls == []
    approval_store._connection.close()
    recovery.close()


def test_pending_approval_can_be_cancelled_before_execution(tmp_path):
    recovery, approval_store, approval, registry, adapter, policy, gateway, coordinator = make_stack(tmp_path)
    tool = request()
    prepared = gateway.prepare(tool)
    record = coordinator.create_record(run_id="run:cancel-pending", prepared=prepared, policy_version="policy:v1")
    approval_record = approval.create_request(
        prepared.permission_request, prepared.permission_decision, requested_by=tool.actor_ref,
    )
    coordinator.bind_approval(record.record_id, approval_record.approval_ref)

    cancelled = coordinator.cancel_before_execution(
        record.record_id, actor_ref="approver:1",
    )

    assert cancelled.state is PreparedCallState.REVOKED
    assert approval.get(approval_record.approval_ref).status is ApprovalStatus.REVOKED
    assert adapter.calls == []
    approval_store._connection.close()
    recovery.close()


def test_approved_task_can_be_cancelled_before_execution(tmp_path):
    recovery, approval_store, approval, registry, adapter, policy, gateway, coordinator = make_stack(tmp_path)
    tool = request()
    prepared = gateway.prepare(tool)
    record = coordinator.create_record(run_id="run:cancel-approved", prepared=prepared, policy_version="policy:v1")
    approval_record = approval.create_request(
        prepared.permission_request, prepared.permission_decision, requested_by=tool.actor_ref,
    )
    coordinator.bind_approval(record.record_id, approval_record.approval_ref)
    approval.approve(approval_record.approval_ref, approver_ref="approver:1")

    cancelled = coordinator.cancel_before_execution(
        record.record_id, actor_ref="approver:1",
    )

    assert cancelled.state is PreparedCallState.REVOKED
    assert approval.get(approval_record.approval_ref).status is ApprovalStatus.REVOKED
    assert adapter.calls == []
    approval_store._connection.close()
    recovery.close()


def test_cancellation_is_rejected_after_execution_claim(tmp_path):
    recovery, approval_store, approval, registry, adapter, policy, gateway, coordinator = make_stack(tmp_path)
    tool = request()
    prepared = gateway.prepare(tool)
    record = coordinator.create_record(run_id="run:cancel-claimed", prepared=prepared, policy_version="policy:v1")
    approval_record = approval.create_request(
        prepared.permission_request, prepared.permission_decision, requested_by=tool.actor_ref,
    )
    coordinator.bind_approval(record.record_id, approval_record.approval_ref)
    approval.approve(approval_record.approval_ref, approver_ref="approver:1")
    current = recovery.get(record.record_id)
    recovery.transition(
        record.record_id, expected_version=current.version,
        new_state=PreparedCallState.APPROVED, reason_code="test_approved",
    )
    current = recovery.get(record.record_id)
    recovery.transition(
        record.record_id, expected_version=current.version,
        new_state=PreparedCallState.EXECUTION_CLAIMED, reason_code="test_claimed",
    )

    with pytest.raises(RecoveryBindingError, match="only supported before execution claim"):
        coordinator.cancel_before_execution(record.record_id, actor_ref="approver:1")

    assert approval.get(approval_record.approval_ref).status is ApprovalStatus.APPROVED
    assert adapter.calls == []
    approval_store._connection.close()
    recovery.close()


def test_changed_arguments_fail_closed(tmp_path):
    recovery, approval_store, approval, registry, adapter, policy, gateway, coordinator = make_stack(tmp_path)
    tool = request()
    prepared = gateway.prepare(tool)
    record = coordinator.create_record(run_id="run:tamper", prepared=prepared, policy_version="policy:v1")
    approval_record = approval.create_request(
        prepared.permission_request, prepared.permission_decision, requested_by=tool.actor_ref,
    )
    coordinator.bind_approval(record.record_id, approval_record.approval_ref)
    approval.approve(approval_record.approval_ref, approver_ref="approver:1")
    with pytest.raises(PermissionDecisionInvalid):
        coordinator.restore(record.record_id, request(arguments={"customer_id": "other"}))
    assert adapter.calls == []
    approval_store._connection.close()
    recovery.close()


def test_interrupted_execution_claim_becomes_unknown_and_is_never_replayed(tmp_path):
    recovery, approval_store, approval, registry, adapter, policy, gateway, coordinator = make_stack(tmp_path)
    tool = request()
    prepared = gateway.prepare(tool)
    record = coordinator.create_record(run_id="run:crash", prepared=prepared, policy_version="policy:v1")
    approval_record = approval.create_request(
        prepared.permission_request, prepared.permission_decision, requested_by=tool.actor_ref,
    )
    waiting = coordinator.bind_approval(record.record_id, approval_record.approval_ref)
    approval.approve(approval_record.approval_ref, approver_ref="approver:1")
    approved = coordinator.synchronize_approval(record.record_id)
    claimed = recovery.transition(
        record.record_id, expected_version=approved.version,
        new_state=PreparedCallState.EXECUTION_CLAIMED,
        reason_code="simulated_crash_after_claim",
    )
    unknown = coordinator.mark_interrupted_claim_unknown(record.record_id)
    assert unknown.state is PreparedCallState.UNKNOWN
    with pytest.raises(RecoveryBindingError):
        coordinator.execute_approved(record.record_id, tool)
    assert adapter.calls == []
    approval_store._connection.close()
    recovery.close()


def test_unknown_adapter_outcome_is_persisted_and_never_retried(tmp_path):
    recovery, approval_store, approval, registry, adapter, policy, gateway, coordinator = make_stack(
        tmp_path, outcome=ToolOutcome.UNKNOWN,
    )
    tool = request()
    prepared = gateway.prepare(tool)
    record = coordinator.create_record(run_id="run:unknown", prepared=prepared, policy_version="policy:v1")
    approval_record = approval.create_request(
        prepared.permission_request, prepared.permission_decision, requested_by=tool.actor_ref,
    )
    coordinator.bind_approval(record.record_id, approval_record.approval_ref)
    approval.approve(approval_record.approval_ref, approver_ref="approver:1")
    result = coordinator.execute_approved(record.record_id, tool)
    assert result.record.state is PreparedCallState.UNKNOWN
    assert len(adapter.calls) == 1
    with pytest.raises(RecoveryBindingError):
        coordinator.execute_approved(record.record_id, tool)
    assert len(adapter.calls) == 1
    approval_store._connection.close()
    recovery.close()



def test_changed_registered_tool_schema_fails_closed_after_restart(tmp_path):
    recovery, approval_store, approval, registry, adapter, policy, gateway, coordinator = make_stack(tmp_path)
    tool = request()
    prepared = gateway.prepare(tool)
    record = coordinator.create_record(run_id="run:schema", prepared=prepared, policy_version="policy:v1")
    approval_record = approval.create_request(
        prepared.permission_request, prepared.permission_decision, requested_by=tool.actor_ref,
    )
    coordinator.bind_approval(record.record_id, approval_record.approval_ref)
    approval.approve(approval_record.approval_ref, approver_ref="approver:1")

    changed_registry = ToolRegistry()
    changed_adapter = Adapter()
    changed_registry.register(ToolSpec(
        "crm", "v1", "update_customer",
        {
            "type": "object",
            "properties": {"customer_id": {"type": "string", "minLength": 50}},
            "required": ["customer_id"],
            "additionalProperties": False,
        },
        side_effect_class=SideEffectClass.CONSEQUENTIAL,
    ), changed_adapter)
    changed_authorizer = SQLitePreparedCallRestoreAuthorizer(recovery, approval)
    changed_gateway = ToolGateway(
        changed_registry, policy, approval_verifier=approval,
        prepared_call_restore_authorizer=changed_authorizer,
    )
    changed_coordinator = PreparedCallRecoveryCoordinator(
        recovery_store=recovery, approval_service=approval,
        tool_gateway=changed_gateway,
    )
    with pytest.raises(ToolSchemaError):
        changed_coordinator.restore(record.record_id, tool)
    assert changed_adapter.calls == []
    approval_store._connection.close()
    recovery.close()



def test_adapter_timeout_persists_unknown_and_blocks_replay(tmp_path):
    recovery, approval_store, approval, registry, adapter, policy, gateway, coordinator = make_stack(tmp_path)
    tool = request()
    prepared = gateway.prepare(tool)
    record = coordinator.create_record(run_id="run:timeout", prepared=prepared, policy_version="policy:v1")
    approval_record = approval.create_request(
        prepared.permission_request, prepared.permission_decision, requested_by=tool.actor_ref,
    )
    coordinator.bind_approval(record.record_id, approval_record.approval_ref)
    approval.approve(approval_record.approval_ref, approver_ref="approver:1")

    def timeout_after_dispatch(call, *, timeout_seconds):
        adapter.calls.append(call)
        raise AdapterTimeout("provider timed out after dispatch")

    adapter.invoke = timeout_after_dispatch
    result = coordinator.execute_approved(record.record_id, tool)

    assert result.gateway_result.result.outcome is ToolOutcome.UNKNOWN
    assert result.record.state is PreparedCallState.UNKNOWN
    assert len(adapter.calls) == 1
    with pytest.raises(RecoveryBindingError):
        coordinator.execute_approved(record.record_id, tool)
    assert len(adapter.calls) == 1
    approval_store._connection.close()
    recovery.close()


def test_adapter_success_with_terminal_persistence_failure_remains_claimed_and_never_replays(
    tmp_path, monkeypatch,
):
    recovery, approval_store, approval, registry, adapter, policy, gateway, coordinator = make_stack(tmp_path)
    tool = request()
    prepared = gateway.prepare(tool)
    record = coordinator.create_record(run_id="run:persist-failure", prepared=prepared, policy_version="policy:v1")
    approval_record = approval.create_request(
        prepared.permission_request, prepared.permission_decision, requested_by=tool.actor_ref,
    )
    coordinator.bind_approval(record.record_id, approval_record.approval_ref)
    approval.approve(approval_record.approval_ref, approver_ref="approver:1")

    original_transition = recovery.transition

    def fail_terminal_success(record_id, *, expected_version, new_state, reason_code):
        if new_state is PreparedCallState.SUCCEEDED:
            raise RuntimeError("simulated terminal persistence failure")
        return original_transition(
            record_id, expected_version=expected_version,
            new_state=new_state, reason_code=reason_code,
        )

    monkeypatch.setattr(recovery, "transition", fail_terminal_success)
    with pytest.raises(RecoveryExecutionUncertain):
        coordinator.execute_approved(record.record_id, tool)

    assert len(adapter.calls) == 1
    assert recovery.get(record.record_id).state is PreparedCallState.EXECUTION_CLAIMED
    with pytest.raises(RecoveryBindingError):
        coordinator.execute_approved(record.record_id, tool)
    assert len(adapter.calls) == 1
    approval_store._connection.close()
    recovery.close()


def test_idempotency_key_is_forwarded_unchanged_after_durable_restart(tmp_path):
    recovery, approval_store, approval, registry, adapter, policy, gateway, coordinator = make_stack(
        tmp_path, idempotency_supported=True,
    )
    stable_key = "aios:task:d3d:step:d3d:operation:1"
    tool = request(idempotency_key=stable_key)
    prepared = gateway.prepare(tool)
    record = coordinator.create_record(
        run_id="run:idempotency", prepared=prepared, policy_version="policy:v1",
    )
    approval_record = approval.create_request(
        prepared.permission_request, prepared.permission_decision,
        requested_by=tool.actor_ref,
    )
    coordinator.bind_approval(record.record_id, approval_record.approval_ref)
    approval.approve(approval_record.approval_ref, approver_ref="approver:1")

    # Restore in a fresh gateway/coordinator: only the caller-supplied key digest
    # is persisted, while the original key must be rebound and forwarded unchanged.
    approval2 = ApprovalService(
        ActorAuthorizer(), store=SQLiteApprovalStore(tmp_path / "approval.db"),
    )
    gateway2 = ToolGateway(
        registry, policy, approval_verifier=approval2,
        prepared_call_restore_authorizer=SQLitePreparedCallRestoreAuthorizer(recovery, approval2),
    )
    coordinator2 = PreparedCallRecoveryCoordinator(
        recovery_store=recovery, approval_service=approval2, tool_gateway=gateway2,
    )
    result = coordinator2.execute_approved(record.record_id, tool)

    assert result.record.state is PreparedCallState.SUCCEEDED
    assert len(adapter.calls) == 1
    assert adapter.calls[0].idempotency_key == stable_key
    assert record.idempotency_key_digest is not None
    assert record.idempotency_key_digest != stable_key
    assert approval2.get(approval_record.approval_ref).status is ApprovalStatus.CONSUMED
    approval2._store._connection.close()
    approval_store._connection.close()
    recovery.close()


def _create_consumed_unknown_call(tmp_path):
    recovery, approval_store, approval, registry, adapter, policy, gateway, coordinator = make_stack(
        tmp_path, outcome=ToolOutcome.UNKNOWN,
    )
    tool = request()
    prepared = gateway.prepare(tool)
    record = coordinator.create_record(
        run_id="run:d3d", prepared=prepared, policy_version="policy:v1",
    )
    approval_record = approval.create_request(
        prepared.permission_request, prepared.permission_decision,
        requested_by=tool.actor_ref,
    )
    coordinator.bind_approval(record.record_id, approval_record.approval_ref)
    approval.approve(approval_record.approval_ref, approver_ref="approver:1")
    executed = coordinator.execute_approved(record.record_id, tool)
    assert executed.record.state is PreparedCallState.UNKNOWN
    assert executed.record.provider_operation_ref == "provider-op:1"
    return recovery, approval_store, approval, adapter, coordinator, record, tool


def test_provider_reconciliation_unverified_success_remains_non_terminal_and_never_replays(tmp_path):
    recovery, approval_store, approval, adapter, coordinator, record, tool = _create_consumed_unknown_call(tmp_path)

    adapter.lookup_result = ProviderLookupResult(
        ProviderOperationOutcome.PENDING, provider_status_code="processing",
        evidence_ref="evidence:pending:1",
    )
    pending = coordinator.reconcile_provider_operation(record.record_id, tool)
    assert pending.record.state is PreparedCallState.UNKNOWN
    assert pending.record.provider_reconciliation_outcome == "PENDING"
    assert pending.lookup_result.outcome is ProviderOperationOutcome.PENDING

    adapter.lookup_result = ProviderLookupResult(
        ProviderOperationOutcome.SUCCEEDED, provider_status_code="settled",
        evidence_ref="evidence:success:1",
    )
    succeeded = coordinator.reconcile_provider_operation(record.record_id, tool)
    assert succeeded.record.state is PreparedCallState.UNKNOWN
    assert succeeded.record.provider_reconciliation_outcome == "SUCCEEDED"
    assert succeeded.lookup_result.outcome is ProviderOperationOutcome.SUCCEEDED
    assert succeeded.lookup_result.evidence_trust.value == "UNVERIFIED"
    assert succeeded.record.provider_reconciliation_digest
    assert len(adapter.calls) == 1
    assert adapter.lookup_calls == ["provider-op:1", "provider-op:1"]

    events = recovery.list_events(record.record_id)
    reconciliation_events = [event for event in events if event["event_type"] == "provider.reconciliation_recorded"]
    assert len(reconciliation_events) == 2
    assert "evidence:success:1" not in str(reconciliation_events)
    assert approval.get(recovery.get(record.record_id).approval_ref).status is ApprovalStatus.CONSUMED
    approval._store._connection.close()
    recovery.close()


def test_provider_reconciliation_rejects_request_binding_mismatch_before_lookup(tmp_path):
    recovery, approval_store, approval, adapter, coordinator, record, tool = _create_consumed_unknown_call(tmp_path)

    with pytest.raises(RecoveryBindingError):
        coordinator.reconcile_provider_operation(
            record.record_id, request(arguments={"customer_id": "other-customer"}),
        )

    assert adapter.lookup_calls == []
    assert len(adapter.calls) == 1
    approval._store._connection.close()
    recovery.close()


def test_unverified_provider_failure_does_not_finalize_recovery_state(tmp_path):
    recovery, approval_store, approval, adapter, coordinator, record, tool = _create_consumed_unknown_call(tmp_path)
    adapter.lookup_result = ProviderLookupResult(ProviderOperationOutcome.FAILED)
    failed = coordinator.reconcile_provider_operation(record.record_id, tool)
    assert failed.record.state is PreparedCallState.UNKNOWN
    assert failed.record.provider_reconciliation_outcome == "FAILED"
    assert failed.lookup_result.outcome is ProviderOperationOutcome.FAILED
    assert failed.business_outcome.value == "NOT_ASSESSED"
    assert failed.lookup_result.evidence_trust.value == "UNVERIFIED"

    adapter.lookup_result = ProviderLookupResult(ProviderOperationOutcome.SUCCEEDED)
    succeeded = coordinator.reconcile_provider_operation(record.record_id, tool)
    assert succeeded.record.state is PreparedCallState.UNKNOWN
    assert succeeded.record.provider_reconciliation_outcome == "SUCCEEDED"
    assert succeeded.business_outcome.value == "NOT_ASSESSED"

    assert len(adapter.calls) == 1
    assert len(adapter.lookup_calls) == 2
    approval._store._connection.close()
    recovery.close()


def test_recovery_store_migrates_schema_v1_event_table_to_v2(tmp_path):
    database = tmp_path / "legacy-recovery.db"
    legacy = sqlite3.connect(database)
    legacy.execute("""
        CREATE TABLE prepared_call_recovery_events (
            event_id INTEGER PRIMARY KEY AUTOINCREMENT,
            record_id TEXT NOT NULL,
            record_version INTEGER NOT NULL,
            event_type TEXT NOT NULL,
            payload_json TEXT NOT NULL,
            created_at TEXT NOT NULL,
            UNIQUE(record_id, record_version)
        )
    """)
    legacy.execute("PRAGMA user_version = 1")
    legacy.commit()
    legacy.close()

    store = SQLitePreparedCallRecoveryStore(
        str(database), protector=HMACSHA256RecordProtector(b"k" * 32),
    )
    columns = {
        row["name"] for row in store._db.execute(
            "PRAGMA table_info(prepared_call_recovery_events)"
        ).fetchall()
    }
    assert "authenticator" in columns
    assert store._db.execute("PRAGMA user_version").fetchone()[0] == 2
    store.close()


def test_recovery_audit_events_are_authenticated_and_tampering_is_detected(tmp_path):
    recovery, approval_store, approval, adapter, coordinator, record, tool = _create_consumed_unknown_call(tmp_path)

    events = recovery.list_events(record.record_id)
    assert events
    assert all(event["integrity_status"] == "verified" for event in events)

    recovery._db.execute("DROP TRIGGER prepared_call_recovery_events_no_update")
    recovery._db.execute(
        "UPDATE prepared_call_recovery_events SET payload_json=? WHERE record_id=? AND event_type=?",
        ('{"outcome":"SUCCEEDED"}', record.record_id, "provider.operation_reference_recorded"),
    )

    with pytest.raises(RecoveryIntegrityError, match="audit event authentication failed"):
        recovery.list_events(record.record_id)

    approval._store._connection.close()
    recovery.close()


def test_recovery_audit_event_deletion_is_detected(tmp_path):
    recovery, approval_store, approval, adapter, coordinator, record, tool = _create_consumed_unknown_call(tmp_path)

    recovery._db.execute("DROP TRIGGER prepared_call_recovery_events_no_delete")
    recovery._db.execute(
        "DELETE FROM prepared_call_recovery_events WHERE record_id=? AND record_version=?",
        (record.record_id, 2),
    )

    with pytest.raises(RecoveryIntegrityError, match="sequence is incomplete"):
        recovery.list_events(record.record_id)

    approval._store._connection.close()
    recovery.close()


def test_provider_reconciliation_compare_and_swap_allows_only_one_concurrent_writer(tmp_path):
    recovery, approval_store, approval, adapter, coordinator, record, tool = _create_consumed_unknown_call(tmp_path)
    current = recovery.get(record.record_id)
    barrier = Barrier(2)

    def persist():
        barrier.wait()
        try:
            recovery.record_provider_reconciliation(
                record.record_id, expected_version=current.version,
                provider_operation_ref=current.provider_operation_ref,
                outcome="PENDING", result_digest="a" * 64,
            )
            return "committed"
        except RecoveryVersionConflict:
            return "conflict"

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda _: persist(), range(2)))

    assert sorted(results) == ["committed", "conflict"]
    updated = recovery.get(record.record_id)
    assert updated.version == current.version + 1
    assert updated.state is PreparedCallState.UNKNOWN
    assert updated.provider_reconciliation_outcome == "PENDING"
    events = recovery.list_events(record.record_id)
    assert len([event for event in events if event["event_type"] == "provider.reconciliation_recorded"]) == 1

    approval._store._connection.close()
    recovery.close()


def _create_approved_call_for_race(tmp_path):
    recovery, approval_store, approval, registry, adapter, policy, gateway, coordinator = make_stack(tmp_path)
    tool = request()
    prepared = gateway.prepare(tool)
    record = coordinator.create_record(run_id="run:cancel-race", prepared=prepared, policy_version="policy:v1")
    approval_record = approval.create_request(
        prepared.permission_request, prepared.permission_decision, requested_by=tool.actor_ref,
    )
    coordinator.bind_approval(record.record_id, approval_record.approval_ref)
    approval.approve(approval_record.approval_ref, approver_ref="approver:1")
    return recovery, approval_store, approval, adapter, coordinator, record, tool


def test_cancel_revoke_wins_race_and_worker_never_invokes_adapter(tmp_path, monkeypatch):
    from threading import Event
    from concurrent.futures import ThreadPoolExecutor

    recovery, approval_store, approval, adapter, coordinator, record, tool = _create_approved_call_for_race(tmp_path)
    revoke_committed = Event()
    release_cancel = Event()
    original_revoke = approval.revoke

    def revoke_then_pause(*args, **kwargs):
        result = original_revoke(*args, **kwargs)
        revoke_committed.set()
        assert release_cancel.wait(timeout=5)
        return result

    monkeypatch.setattr(approval, "revoke", revoke_then_pause)
    with ThreadPoolExecutor(max_workers=2) as pool:
        cancel_future = pool.submit(
            coordinator.cancel_before_execution, record.record_id, actor_ref="approver:1",
        )
        assert revoke_committed.wait(timeout=5)
        with pytest.raises(RecoveryBindingError):
            coordinator.execute_approved(record.record_id, tool)
        release_cancel.set()
        cancelled = cancel_future.result(timeout=5)

    assert cancelled.state is PreparedCallState.REVOKED
    assert recovery.get(record.record_id).state is PreparedCallState.REVOKED
    assert approval.get(recovery.get(record.record_id).approval_ref).status is ApprovalStatus.REVOKED
    assert adapter.calls == []
    approval_store._connection.close()
    recovery.close()


def test_worker_consumption_wins_race_and_cancel_does_not_report_success(tmp_path):
    from concurrent.futures import ThreadPoolExecutor
    from threading import Event

    recovery, approval_store, approval, adapter, coordinator, record, tool = _create_approved_call_for_race(tmp_path)
    consumed = Event()
    original_verify = approval.verify

    def verify_then_pause(*args, **kwargs):
        result = original_verify(*args, **kwargs)
        if result:
            consumed.set()
        return result

    approval.verify = verify_then_pause
    with ThreadPoolExecutor(max_workers=2) as pool:
        worker_future = pool.submit(coordinator.execute_approved, record.record_id, tool)
        assert consumed.wait(timeout=5)
        with pytest.raises(RecoveryBindingError):
            coordinator.cancel_before_execution(record.record_id, actor_ref="approver:1")
        worker_result = worker_future.result(timeout=5)

    assert worker_result.record.state is PreparedCallState.SUCCEEDED
    assert approval.get(recovery.get(record.record_id).approval_ref).status is ApprovalStatus.CONSUMED
    assert len(adapter.calls) == 1
    approval_store._connection.close()
    recovery.close()
