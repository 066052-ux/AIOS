import pytest
from threading import Event, Thread

from aios_harness.approval import (
    ApprovalService, ApprovalStatus, SQLiteApprovalStore,
)
from aios_harness.contracts import SideEffectClass, ToolOutcome
from aios_harness.gateway import (
    AdapterResult, ApprovalRequired, PermissionDecision, PermissionDecisionInvalid, PermissionEffect, ToolGateway,
    ToolSchemaError,
    ToolRegistry, ToolRequest, ToolSpec,
)
from aios_harness.recovery import (
    HMACSHA256RecordProtector, PreparedCallState,
    SQLitePreparedCallRecoveryStore,
)
from aios_harness.recovery_runtime import (
    PreparedCallRecoveryCoordinator, RecoveryBindingError, RecoveryExecutionUncertain,
    SQLitePreparedCallRestoreAuthorizer,
)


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

    def invoke(self, call, *, timeout_seconds):
        self.calls.append(call)
        return AdapterResult(self.outcome, normalized_output_ref="result:1")


def request(**updates):
    values = dict(
        task_id="task:d3d", plan_id="plan:d3d", plan_version=1,
        step_id="step:d3d", actor_ref="requester:1", scope="crm:tenant:1",
        tool_name="crm", tool_version="v1", action="update_customer",
        arguments={"customer_id": "customer:1"}, resource_ref="customer:1",
    )
    values.update(updates)
    return ToolRequest(**values)


def make_stack(tmp_path, *, outcome=ToolOutcome.SUCCEEDED, key=b"k" * 32, schema=None):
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
        tool_gateway=gateway, restore_authorizer=authorizer,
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
        tool_gateway=gateway2, restore_authorizer=authorizer2,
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
        tool_gateway=changed_gateway, restore_authorizer=changed_authorizer,
    )
    with pytest.raises(ToolSchemaError):
        changed_coordinator.restore(record.record_id, tool)
    assert changed_adapter.calls == []
    approval_store._connection.close()
    recovery.close()



def _approved_call(tmp_path, *, outcome=ToolOutcome.SUCCEEDED):
    recovery, approval_store, approval, registry, adapter, policy, gateway, coordinator = make_stack(
        tmp_path, outcome=outcome,
    )
    tool = request()
    prepared = gateway.prepare(tool)
    record = coordinator.create_record(
        run_id="run:d3e", prepared=prepared, policy_version="policy:v1",
    )
    approval_record = approval.create_request(
        prepared.permission_request, prepared.permission_decision,
        requested_by=tool.actor_ref,
    )
    coordinator.bind_approval(record.record_id, approval_record.approval_ref)
    approval.approve(approval_record.approval_ref, approver_ref="approver:1")
    return recovery, approval_store, approval, adapter, gateway, coordinator, tool, record, approval_record


def test_revoked_h004_approval_is_synchronized_and_never_executed(tmp_path):
    recovery, approval_store, approval, adapter, gateway, coordinator, tool, record, approval_record = _approved_call(tmp_path)
    approval.revoke(approval_record.approval_ref, actor_ref="approver:1")
    with pytest.raises(RecoveryBindingError):
        coordinator.execute_approved(record.record_id, tool)
    assert recovery.get(record.record_id).state is PreparedCallState.REVOKED
    assert adapter.calls == []
    approval_store._connection.close()
    recovery.close()


def test_parallel_execute_attempts_have_one_execution_claim_and_one_adapter_call(tmp_path):
    recovery, approval_store, approval, adapter, gateway, coordinator, tool, record, approval_record = _approved_call(tmp_path)
    adapter_entered = Event()
    release_adapter = Event()
    invocation_count = []

    def blocked_invoke(call, *, timeout_seconds):
        invocation_count.append(call)
        adapter_entered.set()
        assert release_adapter.wait(5), "test did not release adapter"
        return AdapterResult(ToolOutcome.SUCCEEDED, normalized_output_ref="parallel-result")

    adapter.invoke = blocked_invoke
    first_result = []
    first_error = []

    def first_worker():
        try:
            first_result.append(coordinator.execute_approved(record.record_id, tool))
        except Exception as exc:
            first_error.append(exc)

    worker = Thread(target=first_worker)
    worker.start()
    assert adapter_entered.wait(3), "first execution did not reach adapter"
    with pytest.raises(RecoveryBindingError):
        coordinator.execute_approved(record.record_id, tool)
    release_adapter.set()
    worker.join(5)

    assert not worker.is_alive()
    assert first_error == []
    assert len(first_result) == 1
    assert first_result[0].record.state is PreparedCallState.SUCCEEDED
    assert len(invocation_count) == 1
    assert len(adapter.calls) == 0  # the injected method owns the invocation count
    assert approval.get(approval_record.approval_ref).status is ApprovalStatus.CONSUMED
    approval_store._connection.close()
    recovery.close()


def test_adapter_unknown_is_terminal_for_execution_and_cannot_be_replayed(tmp_path):
    recovery, approval_store, approval, adapter, gateway, coordinator, tool, record, approval_record = _approved_call(
        tmp_path, outcome=ToolOutcome.PARTIAL,
    )
    result = coordinator.execute_approved(record.record_id, tool)
    assert result.record.state is PreparedCallState.UNKNOWN
    assert len(adapter.calls) == 1
    with pytest.raises(RecoveryBindingError):
        coordinator.execute_approved(record.record_id, tool)
    assert len(adapter.calls) == 1
    approval_store._connection.close()
    recovery.close()


def test_terminal_checkpoint_write_failure_keeps_claimed_state_and_blocks_replay(tmp_path):
    recovery, approval_store, approval, adapter, gateway, coordinator, tool, record, approval_record = _approved_call(tmp_path)
    original_transition = recovery.transition
    injected = {"fail": True}

    def fail_terminal_once(record_id, *, expected_version, new_state, reason_code, **kwargs):
        if new_state is PreparedCallState.SUCCEEDED and injected["fail"]:
            injected["fail"] = False
            raise OSError("injected terminal persistence failure")
        return original_transition(
            record_id, expected_version=expected_version, new_state=new_state,
            reason_code=reason_code, **kwargs,
        )

    recovery.transition = fail_terminal_once
    with pytest.raises(RecoveryExecutionUncertain):
        coordinator.execute_approved(record.record_id, tool)
    assert recovery.get(record.record_id).state is PreparedCallState.EXECUTION_CLAIMED
    assert len(adapter.calls) == 1
    with pytest.raises(RecoveryBindingError):
        coordinator.execute_approved(record.record_id, tool)
    assert len(adapter.calls) == 1
    approval_store._connection.close()
    recovery.close()


def test_recovery_record_create_failure_discards_prepared_capability(tmp_path):
    recovery, approval_store, approval, registry, adapter, policy, gateway, coordinator = make_stack(tmp_path)
    tool = request()
    prepared = gateway.prepare(tool)

    def fail_create(_record):
        raise OSError("injected recovery-store create failure")

    recovery.create = fail_create
    with pytest.raises(OSError):
        coordinator.create_record(
            run_id="run:create-failure", prepared=prepared, policy_version="policy:v1",
        )
    with pytest.raises(ApprovalRequired):
        gateway.invoke_prepared(prepared.prepared_call_ref, approval_ref="approval:never")
    assert adapter.calls == []
    approval_store._connection.close()
    recovery.close()
