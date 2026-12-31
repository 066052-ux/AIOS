from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import datetime, timedelta, timezone
import multiprocessing
import os
import sqlite3
from pathlib import Path
from threading import Barrier

import pytest

import aios_harness.gateway as gateway_module

from aios_harness.approval import ApprovalService, ApprovalStatus, SQLiteApprovalStore
from aios_harness.contracts import (
    Plan, PlanStep, RiskTier, SideEffectClass, TaskClass, TaskEnvelope, ToolOutcome,
)
from aios_harness.gateway import (
    AdapterResult, ApprovalRequired, PermissionDecision, PermissionEffect, PermissionUnavailable, ToolGateway,
    ToolRegistry, ToolRequest, ToolSpec,
)
from aios_harness.kernel import ExecutionBudget
from aios_harness.persistence import SQLiteCheckpointStore
from aios_harness.recovery import (
    HMACSHA256RecordProtector, PreparedCallState, ReconciliationAttestation,
    ReconciliationDisposition, RecoveryIntegrityError,
    RecoveryStoreError, RecoveryVersionConflict, StaticPreparedCallRecordKeyResolver,
    SQLitePreparedCallRecoveryStore,
)
from aios_harness.recovery_runtime import (
    PreparedCallRecoveryCoordinator, SQLitePreparedCallRestoreAuthorizer,
)
from aios_harness.reconciliation import (
    RestartBindingError, RestartRecoveryClass, RestartRecoveryReconciler,
)
from aios_harness.state import RunState, StepState, transition_run, transition_step
from aios_harness.tool_runtime import ApprovalGatedToolRuntime, ToolRunRequest, ToolRuntimePolicyError


class _TestReconciliationVerifier:
    def verify(self, attestation, record, *, now):
        return attestation.signature == b"test-only-signature"


def _test_attestation(record):
    issued = datetime.now(timezone.utc)
    return ReconciliationAttestation(
        attestation_id=f"test-attestation:{record.record_id}:{record.version}",
        record_id=record.record_id, expected_record_version=record.version,
        run_id=record.run_id, task_id=record.task_id, plan_id=record.plan_id,
        plan_version=record.plan_version, step_id=record.step_id,
        tenant_scope=record.scope, actor_ref=record.actor_ref,
        tool_name=record.tool_name, tool_version=record.tool_version,
        action=record.action, resource_ref=record.resource_ref,
        argument_digest=record.argument_digest, tool_spec_digest=record.tool_spec_digest,
        approval_ref=record.approval_ref,
        reconciler_principal_ref="test:reviewer", authorization_grant_ref="test:grant",
        evidence_refs=("test:evidence",), evidence_manifest_digest="d" * 64,
        disposition=ReconciliationDisposition.EFFECT_CONFIRMED,
        finding_code="test_external_effect_confirmed", issued_at=issued.isoformat(),
        expires_at=(issued + timedelta(minutes=5)).isoformat(),
        issuer_key_id="test:issuer", signature=b"test-only-signature",
    )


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


def _race_recovery_record_in_process(db_path, record_id, start_event, result_queue):
    store = SQLitePreparedCallRecoveryStore(
        db_path, protector=HMACSHA256RecordProtector(b"e" * 32),
    )
    try:
        if not start_event.wait(timeout=10):
            raise TimeoutError("cross-process CAS race start barrier timed out")
        try:
            updated = store.transition(
                record_id, expected_version=1,
                new_state=PreparedCallState.ABORTED,
                reason_code="cross_process_same_record_abort",
            )
            result_queue.put(("success", updated.state.value, updated.version))
        except RecoveryVersionConflict:
            result_queue.put(("version_conflict", record_id))
    finally:
        store.close()


def _transition_recovery_record_in_process(db_path, record_id, start_event, result_queue):
    store = SQLitePreparedCallRecoveryStore(
        db_path, protector=HMACSHA256RecordProtector(b"e" * 32),
    )
    try:
        if not start_event.wait(timeout=10):
            raise TimeoutError("cross-process start barrier timed out")
        updated = store.transition(
            record_id, expected_version=1,
            new_state=PreparedCallState.ABORTED,
            reason_code="cross_process_independent_abort",
        )
        result_queue.put(("ok", record_id, updated.state.value, updated.version))
    except Exception as exc:
        result_queue.put(("error", record_id, type(exc).__name__, str(exc)))
        raise
    finally:
        store.close()


def _claim_recovery_record_in_process(db_path, record_id, expected_version, barrier, result_queue):
    store = SQLitePreparedCallRecoveryStore(
        db_path, protector=HMACSHA256RecordProtector(b"e" * 32),
    )
    try:
        barrier.wait(timeout=15)
        updated = store.transition(
            record_id, expected_version=expected_version,
            new_state=PreparedCallState.EXECUTION_CLAIMED,
            reason_code="cross_store_process_claim_race",
        )
        result_queue.put(("claim", "success", updated.state.value, updated.version))
    except Exception as exc:
        result_queue.put(("claim", "error", type(exc).__name__))
        raise
    finally:
        store.close()


def _mark_claimed_unknown_in_process(db_path, record_id, expected_version, start_event, result_queue):
    store = SQLitePreparedCallRecoveryStore(
        db_path, protector=HMACSHA256RecordProtector(b"e" * 32),
    )
    try:
        if not start_event.wait(timeout=15):
            raise TimeoutError("cross-process UNKNOWN recovery race start timed out")
        try:
            updated = store.transition(
                record_id, expected_version=expected_version,
                new_state=PreparedCallState.UNKNOWN,
                reason_code="cross_process_restart_reconciliation",
            )
            result_queue.put(("success", updated.state.value, updated.version))
        except RecoveryVersionConflict:
            result_queue.put(("conflict", record_id))
    finally:
        store.close()


def _revoke_approval_in_process(db_path, approval_ref, barrier, result_queue):
    service = ApprovalService(
        ActorAuthorizer(), store=SQLiteApprovalStore(db_path),
    )
    try:
        barrier.wait(timeout=15)
        updated = service.revoke(approval_ref, actor_ref="approver:1")
        result_queue.put(("revoke", "success", updated.status.value, updated.version))
    except Exception as exc:
        result_queue.put(("revoke", "error", type(exc).__name__))
        raise
    finally:
        service._store.close()


def make_case(tmp_path):
    recovery = SQLitePreparedCallRecoveryStore(
        str(tmp_path / "recovery.db"),
        protector=HMACSHA256RecordProtector(b"e" * 32),
        reconciliation_verifier=_TestReconciliationVerifier(),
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
    checkpoints = SQLiteCheckpointStore(str(tmp_path / "checkpoints.db"))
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


def test_e2_state_only_reconciliation_never_touches_h003_capabilities(tmp_path):
    case = make_case(tmp_path)
    runtime, approval, adapter, policy, recovery, _, request, pending, record, _ = case
    approval.approve(pending.approval_ref, approver_ref="approver:1")

    def forbidden_h003_access(*args, **kwargs):
        raise AssertionError("E2 state-only reconciliation must not touch H003 capabilities")

    runtime.tool_gateway.restore_prepared = forbidden_h003_access
    runtime.tool_gateway.discard_prepared = forbidden_h003_access
    runtime.tool_gateway.invoke_prepared = forbidden_h003_access

    result = reconcile(case)

    assert result.classification is RestartRecoveryClass.APPROVED_WAITING_EXECUTION
    assert recovery.get(pending.recovery_record_id).state is PreparedCallState.APPROVED
    assert approval.get(pending.approval_ref).status is ApprovalStatus.APPROVED
    assert adapter.calls == []
    assert policy.calls == 1


def test_h003_discard_and_invoke_race_consumes_capability_at_most_once(tmp_path):
    case = make_case(tmp_path)
    runtime, approval, adapter, _, _, _, _, pending, _, _ = case
    approval.approve(pending.approval_ref, approver_ref="approver:1")
    prepared_ref = runtime._pending[case[6].run_id].prepared.prepared_call_ref
    barrier = Barrier(2)

    def discard():
        barrier.wait()
        return runtime.tool_gateway.discard_prepared(prepared_ref)

    def invoke():
        barrier.wait()
        try:
            runtime.tool_gateway.invoke_prepared(
                prepared_ref, approval_ref=pending.approval_ref,
            )
            return "invoked"
        except ApprovalRequired:
            return "blocked"

    with ThreadPoolExecutor(max_workers=2) as pool:
        discard_future = pool.submit(discard)
        invoke_future = pool.submit(invoke)
        discarded = discard_future.result()
        invocation = invoke_future.result()

    assert (discarded, invocation) in {(True, "blocked"), (False, "invoked")}
    assert len(adapter.calls) == (0 if discarded else 1)
    assert runtime.tool_gateway.discard_prepared(prepared_ref) is False


def test_recovery_begin_immediate_lock_timeout_rolls_back_and_store_recovers(tmp_path):
    case = make_case(tmp_path)
    recovery = case[4]
    record_id = case[7].recovery_record_id
    before = recovery.get(record_id)
    events_before = recovery.list_events(record_id)
    db_path = str(tmp_path / "recovery.db")
    recovery.close()

    short_timeout_store = SQLitePreparedCallRecoveryStore(
        db_path, protector=HMACSHA256RecordProtector(b"e" * 32),
        timeout_seconds=0.05,
    )
    lock_holder = sqlite3.connect(db_path, timeout=1, isolation_level=None)
    try:
        lock_holder.execute("BEGIN IMMEDIATE")
        with pytest.raises(RecoveryStoreError, match="transactional recovery transition failed"):
            short_timeout_store.transition(
                record_id, expected_version=before.version,
                new_state=PreparedCallState.ABORTED,
                reason_code="lock_timeout_attempt",
            )
        lock_holder.execute("ROLLBACK")

        unchanged = short_timeout_store.get(record_id)
        assert unchanged == before
        updated = short_timeout_store.transition(
            record_id, expected_version=before.version,
            new_state=PreparedCallState.ABORTED,
            reason_code="retry_after_lock_release",
        )
        assert updated.state is PreparedCallState.ABORTED
        assert updated.version == before.version + 1
        events = short_timeout_store.list_events(record_id)
        assert len(events) == len(events_before) + 1
        assert events[-1]["payload"]["reason_code"] == "retry_after_lock_release"
    finally:
        if lock_holder.in_transaction:
            lock_holder.execute("ROLLBACK")
        lock_holder.close()
        short_timeout_store.close()


def test_recovery_audit_append_failure_rolls_back_state_transition(tmp_path):
    case = make_case(tmp_path)
    _, approval, _, _, recovery, _, _, pending, _, _ = case
    approval.approve(pending.approval_ref, approver_ref="approver:1")
    before = recovery.get(pending.recovery_record_id)
    events_before = recovery.list_events(pending.recovery_record_id)
    recovery._db.execute(
        "CREATE TRIGGER fail_recovery_audit_append "
        "BEFORE INSERT ON prepared_call_recovery_events "
        "WHEN NEW.event_type = 'record.transitioned' "
        "BEGIN SELECT RAISE(ABORT, 'injected recovery audit append failure'); END"
    )

    with pytest.raises(Exception, match="transactional recovery transition failed"):
        recovery.transition(
            pending.recovery_record_id, expected_version=before.version,
            new_state=PreparedCallState.APPROVED, reason_code="approved",
        )

    after = recovery.get(pending.recovery_record_id)
    assert after == before
    assert recovery.list_events(pending.recovery_record_id) == events_before


def test_recovery_protector_failure_rolls_back_state_and_audit(tmp_path):
    case = make_case(tmp_path)
    _, _, _, _, recovery, _, _, pending, _, _ = case
    before = recovery.get(pending.recovery_record_id)
    events_before = recovery.list_events(pending.recovery_record_id)

    original_protect = recovery._protector.protect

    def fail_protect(_payload):
        raise RuntimeError("injected record protector failure")

    recovery._protector.protect = fail_protect
    with pytest.raises(RuntimeError, match="injected record protector failure"):
        recovery.transition(
            pending.recovery_record_id,
            expected_version=before.version,
            new_state=PreparedCallState.ABORTED,
            reason_code="protector_failure",
        )
    recovery._protector.protect = original_protect

    assert recovery.get(pending.recovery_record_id) == before
    assert recovery.list_events(pending.recovery_record_id) == events_before


def test_recovery_begin_immediate_lock_failure_preserves_original_store_error(tmp_path):
    case = make_case(tmp_path)
    _, _, _, _, recovery, _, _, pending, _, _ = case
    before = recovery.get(pending.recovery_record_id)
    events_before = recovery.list_events(pending.recovery_record_id)
    blocker = sqlite3.connect(str(tmp_path / "recovery.db"), timeout=0.025)
    recovery._db.execute("PRAGMA busy_timeout = 25")
    blocker.execute("BEGIN IMMEDIATE")
    try:
        with pytest.raises(RecoveryStoreError, match="transactional recovery transition failed") as caught:
            recovery.transition(
                pending.recovery_record_id,
                expected_version=before.version,
                new_state=PreparedCallState.ABORTED,
                reason_code="database_locked",
            )
        assert isinstance(caught.value.__cause__, sqlite3.OperationalError)
        assert "locked" in str(caught.value.__cause__).lower()
    finally:
        blocker.execute("ROLLBACK")
        blocker.close()

    assert recovery.get(pending.recovery_record_id) == before
    assert recovery.list_events(pending.recovery_record_id) == events_before


def test_recovery_create_begin_lock_failure_preserves_original_store_error(tmp_path):
    case = make_case(tmp_path)
    recovery = case[4]
    original = recovery.get(case[7].recovery_record_id)
    candidate = replace(
        original,
        record_id="recovery:create-lock-test",
        state=PreparedCallState.PREPARED,
        version=1,
        reason_code="created",
        approval_ref=None,
    )
    blocker = sqlite3.connect(str(tmp_path / "recovery.db"), timeout=0.025)
    recovery._db.execute("PRAGMA busy_timeout = 25")
    blocker.execute("BEGIN IMMEDIATE")
    try:
        with pytest.raises(RecoveryStoreError, match="unable to create recovery record") as caught:
            recovery.create(candidate)
        assert isinstance(caught.value.__cause__, sqlite3.OperationalError)
        assert "locked" in str(caught.value.__cause__).lower()
    finally:
        blocker.execute("ROLLBACK")
        blocker.close()

    assert recovery._db.execute(
        "SELECT COUNT(*) FROM prepared_call_recovery WHERE record_id = ?",
        (candidate.record_id,),
    ).fetchone()[0] == 0
    assert recovery.list_events(candidate.record_id) == ()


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


def test_unknown_recovery_state_repairs_stale_running_checkpoint_idempotently(tmp_path):
    case = make_case(tmp_path)
    _, approval, adapter, _, recovery, checkpoints, request, pending, record, _ = case
    approval.approve(pending.approval_ref, approver_ref="approver:1")
    recovery.transition(
        pending.recovery_record_id, expected_version=2,
        new_state=PreparedCallState.APPROVED, reason_code="approved",
    )
    recovery.transition(
        pending.recovery_record_id, expected_version=3,
        new_state=PreparedCallState.EXECUTION_CLAIMED, reason_code="claimed",
    )
    recovery.transition(
        pending.recovery_record_id, expected_version=4,
        new_state=PreparedCallState.UNKNOWN, reason_code="interrupted_after_claim",
    )
    _move_checkpoint_to_running(case)

    first = reconcile(case)

    assert first.classification is RestartRecoveryClass.UNKNOWN_RECONCILE
    assert first.checkpoint_repaired is True
    assert first.checkpoint_state is RunState.FAILED
    repaired_checkpoint = checkpoints.load(request.run_id)
    assert repaired_checkpoint.run.state is RunState.FAILED
    assert repaired_checkpoint.steps[0].state is StepState.UNKNOWN
    assert adapter.calls == []

    second = reconcile(case)

    assert second.classification is RestartRecoveryClass.UNKNOWN_RECONCILE
    assert second.checkpoint_repaired is False
    assert second.checkpoint_state is RunState.FAILED
    assert checkpoints.load(request.run_id).checkpoint_version == repaired_checkpoint.checkpoint_version
    assert recovery.get(pending.recovery_record_id).state is PreparedCallState.UNKNOWN
    assert adapter.calls == []


def test_concurrent_claimed_reconciliation_converges_to_unknown(tmp_path):
    case = make_case(tmp_path)
    _, approval, adapter, _, recovery, checkpoints, request, pending, record, _ = case
    approval.approve(pending.approval_ref, approver_ref="approver:1")
    recovery.transition(
        pending.recovery_record_id, expected_version=2,
        new_state=PreparedCallState.APPROVED, reason_code="approved",
    )
    recovery.transition(
        pending.recovery_record_id, expected_version=3,
        new_state=PreparedCallState.EXECUTION_CLAIMED, reason_code="claimed",
    )
    _move_checkpoint_to_running(case)

    class BarrierRecoveryStore:
        def __init__(self, delegate):
            self.delegate = delegate
            self.barrier = Barrier(2)
            self.get_count = 0

        def get(self, record_id):
            record_value = self.delegate.get(record_id)
            self.get_count += 1
            if self.get_count <= 2:
                self.barrier.wait(timeout=10)
            return record_value

        def transition(self, *args, **kwargs):
            return self.delegate.transition(*args, **kwargs)

    class BarrierCheckpointStore:
        def __init__(self, delegate):
            self.delegate = delegate
            self.barrier = Barrier(2)
            self.load_count = 0

        def load(self, run_id):
            checkpoint = self.delegate.load(run_id)
            self.load_count += 1
            if self.load_count <= 2:
                self.barrier.wait(timeout=10)
            return checkpoint

        def save(self, checkpoint, *, expected_version):
            return self.delegate.save(checkpoint, expected_version=expected_version)

    concurrent_recovery = BarrierRecoveryStore(recovery)
    concurrent_checkpoints = BarrierCheckpointStore(checkpoints)
    reconciler = RestartRecoveryReconciler(
        recovery_store=concurrent_recovery, approval_service=approval,
        checkpoint_store=concurrent_checkpoints,
    )

    def run_reconcile():
        return reconciler.reconcile(
            pending.recovery_record_id, request.tool_request,
            tool_spec_digest=record.tool_spec_digest,
            policy_version="policy:e2:v1",
        )

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda _: run_reconcile(), range(2)))

    assert all(result.classification is RestartRecoveryClass.UNKNOWN_RECONCILE for result in results)
    assert all(result.recovery_state is PreparedCallState.UNKNOWN for result in results)
    assert recovery.get(pending.recovery_record_id).state is PreparedCallState.UNKNOWN
    persisted = checkpoints.load(request.run_id)
    assert persisted.run.state is RunState.FAILED
    assert persisted.steps[0].state is StepState.UNKNOWN
    assert adapter.calls == []


def test_claimed_to_unknown_recovery_cas_races_across_processes(tmp_path):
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
    _move_checkpoint_to_running(case)

    context = multiprocessing.get_context("spawn")
    start_event = context.Event()
    result_queue = context.Queue()
    db_path = str(tmp_path / "recovery.db")
    processes = [
        context.Process(
            target=_mark_claimed_unknown_in_process,
            args=(db_path, pending.recovery_record_id, 4, start_event, result_queue),
        )
        for _ in range(2)
    ]
    for process in processes:
        process.start()
    start_event.set()
    results = [result_queue.get(timeout=20) for _ in processes]
    for process in processes:
        process.join(timeout=20)
        assert process.exitcode == 0
    assert sorted(result[0] for result in results) == ["conflict", "success"]
    assert recovery.get(pending.recovery_record_id).state is PreparedCallState.UNKNOWN

    reconciled = reconciler.reconcile(
        pending.recovery_record_id, request.tool_request,
        tool_spec_digest=record.tool_spec_digest,
        policy_version="policy:e2:v1",
    )
    assert reconciled.classification is RestartRecoveryClass.UNKNOWN_RECONCILE
    assert reconciled.checkpoint_repaired is True
    persisted = checkpoints.load(request.run_id)
    assert persisted.run.state is RunState.FAILED
    assert persisted.steps[0].state is StepState.UNKNOWN
    assert adapter.calls == []


def test_concurrent_unknown_reconciliation_repairs_checkpoint_once(tmp_path):
    case = make_case(tmp_path)
    _, approval, adapter, _, recovery, checkpoints, request, pending, record, _ = case
    approval.approve(pending.approval_ref, approver_ref="approver:1")
    recovery.transition(
        pending.recovery_record_id, expected_version=2,
        new_state=PreparedCallState.APPROVED, reason_code="approved",
    )
    recovery.transition(
        pending.recovery_record_id, expected_version=3,
        new_state=PreparedCallState.EXECUTION_CLAIMED, reason_code="claimed",
    )
    recovery.transition(
        pending.recovery_record_id, expected_version=4,
        new_state=PreparedCallState.UNKNOWN, reason_code="interrupted_after_claim",
    )
    _move_checkpoint_to_running(case)

    class BarrierCheckpointStore:
        def __init__(self, delegate):
            self.delegate = delegate
            self.barrier = Barrier(2)
            self.load_count = 0

        def load(self, run_id):
            checkpoint = self.delegate.load(run_id)
            self.load_count += 1
            if self.load_count <= 2:
                self.barrier.wait(timeout=10)
            return checkpoint

        def save(self, checkpoint, *, expected_version):
            return self.delegate.save(checkpoint, expected_version=expected_version)

    concurrent_store = BarrierCheckpointStore(checkpoints)
    reconciler = RestartRecoveryReconciler(
        recovery_store=recovery, approval_service=approval,
        checkpoint_store=concurrent_store,
    )

    def run_reconcile():
        return reconciler.reconcile(
            pending.recovery_record_id, request.tool_request,
            tool_spec_digest=record.tool_spec_digest,
            policy_version="policy:e2:v1",
        )

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda _: run_reconcile(), range(2)))

    assert sum(result.checkpoint_repaired for result in results) == 1
    assert all(result.classification is RestartRecoveryClass.UNKNOWN_RECONCILE for result in results)
    assert all(result.checkpoint_state is RunState.FAILED for result in results)
    persisted = checkpoints.load(request.run_id)
    assert persisted.run.state is RunState.FAILED
    assert persisted.steps[0].state is StepState.UNKNOWN
    assert recovery.get(pending.recovery_record_id).state is PreparedCallState.UNKNOWN
    assert adapter.calls == []


def test_unknown_recovery_does_not_overwrite_terminal_success_checkpoint(tmp_path):
    case = make_case(tmp_path)
    _, approval, adapter, _, recovery, checkpoints, request, pending, _, _ = case
    approval.approve(pending.approval_ref, approver_ref="approver:1")
    recovery.transition(
        pending.recovery_record_id, expected_version=2,
        new_state=PreparedCallState.APPROVED, reason_code="approved",
    )
    recovery.transition(
        pending.recovery_record_id, expected_version=3,
        new_state=PreparedCallState.EXECUTION_CLAIMED, reason_code="claimed",
    )
    recovery.transition(
        pending.recovery_record_id, expected_version=4,
        new_state=PreparedCallState.UNKNOWN, reason_code="interrupted_after_claim",
    )
    _move_checkpoint_to_running(case)

    checkpoint = checkpoints.load(request.run_id)
    run = transition_run(
        checkpoint.run, RunState.SUCCEEDED, actor="test",
        reason="fixture_terminal_success", expected_version=checkpoint.run.version,
    )
    step = transition_step(
        checkpoint.steps[0], StepState.SUCCEEDED, actor="test",
        reason="fixture_terminal_success", expected_version=checkpoint.steps[0].version,
    )
    checkpoints.save(
        replace(
            checkpoint, run=run, steps=(step,),
            checkpoint_version=checkpoint.checkpoint_version + 1,
        ),
        expected_version=checkpoint.checkpoint_version,
    )
    terminal_checkpoint = checkpoints.load(request.run_id)

    result = reconcile(case)

    assert result.classification is RestartRecoveryClass.UNKNOWN_RECONCILE
    assert result.reason_code == "explicit_reconciliation_required"
    assert result.checkpoint_repaired is False
    assert result.checkpoint_state is RunState.SUCCEEDED
    assert checkpoints.load(request.run_id) == terminal_checkpoint
    assert recovery.get(pending.recovery_record_id).state is PreparedCallState.UNKNOWN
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



def test_orphan_prepared_record_without_approval_is_reported_not_executed(tmp_path):
    case = make_case(tmp_path)
    _, _, adapter, _, recovery, _, request, pending, record, reconciler = case
    orphan = replace(
        record, record_id="recovery:orphan", state=PreparedCallState.PREPARED,
        version=1, approval_ref=None, reason_code="orphan_fixture",
    )
    recovery.create(orphan)

    result = reconciler.reconcile(
        orphan.record_id, request.tool_request,
        tool_spec_digest=orphan.tool_spec_digest, policy_version="policy:e2:v1",
    )

    assert result.classification is RestartRecoveryClass.ORPHAN_PREPARED
    assert result.recovery_state is PreparedCallState.PREPARED
    assert adapter.calls == []


def test_aborted_record_without_approval_can_repair_waiting_checkpoint(tmp_path):
    case = make_case(tmp_path)
    _, _, adapter, _, recovery, checkpoints, request, pending, record, reconciler = case
    orphan = replace(
        record, record_id="recovery:aborted", state=PreparedCallState.PREPARED,
        version=1, approval_ref=None, reason_code="orphan_fixture",
    )
    recovery.create(orphan)
    recovery.transition(
        orphan.record_id, expected_version=1,
        new_state=PreparedCallState.ABORTED, reason_code="aborted_before_approval",
    )

    result = reconciler.reconcile(
        orphan.record_id, request.tool_request,
        tool_spec_digest=orphan.tool_spec_digest, policy_version="policy:e2:v1",
    )

    assert result.classification is RestartRecoveryClass.ABORTED
    assert result.checkpoint_repaired is True
    assert result.checkpoint_state is RunState.CANCELLED
    assert checkpoints.load(request.run_id).steps[0].state is StepState.CANCELLED
    assert adapter.calls == []


def test_missing_h004_approval_fails_closed(tmp_path):
    case = make_case(tmp_path)
    _, _, adapter, _, recovery, checkpoints, request, pending, record, _ = case
    missing_approval_service = ApprovalService(
        ActorAuthorizer(), store=SQLiteApprovalStore(tmp_path / "empty-approval.db"),
    )
    reconciler = RestartRecoveryReconciler(
        recovery_store=recovery, approval_service=missing_approval_service,
        checkpoint_store=checkpoints,
    )

    result = reconciler.reconcile(
        pending.recovery_record_id, request.tool_request,
        tool_spec_digest=record.tool_spec_digest, policy_version="policy:e2:v1",
    )

    assert result.classification is RestartRecoveryClass.CONFLICT
    assert result.reason_code == "approval_missing_or_binding_mismatch"
    assert adapter.calls == []


@pytest.mark.parametrize(
    "tool_spec_digest,policy_version",
    [
        ("0" * 64, "policy:e2:v1"),
        ("", "policy:e2:v1"),
        (None, "policy:e2:v1"),
        ("valid", "policy:e2:other"),
    ],
)
def test_changed_tool_spec_or_policy_is_rejected(tmp_path, tool_spec_digest, policy_version):
    case = make_case(tmp_path)
    _, _, adapter, _, _, _, request, pending, record, reconciler = case

    if tool_spec_digest is None:
        with pytest.raises(ValueError):
            reconciler.reconcile(
                pending.recovery_record_id, request.tool_request,
                tool_spec_digest=tool_spec_digest, policy_version=policy_version,
            )
    elif policy_version == "policy:e2:other":
        with pytest.raises(RestartBindingError):
            reconciler.reconcile(
                pending.recovery_record_id, request.tool_request,
                tool_spec_digest=tool_spec_digest, policy_version=policy_version,
            )
    elif tool_spec_digest == "":
        with pytest.raises(ValueError):
            reconciler.reconcile(
                pending.recovery_record_id, request.tool_request,
                tool_spec_digest=tool_spec_digest, policy_version=policy_version,
            )
    else:
        with pytest.raises(RestartBindingError):
            reconciler.reconcile(
                pending.recovery_record_id, request.tool_request,
                tool_spec_digest=tool_spec_digest, policy_version=policy_version,
            )
    assert adapter.calls == []


def test_wrong_recovery_authentication_key_fails_closed(tmp_path):
    case = make_case(tmp_path)
    _, _, adapter, _, recovery, _, request, pending, record, reconciler = case
    wrong_key_store = SQLitePreparedCallRecoveryStore(
        str(tmp_path / "recovery.db"),
        protector=HMACSHA256RecordProtector(b"x" * 32),
    )

    with pytest.raises(RecoveryIntegrityError):
        wrong_key_store.get(pending.recovery_record_id)
    assert adapter.calls == []



def test_h004_rejection_is_synchronized_and_checkpoint_cancelled(tmp_path):
    case = make_case(tmp_path)
    _, approval, adapter, _, recovery, checkpoints, request, pending, record, reconciler = case
    approval.reject(pending.approval_ref, approver_ref="approver:1")

    result = reconcile(case)

    assert result.classification is RestartRecoveryClass.REJECTED
    assert recovery.get(pending.recovery_record_id).state is PreparedCallState.REJECTED
    assert result.checkpoint_state is RunState.CANCELLED
    assert checkpoints.load(request.run_id).steps[0].state is StepState.CANCELLED
    assert adapter.calls == []


def test_h004_revocation_is_synchronized_and_checkpoint_cancelled(tmp_path):
    case = make_case(tmp_path)
    _, approval, adapter, _, recovery, checkpoints, request, pending, record, reconciler = case
    approval.revoke(pending.approval_ref, actor_ref="approver:1")

    result = reconcile(case)

    assert result.classification is RestartRecoveryClass.REVOKED
    assert recovery.get(pending.recovery_record_id).state is PreparedCallState.REVOKED
    assert result.checkpoint_state is RunState.CANCELLED
    assert checkpoints.load(request.run_id).steps[0].state is StepState.CANCELLED
    assert adapter.calls == []


@pytest.mark.parametrize(
    "terminal_state",
    [
        PreparedCallState.REJECTED,
        PreparedCallState.REVOKED,
        PreparedCallState.EXPIRED,
    ],
)
def test_terminal_d3_state_with_pending_h004_approval_fails_closed_without_checkpoint_repair(
    tmp_path, terminal_state,
):
    case = make_case(tmp_path)
    _, approval, adapter, _, recovery, checkpoints, request, pending, _, _ = case
    # Deliberately create a cross-store disagreement: D3 says terminal while
    # H004 still says PENDING. Reconciliation must not repair H002 from D3 alone.
    recovery.transition(
        pending.recovery_record_id,
        expected_version=2,
        new_state=terminal_state,
        reason_code="injected_terminal_approval_mismatch",
    )
    before = checkpoints.load(request.run_id)

    result = reconcile(case)

    after = checkpoints.load(request.run_id)
    assert result.classification is RestartRecoveryClass.CONFLICT
    assert result.reason_code == "terminal_approval_state_mismatch"
    assert result.checkpoint_repaired is False
    assert after == before
    assert approval.get(pending.approval_ref).status is ApprovalStatus.PENDING
    assert adapter.calls == []


@pytest.mark.parametrize(
    "terminal_state",
    [PreparedCallState.SUCCEEDED, PreparedCallState.FAILED],
)
def test_d3_execution_terminal_with_unconsumed_h004_approval_fails_closed(
    tmp_path, terminal_state,
):
    case = make_case(tmp_path)
    _, approval, adapter, _, recovery, checkpoints, request, pending, _, _ = case
    recovery.transition(
        pending.recovery_record_id, expected_version=2,
        new_state=PreparedCallState.APPROVED, reason_code="fixture_approved",
    )
    recovery.transition(
        pending.recovery_record_id, expected_version=3,
        new_state=PreparedCallState.EXECUTION_CLAIMED, reason_code="fixture_claimed",
    )
    recovery.transition(
        pending.recovery_record_id, expected_version=4,
        new_state=terminal_state, reason_code="injected_terminal_without_consumption",
    )
    before = checkpoints.load(request.run_id)

    result = reconcile(case)

    after = checkpoints.load(request.run_id)
    assert result.classification is RestartRecoveryClass.CONFLICT
    assert result.reason_code == "terminal_approval_state_mismatch"
    assert result.checkpoint_repaired is False
    assert after == before
    assert approval.get(pending.approval_ref).status is ApprovalStatus.PENDING
    assert adapter.calls == []


@pytest.mark.parametrize(
    "terminal_state",
    [PreparedCallState.SUCCEEDED, PreparedCallState.FAILED],
)
def test_d3_execution_terminal_with_approved_but_unconsumed_h004_fails_closed(
    tmp_path, terminal_state,
):
    case = make_case(tmp_path)
    _, approval, adapter, _, recovery, checkpoints, request, pending, _, _ = case
    approval.approve(pending.approval_ref, approver_ref="approver:1")
    recovery.transition(
        pending.recovery_record_id, expected_version=2,
        new_state=PreparedCallState.APPROVED, reason_code="fixture_approved",
    )
    recovery.transition(
        pending.recovery_record_id, expected_version=3,
        new_state=PreparedCallState.EXECUTION_CLAIMED, reason_code="fixture_claimed",
    )
    recovery.transition(
        pending.recovery_record_id, expected_version=4,
        new_state=terminal_state, reason_code="injected_terminal_before_h004_consume",
    )
    before = checkpoints.load(request.run_id)

    result = reconcile(case)

    after = checkpoints.load(request.run_id)
    assert result.classification is RestartRecoveryClass.CONFLICT
    assert result.reason_code == "terminal_approval_state_mismatch"
    assert result.checkpoint_repaired is False
    assert after == before
    assert approval.get(pending.approval_ref).status is ApprovalStatus.APPROVED
    assert adapter.calls == []


@pytest.mark.parametrize(
    "terminal_state",
    [PreparedCallState.SUCCEEDED, PreparedCallState.FAILED],
)
@pytest.mark.parametrize(
    "approval_state",
    [
        ApprovalStatus.REJECTED,
        ApprovalStatus.REVOKED,
        ApprovalStatus.EXPIRED,
    ],
)
def test_d3_execution_terminal_with_closed_unconsumed_h004_approval_fails_closed(
    tmp_path, terminal_state, approval_state,
):
    case = make_case(tmp_path)
    _, approval, adapter, _, recovery, checkpoints, request, pending, _, _ = case
    if approval_state is ApprovalStatus.REJECTED:
        approval.reject(pending.approval_ref, approver_ref="approver:1")
    elif approval_state is ApprovalStatus.REVOKED:
        approval.revoke(pending.approval_ref, actor_ref="approver:1")
    else:
        approval.approve(pending.approval_ref, approver_ref="approver:1")
        approval_record = approval.get(pending.approval_ref)
        approval.expire_if_due(pending.approval_ref, at=approval_record.expires_at)
    recovery.transition(
        pending.recovery_record_id, expected_version=2,
        new_state=PreparedCallState.APPROVED, reason_code="fixture_approved",
    )
    recovery.transition(
        pending.recovery_record_id, expected_version=3,
        new_state=PreparedCallState.EXECUTION_CLAIMED, reason_code="fixture_claimed",
    )
    recovery.transition(
        pending.recovery_record_id, expected_version=4,
        new_state=terminal_state, reason_code="injected_terminal_after_approval_closed",
    )
    before = checkpoints.load(request.run_id)

    result = reconcile(case)

    after = checkpoints.load(request.run_id)
    assert result.classification is RestartRecoveryClass.CONFLICT
    assert result.reason_code == "terminal_approval_state_mismatch"
    assert result.checkpoint_repaired is False
    assert after == before
    assert approval.get(pending.approval_ref).status is approval_state
    assert adapter.calls == []


def test_d3_approved_with_h004_pending_is_conflict(tmp_path):
    case = make_case(tmp_path)
    _, approval, adapter, _, recovery, _, request, pending, record, reconciler = case
    recovery.transition(
        pending.recovery_record_id, expected_version=2,
        new_state=PreparedCallState.APPROVED, reason_code="invalid_unsynced_approval",
    )

    result = reconcile(case)

    assert result.classification is RestartRecoveryClass.CONFLICT
    assert result.reason_code == "recovery_approved_but_h004_not_approved"
    assert result.approval_status is ApprovalStatus.PENDING
    assert adapter.calls == []



def test_interrupted_claim_without_h004_record_becomes_unknown(tmp_path):
    case = make_case(tmp_path)
    _, _, adapter, _, recovery, checkpoints, request, pending, record, _ = case
    recovery.transition(
        pending.recovery_record_id, expected_version=2,
        new_state=PreparedCallState.APPROVED, reason_code="approved_before_restart",
    )
    recovery.transition(
        pending.recovery_record_id, expected_version=3,
        new_state=PreparedCallState.EXECUTION_CLAIMED, reason_code="claim_before_restart",
    )
    missing_approval_service = ApprovalService(
        ActorAuthorizer(), store=SQLiteApprovalStore(tmp_path / "empty-approval.db"),
    )
    reconciler = RestartRecoveryReconciler(
        recovery_store=recovery, approval_service=missing_approval_service,
        checkpoint_store=checkpoints,
    )

    result = reconciler.reconcile(
        pending.recovery_record_id, request.tool_request,
        tool_spec_digest=record.tool_spec_digest, policy_version="policy:e2:v1",
    )

    assert result.classification is RestartRecoveryClass.UNKNOWN_RECONCILE
    assert recovery.get(pending.recovery_record_id).state is PreparedCallState.UNKNOWN
    assert adapter.calls == []



def test_reconciler_reads_checkpoint_after_store_reopen(tmp_path):
    case = make_case(tmp_path)
    _, approval, adapter, policy, recovery, _, request, pending, record, _ = case
    reopened_checkpoints = SQLiteCheckpointStore(str(tmp_path / "checkpoints.db"))
    restarted_reconciler = RestartRecoveryReconciler(
        recovery_store=recovery, approval_service=approval,
        checkpoint_store=reopened_checkpoints,
    )

    result = restarted_reconciler.reconcile(
        pending.recovery_record_id, request.tool_request,
        tool_spec_digest=record.tool_spec_digest, policy_version="policy:e2:v1",
    )

    assert result.classification is RestartRecoveryClass.WAITING
    assert result.checkpoint_state is RunState.AWAITING_APPROVAL
    assert adapter.calls == []
    assert policy.calls == 1


def _consume_approval_for_case(case):
    _, approval, _, _, _, _, _, pending, record, _ = case
    approval_record = approval.get(pending.approval_ref)
    if approval_record.status.value == "pending":
        approval_record = approval.approve(pending.approval_ref, approver_ref="approver:1")
    decision = PermissionDecision(
        decision_ref=record.decision_ref, effect=PermissionEffect.REQUIRE_APPROVAL,
        reason_code=record.decision_reason_code,
        request_digest=record.decision_request_digest, plan_id=record.plan_id,
        plan_version=record.plan_version, actor_ref=record.actor_ref,
        scope=record.scope, tool_name=record.tool_name, action=record.action,
        resource_ref=record.resource_ref,
    )
    assert approval.verify(pending.approval_ref, approval_record.permission_request, decision)


def _move_checkpoint_to_running(case):
    _, _, _, _, _, checkpoints, request, _, _, _ = case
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
    step = transition_step(
        step, StepState.READY, actor="test", reason="test_ready",
        expected_version=step.version,
    )
    step = transition_step(
        step, StepState.RUNNING, actor="test", reason="test_running",
        expected_version=step.version,
    )
    checkpoints.save(
        replace(
            checkpoint, run=now_run, steps=(step,),
            checkpoint_version=checkpoint.checkpoint_version + 1,
        ),
        expected_version=checkpoint.checkpoint_version,
    )


def test_terminal_failure_repairs_running_checkpoint_without_adapter(tmp_path):
    case = make_case(tmp_path)
    _, approval, adapter, _, recovery, _, request, pending, record, _ = case
    approval.approve(pending.approval_ref, approver_ref="approver:1")
    recovery.transition(
        pending.recovery_record_id, expected_version=2,
        new_state=PreparedCallState.APPROVED, reason_code="approved",
    )
    recovery.transition(
        pending.recovery_record_id, expected_version=3,
        new_state=PreparedCallState.EXECUTION_CLAIMED, reason_code="claimed",
    )
    _consume_approval_for_case(case)
    recovery.transition(
        pending.recovery_record_id, expected_version=4,
        new_state=PreparedCallState.FAILED, reason_code="adapter_failed",
    )
    _move_checkpoint_to_running(case)

    result = reconcile(case)

    assert result.classification is RestartRecoveryClass.FAILED
    assert result.checkpoint_repaired is True
    assert result.checkpoint_state is RunState.FAILED
    assert case[5].load(request.run_id).steps[0].state is StepState.FAILED
    assert adapter.calls == []


def test_expired_h004_approval_is_synchronized_and_checkpoint_expires(tmp_path):
    from aios_harness.approval import ApprovalExpired

    case = make_case(tmp_path)
    _, approval, adapter, _, recovery, checkpoints, request, pending, _, _ = case
    approval_record = approval.get(pending.approval_ref)
    with pytest.raises(ApprovalExpired):
        approval.approve(
            pending.approval_ref, approver_ref="approver:1",
            at=approval_record.expires_at,
        )

    result = reconcile(case)

    assert result.classification is RestartRecoveryClass.EXPIRED
    assert recovery.get(pending.recovery_record_id).state is PreparedCallState.EXPIRED
    assert result.checkpoint_state is RunState.EXPIRED
    assert checkpoints.load(request.run_id).steps[0].state is StepState.CANCELLED
    assert adapter.calls == []


def test_e2_approved_h004_expiry_is_persisted_before_restart_execution(tmp_path, monkeypatch):
    case = make_case(tmp_path)
    _, approval, adapter, _, recovery, checkpoints, request, pending, _, _ = case
    approval.approve(pending.approval_ref, approver_ref="approver:1")
    approved = approval.get(pending.approval_ref)
    original_expire_if_due = approval.expire_if_due

    def expire_at_boundary(approval_ref):
        return original_expire_if_due(approval_ref, at=approved.expires_at)

    monkeypatch.setattr(approval, "expire_if_due", expire_at_boundary)
    result = reconcile(case)

    assert result.classification is RestartRecoveryClass.EXPIRED
    assert result.approval_status is ApprovalStatus.EXPIRED
    assert approval.get(pending.approval_ref).status is ApprovalStatus.EXPIRED
    assert recovery.get(pending.recovery_record_id).state is PreparedCallState.EXPIRED
    assert result.checkpoint_state is RunState.EXPIRED
    assert checkpoints.load(request.run_id).steps[0].state is StepState.CANCELLED
    assert adapter.calls == []


def test_reconciled_record_is_never_reopened_or_executed(tmp_path):
    case = make_case(tmp_path)
    _, _, adapter, _, recovery, _, _, pending, _, _ = case
    recovery.transition(
        pending.recovery_record_id, expected_version=2,
        new_state=PreparedCallState.APPROVED, reason_code="approved",
    )
    recovery.transition(
        pending.recovery_record_id, expected_version=3,
        new_state=PreparedCallState.EXECUTION_CLAIMED, reason_code="claimed",
    )
    _consume_approval_for_case(case)
    recovery.transition(
        pending.recovery_record_id, expected_version=4,
        new_state=PreparedCallState.UNKNOWN, reason_code="interrupted",
    )
    unknown = recovery.get(pending.recovery_record_id)
    recovery.reconcile_unknown(
        pending.recovery_record_id, expected_version=unknown.version,
        attestation=_test_attestation(unknown),
    )

    result = reconcile(case)

    assert result.classification is RestartRecoveryClass.RECONCILED
    assert result.reason_code == "reconciled_record_is_terminal_checkpoint_outcome_not_persisted"
    assert recovery.get(pending.recovery_record_id).state is PreparedCallState.RECONCILED
    assert adapter.calls == []


def test_recovery_store_concurrent_cas_allows_only_one_transition(tmp_path):
    case = make_case(tmp_path)
    recovery_a = case[4]
    recovery_b = SQLitePreparedCallRecoveryStore(
        str(tmp_path / "recovery.db"),
        protector=HMACSHA256RecordProtector(b"e" * 32),
    )
    pending = case[7]
    record = recovery_a.get(pending.recovery_record_id)
    stores = (recovery_a, recovery_b)

    def abort(store):
        try:
            return store.transition(
                record.record_id, expected_version=record.version,
                new_state=PreparedCallState.ABORTED, reason_code="concurrent_abort",
            )
        except RecoveryVersionConflict:
            return "version_conflict"

    with ThreadPoolExecutor(max_workers=2) as pool:
        outcomes = list(pool.map(abort, stores))

    assert sum(outcome == "version_conflict" for outcome in outcomes) == 1
    assert sum(not isinstance(outcome, str) for outcome in outcomes) == 1
    final = recovery_a.get(record.record_id)
    assert final.state is PreparedCallState.ABORTED
    assert final.version == record.version + 1
    assert len(recovery_a.list_events(record.record_id)) == 3


def test_recovery_store_same_record_cas_race_across_processes_has_one_winner(tmp_path):
    case = make_case(tmp_path)
    recovery = case[4]
    original = recovery.get(case[7].recovery_record_id)
    record_id = "recovery:cross-process-same-record-race"
    raced = replace(
        original,
        record_id=record_id,
        state=PreparedCallState.PREPARED,
        version=1,
        reason_code="created",
        approval_ref=None,
    )
    recovery.create(raced)
    db_path = str(tmp_path / "recovery.db")
    recovery.close()

    context = multiprocessing.get_context("spawn")
    start_event = context.Event()
    result_queue = context.Queue()
    processes = [
        context.Process(
            target=_race_recovery_record_in_process,
            args=(db_path, record_id, start_event, result_queue),
        )
        for _ in range(2)
    ]
    for process in processes:
        process.start()
    start_event.set()

    results = [result_queue.get(timeout=15) for _ in processes]
    for process in processes:
        process.join(timeout=15)
        if process.is_alive():
            process.terminate()
            process.join(timeout=5)
            pytest.fail("cross-process same-record CAS worker did not exit")
        assert process.exitcode == 0

    assert sum(result[0] == "success" for result in results) == 1
    assert sum(result[0] == "version_conflict" for result in results) == 1
    winner = next(result for result in results if result[0] == "success")
    assert winner[1:] == (PreparedCallState.ABORTED.value, 2)

    reopened = SQLitePreparedCallRecoveryStore(
        db_path, protector=HMACSHA256RecordProtector(b"e" * 32),
    )
    try:
        durable = reopened.get(record_id)
        assert durable.state is PreparedCallState.ABORTED
        assert durable.version == 2
        events = reopened.list_events(record_id)
        assert len(events) == 2
        assert events[-1]["record_version"] == 2
        assert events[-1]["payload"]["to_state"] == PreparedCallState.ABORTED.value
    finally:
        reopened.close()


def test_recovery_store_different_records_transition_across_processes(tmp_path):
    case = make_case(tmp_path)
    recovery = case[4]
    template = recovery.get(case[7].recovery_record_id)
    record_ids = (
        "recovery:cross-process-independent-a",
        "recovery:cross-process-independent-b",
    )
    for record_id in record_ids:
        recovery.create(replace(
            template,
            record_id=record_id,
            state=PreparedCallState.PREPARED,
            version=1,
            reason_code="created",
            approval_ref=None,
        ))
    db_path = str(tmp_path / "recovery.db")
    recovery.close()

    context = multiprocessing.get_context("spawn")
    start_event = context.Event()
    result_queue = context.Queue()
    processes = [
        context.Process(
            target=_transition_recovery_record_in_process,
            args=(db_path, record_id, start_event, result_queue),
        )
        for record_id in record_ids
    ]
    for process in processes:
        process.start()
    start_event.set()

    results = [result_queue.get(timeout=15) for _ in processes]
    for process in processes:
        process.join(timeout=15)
        if process.is_alive():
            process.terminate()
            process.join(timeout=5)
            pytest.fail("cross-process recovery transition worker did not exit")
        assert process.exitcode == 0

    assert sorted((item[0], item[1], item[2], item[3]) for item in results) == sorted(
        ("ok", record_id, PreparedCallState.ABORTED.value, 2)
        for record_id in record_ids
    )

    reopened = SQLitePreparedCallRecoveryStore(
        db_path, protector=HMACSHA256RecordProtector(b"e" * 32),
    )
    try:
        for record_id in record_ids:
            assert reopened.get(record_id).state is PreparedCallState.ABORTED
            assert reopened.get(record_id).version == 2
            events = reopened.list_events(record_id)
            assert len(events) == 2
            assert events[-1]["payload"]["reason_code"] == "cross_process_independent_abort"
    finally:
        reopened.close()

def test_recovery_store_independent_records_transition_concurrently_without_cross_conflict(tmp_path):
    case = make_case(tmp_path)
    recovery_a = case[4]
    recovery_b = SQLitePreparedCallRecoveryStore(
        str(tmp_path / "recovery.db"),
        protector=HMACSHA256RecordProtector(b"e" * 32),
    )
    original = recovery_a.get(case[7].recovery_record_id)
    # Keep the immutable request-binding fields unchanged; only the
    # storage identity differs, so the persisted digest remains verifiable.
    independent = replace(
        original,
        record_id="recovery:independent",
        state=PreparedCallState.PREPARED,
        version=1,
        reason_code="created",
        approval_ref=None,
    )
    recovery_a.create(independent)
    barrier = Barrier(2)

    def abort(store, record_id, expected_version):
        barrier.wait(timeout=5)
        return store.transition(
            record_id, expected_version=expected_version,
            new_state=PreparedCallState.ABORTED,
            reason_code="independent_concurrent_abort",
        )

    with ThreadPoolExecutor(max_workers=2) as pool:
        first = pool.submit(abort, recovery_a, original.record_id, original.version)
        second = pool.submit(abort, recovery_b, independent.record_id, independent.version)
        outcomes = (first.result(timeout=10), second.result(timeout=10))

    assert all(item.state is PreparedCallState.ABORTED for item in outcomes)
    assert recovery_a.get(original.record_id).version == original.version + 1
    assert recovery_b.get(independent.record_id).version == independent.version + 1
    assert len(recovery_a.list_events(original.record_id)) == original.version + 1
    assert len(recovery_b.list_events(independent.record_id)) == independent.version + 1
    recovery_b.close()


def test_checkpoint_store_failure_does_not_replay_and_can_be_reconciled(tmp_path):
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
    _consume_approval_for_case(case)
    recovery.transition(
        pending.recovery_record_id, expected_version=4,
        new_state=PreparedCallState.SUCCEEDED, reason_code="adapter_succeeded",
    )
    _move_checkpoint_to_running(case)

    class FailOnceCheckpointStore:
        def __init__(self, delegate):
            self.delegate = delegate
            self.fail = True

        def load(self, run_id):
            return self.delegate.load(run_id)

        def save(self, checkpoint, *, expected_version):
            if self.fail:
                self.fail = False
                raise RuntimeError("injected checkpoint store failure")
            return self.delegate.save(checkpoint, expected_version=expected_version)

    failing_store = FailOnceCheckpointStore(checkpoints)
    failing_reconciler = RestartRecoveryReconciler(
        recovery_store=recovery, approval_service=approval,
        checkpoint_store=failing_store,
    )
    with pytest.raises(RuntimeError, match="injected checkpoint store failure"):
        failing_reconciler.reconcile(
            pending.recovery_record_id, request.tool_request,
            tool_spec_digest=record.tool_spec_digest, policy_version="policy:e2:v1",
        )

    assert recovery.get(pending.recovery_record_id).state is PreparedCallState.SUCCEEDED
    assert checkpoints.load(request.run_id).run.state is RunState.RUNNING
    assert adapter.calls == []

    repaired = reconcile(case)
    assert repaired.classification is RestartRecoveryClass.SUCCEEDED
    assert repaired.checkpoint_repaired is True
    assert checkpoints.load(request.run_id).run.state is RunState.SUCCEEDED
    assert adapter.calls == []


def test_missing_checkpoint_fails_closed_without_recovery_or_tool_execution(tmp_path):
    case = make_case(tmp_path)
    _, approval, adapter, policy, recovery, _, request, pending, record, _ = case

    class MissingCheckpointStore:
        def load(self, run_id):
            return None

        def save(self, checkpoint, *, expected_version):
            raise AssertionError("E2 must not create a missing checkpoint")

    reconciler = RestartRecoveryReconciler(
        recovery_store=recovery, approval_service=approval,
        checkpoint_store=MissingCheckpointStore(),
    )
    before = recovery.get(pending.recovery_record_id)
    result = reconciler.reconcile(
        pending.recovery_record_id, request.tool_request,
        tool_spec_digest=record.tool_spec_digest, policy_version="policy:e2:v1",
    )

    assert result.classification is RestartRecoveryClass.CONFLICT
    assert result.reason_code == "checkpoint_missing_no_plan_reconstruction"
    assert result.checkpoint_state is None
    assert recovery.get(pending.recovery_record_id) == before
    assert adapter.calls == []
    assert policy.calls == 1




def test_e3_approved_restart_restores_fresh_handle_and_executes_once(tmp_path):
    case = make_case(tmp_path)
    runtime, approval, adapter, policy, recovery, checkpoints, request, pending, record, _ = case
    approval.approve(pending.approval_ref, approver_ref="approver:1")

    result = runtime.resume_approved(
        request, recovery_record_id=pending.recovery_record_id,
        tool_spec_digest=record.tool_spec_digest, policy_version="policy:e2:v1",
        authorize_restart=lambda submitted: submitted is request,
    )

    assert result.completed is True
    assert result.gateway_result.result.outcome is ToolOutcome.SUCCEEDED
    assert recovery.get(pending.recovery_record_id).state is PreparedCallState.SUCCEEDED
    assert approval.get(pending.approval_ref).status is ApprovalStatus.CONSUMED
    assert len(adapter.calls) == 1
    assert policy.calls == 1
    assert checkpoints.load(request.run_id).run.state is RunState.SUCCEEDED
    assert checkpoints.load(request.run_id).steps[0].state is StepState.SUCCEEDED

    with pytest.raises(Exception):
        runtime.resume_approved(
            request, recovery_record_id=pending.recovery_record_id,
            tool_spec_digest=record.tool_spec_digest, policy_version="policy:e2:v1",
            authorize_restart=lambda submitted: True,
        )
    assert len(adapter.calls) == 1


def test_e3_current_host_policy_denial_does_not_claim_or_execute(tmp_path):
    case = make_case(tmp_path)
    runtime, approval, adapter, policy, recovery, _, request, pending, record, _ = case
    approval.approve(pending.approval_ref, approver_ref="approver:1")

    with pytest.raises(Exception):
        runtime.resume_approved(
            request, recovery_record_id=pending.recovery_record_id,
            tool_spec_digest=record.tool_spec_digest, policy_version="policy:e2:v1",
            authorize_restart=lambda submitted: False,
        )

    assert recovery.get(pending.recovery_record_id).state is PreparedCallState.AWAITING_APPROVAL
    assert approval.get(pending.approval_ref).status is ApprovalStatus.APPROVED
    assert adapter.calls == []
    assert policy.calls == 1


def test_e3_pending_approval_never_restores_or_executes(tmp_path):
    case = make_case(tmp_path)
    runtime, approval, adapter, policy, recovery, _, request, pending, record, _ = case

    with pytest.raises(Exception):
        runtime.resume_approved(
            request, recovery_record_id=pending.recovery_record_id,
            tool_spec_digest=record.tool_spec_digest, policy_version="policy:e2:v1",
            authorize_restart=lambda submitted: True,
        )

    assert recovery.get(pending.recovery_record_id).state is PreparedCallState.AWAITING_APPROVAL
    assert approval.get(pending.approval_ref).status is ApprovalStatus.PENDING
    assert adapter.calls == []
    assert policy.calls == 1



def test_e3_two_restart_workers_race_and_only_one_invokes_adapter(tmp_path):
    case = make_case(tmp_path)
    runtime, approval, adapter, policy, recovery, checkpoints, request, pending, record, _ = case
    approval.approve(pending.approval_ref, approver_ref="approver:1")
    gate = Barrier(2)

    def authorize(_submitted):
        gate.wait(timeout=5)
        return True

    def resume():
        try:
            return runtime.resume_approved(
                request, recovery_record_id=pending.recovery_record_id,
                tool_spec_digest=record.tool_spec_digest, policy_version="policy:e2:v1",
                authorize_restart=authorize,
            )
        except Exception as exc:
            return exc

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda _: resume(), range(2)))

    successful = [item for item in results if not isinstance(item, Exception)]
    assert len(successful) == 1
    assert successful[0].completed is True
    assert len(adapter.calls) == 1
    assert recovery.get(pending.recovery_record_id).state is PreparedCallState.SUCCEEDED
    assert approval.get(pending.approval_ref).status is ApprovalStatus.CONSUMED
    assert policy.calls == 1



def test_e3_restart_rejects_checkpoint_step_outside_approval_wait_states(tmp_path):
    case = make_case(tmp_path)
    runtime, approval, adapter, _, recovery, checkpoints, request, pending, record, _ = case
    approval.approve(pending.approval_ref, approver_ref="approver:1")
    checkpoint = checkpoints.load(request.run_id)
    invalid_step = replace(checkpoint.steps[0], state=StepState.SUCCEEDED)
    checkpoints.save(
        replace(
            checkpoint, steps=(invalid_step,),
            checkpoint_version=checkpoint.checkpoint_version + 1,
        ),
        expected_version=checkpoint.checkpoint_version,
    )

    with pytest.raises(ToolRuntimePolicyError, match="step is not in an approval-waiting or ready state"):
        runtime.resume_approved(
            request, recovery_record_id=pending.recovery_record_id,
            tool_spec_digest=record.tool_spec_digest, policy_version="policy:e2:v1",
            authorize_restart=lambda submitted: True,
        )

    assert recovery.get(pending.recovery_record_id).state is PreparedCallState.UNKNOWN
    assert approval.get(pending.approval_ref).status is ApprovalStatus.APPROVED
    assert adapter.calls == []



def test_e3_restart_rejects_checkpoint_step_bound_to_another_run(tmp_path):
    case = make_case(tmp_path)
    runtime, approval, adapter, _, recovery, checkpoints, request, pending, record, _ = case
    approval.approve(pending.approval_ref, approver_ref="approver:1")
    checkpoint = checkpoints.load(request.run_id)
    wrong_run_step = replace(checkpoint.steps[0], run_id="run:other")
    checkpoints.save(
        replace(
            checkpoint, steps=(wrong_run_step,),
            checkpoint_version=checkpoint.checkpoint_version + 1,
        ),
        expected_version=checkpoint.checkpoint_version,
    )

    with pytest.raises(RestartBindingError, match="H002 checkpoint identity does not match the recovery record"):
        runtime.resume_approved(
            request, recovery_record_id=pending.recovery_record_id,
            tool_spec_digest=record.tool_spec_digest, policy_version="policy:e2:v1",
            authorize_restart=lambda submitted: True,
        )

    # E2 detects the run-binding mismatch before E3 restores or claims a handle.
    assert recovery.get(pending.recovery_record_id).state is PreparedCallState.AWAITING_APPROVAL
    assert approval.get(pending.approval_ref).status is ApprovalStatus.APPROVED
    assert adapter.calls == []


def _make_independent_runtime(tmp_path, adapter):
    """Build a second runtime with independent SQLite connections and H003 registry."""
    recovery = SQLitePreparedCallRecoveryStore(
        str(tmp_path / "recovery.db"),
        protector=HMACSHA256RecordProtector(b"e" * 32),
    )
    approval = ApprovalService(
        ActorAuthorizer(), store=SQLiteApprovalStore(tmp_path / "approval.db"),
    )
    registry = ToolRegistry()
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
    checkpoints = SQLiteCheckpointStore(str(tmp_path / "checkpoints.db"))
    runtime = ApprovalGatedToolRuntime(
        tool_gateway=gateway, approval_service=approval,
        checkpoint_store=checkpoints, recovery_coordinator=coordinator,
        recovery_policy_version="policy:e2:v1",
    )
    return runtime, approval, recovery, checkpoints, policy


def test_e4_two_independent_runtime_instances_race_claim_once(tmp_path):
    case = make_case(tmp_path)
    runtime_a, approval_a, adapter_a, _, recovery_a, checkpoints_a, request, pending, record, _ = case
    adapter_b = Adapter()
    runtime_b, approval_b, recovery_b, checkpoints_b, _ = _make_independent_runtime(
        tmp_path, adapter_b,
    )
    assert runtime_a is not runtime_b
    assert approval_a is not approval_b
    assert recovery_a is not recovery_b
    assert checkpoints_a is not checkpoints_b

    restored_refs = []
    discarded_refs = []
    for runtime in (runtime_a, runtime_b):
        original_restore = runtime.tool_gateway.restore_prepared
        original_discard = runtime.tool_gateway.discard_prepared

        def capture_restore(*args, _original=original_restore, **kwargs):
            prepared = _original(*args, **kwargs)
            restored_refs.append(prepared.prepared_call_ref)
            return prepared

        def capture_discard(prepared_ref, _original=original_discard):
            result = _original(prepared_ref)
            discarded_refs.append((prepared_ref, result))
            return result

        runtime.tool_gateway.restore_prepared = capture_restore
        runtime.tool_gateway.discard_prepared = capture_discard

    approval_a.approve(pending.approval_ref, approver_ref="approver:1")
    gate = Barrier(2)

    def authorize(_submitted):
        gate.wait(timeout=10)
        return True

    def resume(runtime):
        try:
            return runtime.resume_approved(
                request, recovery_record_id=pending.recovery_record_id,
                tool_spec_digest=record.tool_spec_digest,
                policy_version="policy:e2:v1",
                authorize_restart=authorize,
            )
        except Exception as exc:
            return exc

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(resume, (runtime_a, runtime_b)))

    successful = [item for item in results if not isinstance(item, Exception)]
    failures = [item for item in results if isinstance(item, Exception)]
    assert len(successful) == 1, f"expected one successful resume; results={results!r}"
    assert len(failures) == 1, f"expected one losing resume; results={results!r}"
    assert successful[0].completed is True
    # Depending on scheduling, the losing runtime may observe the durable
    # EXECUTION_CLAIMED state before restoring H003, or it may restore first
    # and then lose the D3 compare-and-swap claim. Only the latter owns a
    # restored capability that must be discarded.
    assert len(restored_refs) in {1, 2}
    assert len(discarded_refs) == len(restored_refs) - 1
    assert all(ref in restored_refs and discarded is True for ref, discarded in discarded_refs)
    assert len(adapter_a.calls) + len(adapter_b.calls) == 1
    assert recovery_a.get(pending.recovery_record_id).state is PreparedCallState.SUCCEEDED
    assert approval_b.get(pending.approval_ref).status is ApprovalStatus.CONSUMED
    assert checkpoints_b.load(request.run_id).run.state is RunState.SUCCEEDED


def test_e4_spawned_processes_race_d3_claim_at_most_once(tmp_path):
    case = make_case(tmp_path)
    runtime, approval, _, _, recovery, checkpoints, request, pending, record, _ = case
    approval.approve(pending.approval_ref, approver_ref="approver:1")

    # Ensure both child processes open independent SQLite connections after
    # the parent releases its handles.
    recovery.close()
    checkpoints.close()
    approval._store.close()

    context = multiprocessing.get_context("spawn")
    barrier = context.Barrier(2)
    result_queue = context.Queue()
    marker_path = str(tmp_path / "cross-process-adapter-invocations.log")
    workers = [
        context.Process(
            target=_e4_concurrent_resume_worker,
            args=(
                str(tmp_path), request, pending.recovery_record_id,
                record.tool_spec_digest, barrier, result_queue, marker_path,
            ),
        )
        for _ in range(2)
    ]
    for worker in workers:
        worker.start()
    results = [result_queue.get(timeout=45) for _ in workers]
    for worker in workers:
        worker.join(15)
    assert all(worker.exitcode == 0 for worker in workers), [
        worker.exitcode for worker in workers
    ]

    successes = [item for item in results if item[0] == "success"]
    failures = [item for item in results if item[0] == "error"]
    assert len(successes) == 1, results
    assert successes[0] == ("success", True)
    assert len(failures) == 1, results
    assert failures[0][1] in {"ToolRuntimePolicyError", "RecoveryVersionConflict"}
    assert Path(marker_path).read_text(encoding="utf-8").splitlines() == ["invoked"]

    reopened_recovery, reopened_approval, reopened_checkpoints = _reopen_e4_stores(tmp_path)
    assert reopened_recovery.get(pending.recovery_record_id).state is PreparedCallState.SUCCEEDED
    assert reopened_approval.get(pending.approval_ref).status is ApprovalStatus.CONSUMED
    final_checkpoint = reopened_checkpoints.load(request.run_id)
    assert final_checkpoint.run.state is RunState.SUCCEEDED
    assert final_checkpoint.steps[0].state is StepState.SUCCEEDED
    reopened_recovery.close()
    reopened_approval._store.close()
    reopened_checkpoints.close()


def test_e4_d3_claim_write_failure_discards_restored_h003_without_invoking_adapter(tmp_path, monkeypatch):
    case = make_case(tmp_path)
    runtime, approval, adapter, _, recovery, checkpoints, request, pending, record, _ = case
    approval.approve(pending.approval_ref, approver_ref="approver:1")
    original_transition = recovery.transition
    original_restore = runtime.tool_gateway.restore_prepared
    original_discard = runtime.tool_gateway.discard_prepared
    restored_refs = []
    discarded = []

    def capture_restore(*args, **kwargs):
        prepared = original_restore(*args, **kwargs)
        restored_refs.append(prepared.prepared_call_ref)
        return prepared

    def capture_discard(prepared_ref):
        result = original_discard(prepared_ref)
        discarded.append((prepared_ref, result))
        return result

    def fail_claim(record_id, *, expected_version, new_state, reason_code,
                   approval_ref=None, adapter_idempotency_ref=None):
        if new_state is PreparedCallState.EXECUTION_CLAIMED:
            raise RuntimeError("injected D3 execution claim write failure")
        return original_transition(
            record_id, expected_version=expected_version,
            new_state=new_state, reason_code=reason_code,
            approval_ref=approval_ref,
            adapter_idempotency_ref=adapter_idempotency_ref,
        )

    monkeypatch.setattr(runtime.tool_gateway, "restore_prepared", capture_restore)
    monkeypatch.setattr(runtime.tool_gateway, "discard_prepared", capture_discard)
    monkeypatch.setattr(recovery, "transition", fail_claim)

    with pytest.raises(RuntimeError, match="D3 execution claim write failure"):
        runtime.resume_approved(
            request, recovery_record_id=pending.recovery_record_id,
            tool_spec_digest=record.tool_spec_digest, policy_version="policy:e2:v1",
            authorize_restart=lambda submitted: True,
        )

    assert len(restored_refs) == 1
    assert discarded == [(restored_refs[0], True)]
    assert recovery.get(pending.recovery_record_id).state is PreparedCallState.APPROVED
    assert approval.get(pending.approval_ref).status is ApprovalStatus.APPROVED
    assert checkpoints.load(request.run_id).run.state is RunState.AWAITING_APPROVAL
    assert adapter.calls == []


def test_e4_running_checkpoint_persist_failure_after_claim_never_invokes_adapter(tmp_path):
    case = make_case(tmp_path)
    runtime, approval, adapter, _, recovery, checkpoints, request, pending, record, _ = case
    approval.approve(pending.approval_ref, approver_ref="approver:1")

    class FailRunningCheckpointStore:
        def load(self, run_id):
            return checkpoints.load(run_id)

        def save(self, checkpoint, *, expected_version):
            if checkpoint.run.state is RunState.RUNNING:
                raise RuntimeError("injected RUNNING checkpoint persistence failure")
            return checkpoints.save(checkpoint, expected_version=expected_version)

    runtime.checkpoint_store = FailRunningCheckpointStore()
    with pytest.raises(RuntimeError, match="RUNNING checkpoint persistence failure"):
        runtime.resume_approved(
            request, recovery_record_id=pending.recovery_record_id,
            tool_spec_digest=record.tool_spec_digest, policy_version="policy:e2:v1",
            authorize_restart=lambda submitted: True,
        )

    assert recovery.get(pending.recovery_record_id).state is PreparedCallState.UNKNOWN
    assert adapter.calls == []
    assert checkpoints.load(request.run_id).run.state is RunState.AWAITING_APPROVAL


def test_e4_terminal_recovery_persistence_failure_after_adapter_is_not_replayed(tmp_path, monkeypatch):
    case = make_case(tmp_path)
    runtime, approval, adapter, _, recovery, _, request, pending, record, _ = case
    approval.approve(pending.approval_ref, approver_ref="approver:1")
    original_transition = recovery.transition

    def fail_success_persistence(record_id, *, expected_version, new_state, reason_code):
        if new_state is PreparedCallState.SUCCEEDED:
            raise RuntimeError("injected D3 terminal persistence failure")
        return original_transition(
            record_id, expected_version=expected_version,
            new_state=new_state, reason_code=reason_code,
        )

    monkeypatch.setattr(recovery, "transition", fail_success_persistence)
    with pytest.raises(RuntimeError, match="D3 terminal persistence failure"):
        runtime.resume_approved(
            request, recovery_record_id=pending.recovery_record_id,
            tool_spec_digest=record.tool_spec_digest, policy_version="policy:e2:v1",
            authorize_restart=lambda submitted: True,
        )

    assert len(adapter.calls) == 1
    assert recovery.get(pending.recovery_record_id).state is PreparedCallState.EXECUTION_CLAIMED
    assert approval.get(pending.approval_ref).status is ApprovalStatus.CONSUMED

    with pytest.raises(ToolRuntimePolicyError, match="not an eligible unclaimed restart candidate"):
        runtime.resume_approved(
            request, recovery_record_id=pending.recovery_record_id,
            tool_spec_digest=record.tool_spec_digest, policy_version="policy:e2:v1",
            authorize_restart=lambda submitted: True,
        )
    assert len(adapter.calls) == 1


class _ProcessMarkerAdapter:
    def __init__(self, marker_path):
        self.marker_path = marker_path

    def invoke(self, call, *, timeout_seconds):
        with open(self.marker_path, "a", encoding="utf-8") as marker:
            marker.write("invoked\n")
            marker.flush()
            os.fsync(marker.fileno())
        return AdapterResult(ToolOutcome.SUCCEEDED, normalized_output_ref="result:process-crash")


def _e4_crash_worker(
    database_dir, request, recovery_record_id, tool_spec_digest,
    mode, ready_event, release_event, marker_path,
):
    """Spawn-safe worker that pauses at a durable crash boundary."""
    runtime, _, _, checkpoints, _ = _make_independent_runtime(
        Path(database_dir), _ProcessMarkerAdapter(marker_path),
    )
    if mode == "after_claim_before_adapter":
        class BlockingCheckpointStore:
            def load(self, run_id):
                return checkpoints.load(run_id)

            def save(self, checkpoint, *, expected_version):
                if checkpoint.run.state is RunState.RUNNING:
                    ready_event.set()
                    if not release_event.wait(30):
                        raise RuntimeError("parent did not release crash barrier")
                return checkpoints.save(checkpoint, expected_version=expected_version)

        runtime.checkpoint_store = BlockingCheckpointStore()
    elif mode == "after_adapter_before_terminal":
        recovery = runtime.recovery_coordinator.recovery_store
        original_transition = recovery.transition

        def block_terminal_transition(
            record_id, *, expected_version, new_state, reason_code,
            approval_ref=None, adapter_idempotency_ref=None,
        ):
            if new_state is PreparedCallState.SUCCEEDED:
                ready_event.set()
                if not release_event.wait(30):
                    raise RuntimeError("parent did not release crash barrier")
            return original_transition(
                record_id, expected_version=expected_version,
                new_state=new_state, reason_code=reason_code,
                approval_ref=approval_ref,
                adapter_idempotency_ref=adapter_idempotency_ref,
            )

        recovery.transition = block_terminal_transition

    elif mode == "after_terminal_commit_before_checkpoint":
        class CrashAfterTerminalCommitCheckpointStore:
            def load(self, run_id):
                return checkpoints.load(run_id)

            def save(self, checkpoint, *, expected_version):
                if checkpoint.run.state is RunState.SUCCEEDED:
                    # D3 terminal success is durable; notify the parent so it
                    # can join this process and assert the intended exit code.
                    ready_event.set()
                    os._exit(74)
                return checkpoints.save(checkpoint, expected_version=expected_version)

        runtime.checkpoint_store = CrashAfterTerminalCommitCheckpointStore()
    else:
        raise ValueError("unknown process crash mode")

    runtime.resume_approved(
        request, recovery_record_id=recovery_record_id,
        tool_spec_digest=tool_spec_digest, policy_version="policy:e2:v1",
        authorize_restart=lambda submitted: True,
    )


def _run_e4_process_crash(tmp_path, case, mode):
    runtime, approval, _, _, recovery, checkpoints, request, pending, record, _ = case
    approval.approve(pending.approval_ref, approver_ref="approver:1")
    # Close every parent-side SQLite connection before the spawned process opens
    # its own connections. The worker receives only serializable request data.
    recovery.close()
    checkpoints.close()
    approval._store.close()

    marker_path = str(tmp_path / "adapter-invocations.log")
    context = multiprocessing.get_context("spawn")
    ready = context.Event()
    release = context.Event()
    process = context.Process(
        target=_e4_crash_worker,
        args=(
            str(tmp_path), request, pending.recovery_record_id,
            record.tool_spec_digest, mode, ready, release, marker_path,
        ),
    )
    process.start()
    try:
        assert ready.wait(30), "worker did not reach the requested crash boundary"
        if mode == "after_terminal_commit_before_checkpoint":
            process.join(30)
            assert process.exitcode == 74
        else:
            if process.is_alive():
                process.terminate()
            process.join(10)
            assert process.exitcode is not None
            assert process.exitcode != 0
    finally:
        if process.is_alive():
            process.terminate()
            process.join(5)
    return marker_path, request, pending, record


def _reopen_e4_stores(tmp_path):
    recovery = SQLitePreparedCallRecoveryStore(
        str(tmp_path / "recovery.db"),
        protector=HMACSHA256RecordProtector(b"e" * 32),
    )
    approval = ApprovalService(
        ActorAuthorizer(), store=SQLiteApprovalStore(tmp_path / "approval.db"),
    )
    checkpoints = SQLiteCheckpointStore(str(tmp_path / "checkpoints.db"))
    return recovery, approval, checkpoints

def _reconcile_claimed_record_in_process(
    database_dir, record_id, request, tool_spec_digest, policy_version,
    barrier, result_queue,
):
    recovery, approval, checkpoints = _reopen_e4_stores(Path(database_dir))

    class BarrierRecoveryStore:
        def __init__(self, delegate):
            self.delegate = delegate
            self.first_read = True

        def get(self, requested_id):
            record_value = self.delegate.get(requested_id)
            if self.first_read:
                self.first_read = False
                barrier.wait(timeout=30)
            return record_value

        def transition(self, *args, **kwargs):
            return self.delegate.transition(*args, **kwargs)

    try:
        reconciler = RestartRecoveryReconciler(
            recovery_store=BarrierRecoveryStore(recovery),
            approval_service=approval,
            checkpoint_store=checkpoints,
        )
        result = reconciler.reconcile(
            record_id, request,
            tool_spec_digest=tool_spec_digest,
            policy_version=policy_version,
        )
        result_queue.put((
            "success", result.classification.value, result.recovery_state.value,
            result.checkpoint_state.value, result.checkpoint_repaired,
        ))
    except Exception as exc:
        result_queue.put(("error", type(exc).__name__, str(exc)))
        raise
    finally:
        recovery.close()
        approval._store.close()
        checkpoints.close()



def _reconcile_terminal_record_in_process(
    database_dir, record_id, request, tool_spec_digest, policy_version,
    barrier, result_queue,
):
    recovery, approval, checkpoints = _reopen_e4_stores(Path(database_dir))

    class BarrierRecoveryStore:
        def __init__(self, delegate):
            self.delegate = delegate
            self.first_read = True

        def get(self, requested_id):
            record_value = self.delegate.get(requested_id)
            if self.first_read:
                self.first_read = False
                barrier.wait(timeout=30)
            return record_value

        def transition(self, *args, **kwargs):
            return self.delegate.transition(*args, **kwargs)

    try:
        reconciler = RestartRecoveryReconciler(
            recovery_store=BarrierRecoveryStore(recovery),
            approval_service=approval,
            checkpoint_store=checkpoints,
        )
        result = reconciler.reconcile(
            record_id, request,
            tool_spec_digest=tool_spec_digest,
            policy_version=policy_version,
        )
        result_queue.put((
            "success", result.classification.value, result.recovery_state.value,
            result.checkpoint_state.value, result.checkpoint_repaired,
        ))
    except Exception as exc:
        result_queue.put(("error", type(exc).__name__, str(exc)))
        raise
    finally:
        recovery.close()
        approval._store.close()
        checkpoints.close()


def _e4_concurrent_resume_worker(database_dir, request, recovery_record_id,
                                  tool_spec_digest, barrier, result_queue, marker_path):
    """Run restart continuation in an independent process and SQLite connections."""
    runtime, approval, recovery, checkpoints, _ = _make_independent_runtime(
        Path(database_dir), _ProcessMarkerAdapter(marker_path),
    )

    def authorize(_submitted):
        barrier.wait(timeout=30)
        return True

    try:
        result = runtime.resume_approved(
            request, recovery_record_id=recovery_record_id,
            tool_spec_digest=tool_spec_digest, policy_version="policy:e2:v1",
            authorize_restart=authorize,
        )
        result_queue.put(("success", result.completed))
    except Exception as exc:
        result_queue.put(("error", type(exc).__name__, str(exc)))
    finally:
        recovery.close()
        approval._store.close()
        checkpoints.close()


def test_e4_spawned_process_killed_after_claim_before_adapter_is_not_replayed(tmp_path):
    case = make_case(tmp_path)
    marker_path, request, pending, record = _run_e4_process_crash(
        tmp_path, case, "after_claim_before_adapter",
    )
    assert not Path(marker_path).exists()

    recovery, approval, checkpoints = _reopen_e4_stores(tmp_path)
    reconciler = RestartRecoveryReconciler(
        recovery_store=recovery, approval_service=approval,
        checkpoint_store=checkpoints,
    )
    result = reconciler.reconcile(
        pending.recovery_record_id, request.tool_request,
        tool_spec_digest=record.tool_spec_digest, policy_version="policy:e2:v1",
    )
    assert result.classification is RestartRecoveryClass.UNKNOWN_RECONCILE
    assert result.recovery_state is PreparedCallState.UNKNOWN
    assert result.approval_status is ApprovalStatus.APPROVED
    assert checkpoints.load(request.run_id).run.state is RunState.AWAITING_APPROVAL

    replay_adapter = _ProcessMarkerAdapter(marker_path)
    replay_runtime, _, _, replay_checkpoints, _ = _make_independent_runtime(tmp_path, replay_adapter)
    with pytest.raises(ToolRuntimePolicyError, match="not an eligible unclaimed restart candidate"):
        replay_runtime.resume_approved(
            request, recovery_record_id=pending.recovery_record_id,
            tool_spec_digest=record.tool_spec_digest, policy_version="policy:e2:v1",
            authorize_restart=lambda submitted: True,
        )
    assert not Path(marker_path).exists()

    recovery.close()
    approval._store.close()
    checkpoints.close()
    replay_runtime.recovery_coordinator.recovery_store.close()
    replay_runtime.approval_service._store.close()
    replay_checkpoints.close()


def test_e4_spawned_process_killed_after_adapter_return_before_terminal_is_not_replayed(tmp_path):
    case = make_case(tmp_path)
    marker_path, request, pending, record = _run_e4_process_crash(
        tmp_path, case, "after_adapter_before_terminal",
    )
    assert Path(marker_path).read_text(encoding="utf-8").splitlines() == ["invoked"]

    recovery, approval, checkpoints = _reopen_e4_stores(tmp_path)
    reconciler = RestartRecoveryReconciler(
        recovery_store=recovery, approval_service=approval,
        checkpoint_store=checkpoints,
    )
    result = reconciler.reconcile(
        pending.recovery_record_id, request.tool_request,
        tool_spec_digest=record.tool_spec_digest, policy_version="policy:e2:v1",
    )
    assert result.classification is RestartRecoveryClass.UNKNOWN_RECONCILE
    assert result.recovery_state is PreparedCallState.UNKNOWN
    assert result.approval_status is ApprovalStatus.CONSUMED
    assert result.checkpoint_state is RunState.FAILED
    assert checkpoints.load(request.run_id).steps[0].state is StepState.UNKNOWN

    replay_adapter = _ProcessMarkerAdapter(marker_path)
    replay_runtime, _, _, replay_checkpoints, _ = _make_independent_runtime(tmp_path, replay_adapter)
    with pytest.raises(ToolRuntimePolicyError, match="not an eligible unclaimed restart candidate"):
        replay_runtime.resume_approved(
            request, recovery_record_id=pending.recovery_record_id,
            tool_spec_digest=record.tool_spec_digest, policy_version="policy:e2:v1",
            authorize_restart=lambda submitted: True,
        )
    assert Path(marker_path).read_text(encoding="utf-8").splitlines() == ["invoked"]

    recovery.close()
    approval._store.close()
    checkpoints.close()
    replay_runtime.recovery_coordinator.recovery_store.close()
    replay_checkpoints.close()


def test_e4_h004_revoked_after_restore_before_d3_claim_discards_h003(tmp_path, monkeypatch):
    case = make_case(tmp_path)
    runtime, approval, adapter, _, recovery, checkpoints, request, pending, record, _ = case
    approval.approve(pending.approval_ref, approver_ref="approver:1")
    prepared_before = set(runtime.tool_gateway._prepared)
    original_restore = runtime.recovery_coordinator.restore
    restored_refs = []

    def restore_then_revoke(*args, **kwargs):
        restored = original_restore(*args, **kwargs)
        restored_refs.append(restored.prepared.prepared_call_ref)
        approval.revoke(pending.approval_ref, actor_ref="approver:1")
        return restored

    monkeypatch.setattr(runtime.recovery_coordinator, "restore", restore_then_revoke)
    with pytest.raises(ToolRuntimePolicyError, match="H004 approval changed before restart execution"):
        runtime.resume_approved(
            request, recovery_record_id=pending.recovery_record_id,
            tool_spec_digest=record.tool_spec_digest, policy_version="policy:e2:v1",
            authorize_restart=lambda submitted: True,
        )

    assert len(restored_refs) == 1
    assert recovery.get(pending.recovery_record_id).state is PreparedCallState.APPROVED
    assert approval.get(pending.approval_ref).status is ApprovalStatus.REVOKED
    assert set(runtime.tool_gateway._prepared) == prepared_before
    assert adapter.calls == []
    checkpoint = checkpoints.load(request.run_id)
    assert checkpoint.run.state is RunState.AWAITING_APPROVAL
    assert checkpoint.steps[0].state is StepState.AWAITING_APPROVAL


def test_e4_h004_expired_during_restore_discards_h003_before_d3_claim(tmp_path, monkeypatch):
    case = make_case(tmp_path)
    runtime, approval, adapter, _, recovery, checkpoints, request, pending, record, _ = case
    approval.approve(pending.approval_ref, approver_ref="approver:1")
    approved = approval.get(pending.approval_ref)
    original_expire_if_due = approval.expire_if_due
    calls = 0

    def expire_after_restore(approval_ref, *, at=None):
        nonlocal calls
        calls += 1
        if calls == 1:
            return original_expire_if_due(approval_ref, at=approved.approved_at)
        return original_expire_if_due(approval_ref, at=approved.expires_at)

    monkeypatch.setattr(approval, "expire_if_due", expire_after_restore)
    prepared_before = set(runtime.tool_gateway._prepared)
    with pytest.raises(ToolRuntimePolicyError, match="H004 approval expired before restart execution"):
        runtime.resume_approved(
            request, recovery_record_id=pending.recovery_record_id,
            tool_spec_digest=record.tool_spec_digest, policy_version="policy:e2:v1",
            authorize_restart=lambda submitted: True,
        )

    assert calls >= 2
    assert approval.get(pending.approval_ref).status is ApprovalStatus.EXPIRED
    assert recovery.get(pending.recovery_record_id).state is PreparedCallState.EXPIRED
    assert set(runtime.tool_gateway._prepared) == prepared_before
    assert adapter.calls == []
    checkpoint = checkpoints.load(request.run_id)
    assert checkpoint.run.state is RunState.EXPIRED
    assert checkpoint.steps[0].state is StepState.CANCELLED


def test_e4_h004_revoked_after_durable_claim_blocks_adapter_invocation(tmp_path):
    case = make_case(tmp_path)
    runtime, approval, adapter, _, recovery, checkpoints, request, pending, record, _ = case
    approval.approve(pending.approval_ref, approver_ref="approver:1")
    original_transition = recovery.transition
    revoked = False

    def revoke_after_claim(
        record_id, *, expected_version, new_state, reason_code,
        approval_ref=None, adapter_idempotency_ref=None,
    ):
        nonlocal revoked
        if new_state is PreparedCallState.EXECUTION_CLAIMED and not revoked:
            revoked = True
            approval.revoke(pending.approval_ref, actor_ref="approver:1")
        return original_transition(
            record_id, expected_version=expected_version,
            new_state=new_state, reason_code=reason_code,
            approval_ref=approval_ref,
            adapter_idempotency_ref=adapter_idempotency_ref,
        )

    recovery.transition = revoke_after_claim
    result = runtime.resume_approved(
        request, recovery_record_id=pending.recovery_record_id,
        tool_spec_digest=record.tool_spec_digest, policy_version="policy:e2:v1",
        authorize_restart=lambda submitted: True,
    )

    assert revoked is True
    assert result.completed is False
    assert recovery.get(pending.recovery_record_id).state is PreparedCallState.UNKNOWN
    assert approval.get(pending.approval_ref).status is ApprovalStatus.REVOKED
    assert adapter.calls == []
    final_checkpoint = checkpoints.load(request.run_id)
    assert final_checkpoint.run.state is RunState.FAILED
    assert final_checkpoint.steps[0].state is StepState.UNKNOWN


def test_e4_h004_consumption_storage_failure_after_claim_never_invokes_adapter(tmp_path, monkeypatch):
    case = make_case(tmp_path)
    runtime, approval, adapter, _, recovery, checkpoints, request, pending, record, _ = case
    approval.approve(pending.approval_ref, approver_ref="approver:1")

    def fail_consume(*args, **kwargs):
        raise RuntimeError("injected H004 approval consumption storage failure")

    monkeypatch.setattr(approval._store, "consume", fail_consume)
    result = runtime.resume_approved(
        request, recovery_record_id=pending.recovery_record_id,
        tool_spec_digest=record.tool_spec_digest, policy_version="policy:e2:v1",
        authorize_restart=lambda submitted: True,
    )

    assert result.completed is False
    assert recovery.get(pending.recovery_record_id).state is PreparedCallState.UNKNOWN
    assert approval.get(pending.approval_ref).status is ApprovalStatus.APPROVED
    assert adapter.calls == []
    final_checkpoint = checkpoints.load(request.run_id)
    assert final_checkpoint.run.state is RunState.FAILED
    assert final_checkpoint.steps[0].state is StepState.UNKNOWN


def test_e4_terminal_checkpoint_persist_failure_is_repaired_from_d3_without_replay(tmp_path):
    case = make_case(tmp_path)
    runtime, approval, adapter, _, recovery, checkpoints, request, pending, record, reconciler = case
    approval.approve(pending.approval_ref, approver_ref="approver:1")

    class FailSucceededCheckpointStore:
        def load(self, run_id):
            return checkpoints.load(run_id)

        def save(self, checkpoint, *, expected_version):
            if checkpoint.run.state is RunState.SUCCEEDED:
                raise RuntimeError("injected H002 terminal checkpoint persistence failure")
            return checkpoints.save(checkpoint, expected_version=expected_version)

    runtime.checkpoint_store = FailSucceededCheckpointStore()
    with pytest.raises(RuntimeError, match="terminal checkpoint persistence failure"):
        runtime.resume_approved(
            request, recovery_record_id=pending.recovery_record_id,
            tool_spec_digest=record.tool_spec_digest, policy_version="policy:e2:v1",
            authorize_restart=lambda submitted: True,
        )

    assert len(adapter.calls) == 1
    assert recovery.get(pending.recovery_record_id).state is PreparedCallState.SUCCEEDED
    assert approval.get(pending.approval_ref).status is ApprovalStatus.CONSUMED
    assert checkpoints.load(request.run_id).run.state is RunState.RUNNING

    repaired = reconciler.reconcile(
        pending.recovery_record_id, request.tool_request,
        tool_spec_digest=record.tool_spec_digest, policy_version="policy:e2:v1",
    )
    assert repaired.classification is RestartRecoveryClass.SUCCEEDED
    assert repaired.checkpoint_repaired is True
    assert checkpoints.load(request.run_id).run.state is RunState.SUCCEEDED
    assert checkpoints.load(request.run_id).steps[0].state is StepState.SUCCEEDED

    runtime.checkpoint_store = checkpoints
    with pytest.raises(ToolRuntimePolicyError, match="not an eligible unclaimed restart candidate"):
        runtime.resume_approved(
            request, recovery_record_id=pending.recovery_record_id,
            tool_spec_digest=record.tool_spec_digest, policy_version="policy:e2:v1",
            authorize_restart=lambda submitted: True,
        )
    assert len(adapter.calls) == 1


def test_e4_h006_evaluation_failure_after_terminal_checkpoint_does_not_replay(tmp_path, monkeypatch):
    case = make_case(tmp_path)
    runtime, approval, adapter, _, recovery, checkpoints, request, pending, record, _ = case
    approval.approve(pending.approval_ref, approver_ref="approver:1")

    class FailingEvaluator:
        def evaluate(self, *args, **kwargs):
            raise RuntimeError("injected H006 evaluation failure")

    monkeypatch.setattr(runtime, "evaluator", FailingEvaluator())
    with pytest.raises(RuntimeError, match="H006 evaluation failure"):
        runtime.resume_approved(
            request, recovery_record_id=pending.recovery_record_id,
            tool_spec_digest=record.tool_spec_digest, policy_version="policy:e2:v1",
            authorize_restart=lambda submitted: True,
        )

    assert len(adapter.calls) == 1
    assert recovery.get(pending.recovery_record_id).state is PreparedCallState.SUCCEEDED
    assert approval.get(pending.approval_ref).status is ApprovalStatus.CONSUMED
    assert checkpoints.load(request.run_id).run.state is RunState.SUCCEEDED
    assert checkpoints.load(request.run_id).steps[0].state is StepState.SUCCEEDED
    with pytest.raises(ToolRuntimePolicyError, match="not an eligible unclaimed restart candidate"):
        runtime.resume_approved(
            request, recovery_record_id=pending.recovery_record_id,
            tool_spec_digest=record.tool_spec_digest, policy_version="policy:e2:v1",
            authorize_restart=lambda submitted: True,
        )
    assert len(adapter.calls) == 1


def test_e4_prepare_discards_h003_capability_when_tool_spec_binding_fails(tmp_path, monkeypatch):
    case = make_case(tmp_path)
    runtime, _, _, _, _, _, request, _, _, _ = case
    request = replace(request, run_id=f"{request.run_id}:cleanup-binding")
    original_prepare = runtime.tool_gateway.prepare
    prepared_refs = []

    def mismatched_prepare(tool_request):
        prepared = original_prepare(tool_request)
        prepared_refs.append(prepared.prepared_call_ref)
        mismatched_permission = replace(
            prepared.permission_request, side_effect_class=SideEffectClass.NONE,
        )
        return replace(prepared, permission_request=mismatched_permission)

    monkeypatch.setattr(runtime.tool_gateway, "prepare", mismatched_prepare)
    with pytest.raises(ToolRuntimePolicyError, match="side-effect class differs"):
        runtime.prepare(request)

    assert len(prepared_refs) == 1
    assert runtime.tool_gateway.discard_prepared(prepared_refs[0]) is False


def test_e4_prepare_discards_h003_capability_when_d3_record_creation_fails(tmp_path, monkeypatch):
    case = make_case(tmp_path)
    runtime, _, _, _, _, _, request, _, _, _ = case
    request = replace(request, run_id=f"{request.run_id}:cleanup-d3-create")
    original_prepare = runtime.tool_gateway.prepare
    prepared_refs = []

    def capture_prepare(tool_request):
        prepared = original_prepare(tool_request)
        prepared_refs.append(prepared.prepared_call_ref)
        return prepared

    def fail_create_record(**kwargs):
        raise RuntimeError("injected D3 recovery record creation failure")

    monkeypatch.setattr(runtime.tool_gateway, "prepare", capture_prepare)
    monkeypatch.setattr(runtime.recovery_coordinator, "create_record", fail_create_record)
    with pytest.raises(RuntimeError, match="D3 recovery record creation failure"):
        runtime.prepare(request)

    assert len(prepared_refs) == 1
    assert runtime.tool_gateway.discard_prepared(prepared_refs[0]) is False


def test_e4_restart_discards_restored_h003_capability_when_h004_read_fails(tmp_path, monkeypatch):
    case = make_case(tmp_path)
    runtime, approval, adapter, _, recovery, _, request, pending, record, _ = case
    approval.approve(pending.approval_ref, approver_ref="approver:1")
    prepared_before = set(runtime.tool_gateway._prepared)
    original_get = approval.get
    calls = 0

    def fail_second_get(approval_ref):
        nonlocal calls
        calls += 1
        if calls == 2:
            raise RuntimeError("injected H004 approval read failure")
        return original_get(approval_ref)

    monkeypatch.setattr(approval, "get", fail_second_get)
    with pytest.raises(RuntimeError, match="H004 approval read failure"):
        runtime.resume_approved(
            request, recovery_record_id=pending.recovery_record_id,
            tool_spec_digest=record.tool_spec_digest, policy_version="policy:e2:v1",
            authorize_restart=lambda submitted: True,
        )

    assert calls == 2
    assert recovery.get(pending.recovery_record_id).state is PreparedCallState.APPROVED
    assert set(runtime.tool_gateway._prepared) == prepared_before
    assert adapter.calls == []


def test_e4_restart_restore_authorization_failure_never_registers_h003(tmp_path, monkeypatch):
    case = make_case(tmp_path)
    runtime, approval, adapter, _, recovery, _, request, pending, record, _ = case
    approval.approve(pending.approval_ref, approver_ref="approver:1")
    prepared_before = set(runtime.tool_gateway._prepared)
    restore_authorizer = runtime.tool_gateway._prepared_call_restore_authorizer

    def fail_authorization(*args, **kwargs):
        raise RuntimeError("injected H003 restore authorization backend failure")

    monkeypatch.setattr(restore_authorizer, "authorize_restore", fail_authorization)
    with pytest.raises(PermissionUnavailable, match="durable recovery authorization unavailable"):
        runtime.resume_approved(
            request, recovery_record_id=pending.recovery_record_id,
            tool_spec_digest=record.tool_spec_digest, policy_version="policy:e2:v1",
            authorize_restart=lambda submitted: True,
        )

    assert recovery.get(pending.recovery_record_id).state is PreparedCallState.APPROVED
    assert approval.get(pending.approval_ref).status is ApprovalStatus.APPROVED
    assert set(runtime.tool_gateway._prepared) == prepared_before
    assert adapter.calls == []


def test_e4_restart_discards_h003_and_marks_claim_unknown_when_checkpoint_read_fails(tmp_path, monkeypatch):
    case = make_case(tmp_path)
    runtime, approval, adapter, _, recovery, checkpoints, request, pending, record, _ = case
    approval.approve(pending.approval_ref, approver_ref="approver:1")
    prepared_before = set(runtime.tool_gateway._prepared)
    original_load = checkpoints.load
    calls = 0

    def fail_second_load(run_id):
        nonlocal calls
        calls += 1
        if calls == 2:
            raise RuntimeError("injected H002 checkpoint read failure")
        return original_load(run_id)

    monkeypatch.setattr(checkpoints, "load", fail_second_load)
    with pytest.raises(RuntimeError, match="H002 checkpoint read failure"):
        runtime.resume_approved(
            request, recovery_record_id=pending.recovery_record_id,
            tool_spec_digest=record.tool_spec_digest, policy_version="policy:e2:v1",
            authorize_restart=lambda submitted: True,
        )

    assert calls == 2
    assert recovery.get(pending.recovery_record_id).state is PreparedCallState.UNKNOWN
    assert set(runtime.tool_gateway._prepared) == prepared_before
    assert adapter.calls == []


def test_e4_h002_awaiting_approval_checkpoint_failure_keeps_d3_non_executable_and_discards_h003(tmp_path, monkeypatch):
    case = make_case(tmp_path)
    runtime, approval, adapter, policy, recovery, checkpoints, request, _, _, _ = case
    pending_before = dict(runtime._pending)
    policy_calls_before = policy.calls
    original_prepare = runtime.tool_gateway.prepare
    original_create_record = runtime.recovery_coordinator.create_record
    original_create_request = approval.create_request
    original_discard = runtime.tool_gateway.discard_prepared
    captured = {}
    discarded = []

    def capture_prepare(tool_request):
        prepared = original_prepare(tool_request)
        captured["prepared_ref"] = prepared.prepared_call_ref
        return prepared

    def capture_create_record(**kwargs):
        record = original_create_record(**kwargs)
        captured["record_id"] = record.record_id
        return record

    def capture_create_request(permission, decision, *, requested_by):
        record = original_create_request(permission, decision, requested_by=requested_by)
        captured["approval_ref"] = record.approval_ref
        return record

    def capture_discard(prepared_ref):
        result = original_discard(prepared_ref)
        discarded.append((prepared_ref, result))
        return result

    def fail_checkpoint_save(checkpoint, *, expected_version):
        raise RuntimeError("injected H002 awaiting-approval checkpoint failure")

    monkeypatch.setattr(runtime.tool_gateway, "prepare", capture_prepare)
    monkeypatch.setattr(runtime.recovery_coordinator, "create_record", capture_create_record)
    monkeypatch.setattr(approval, "create_request", capture_create_request)
    monkeypatch.setattr(runtime.tool_gateway, "discard_prepared", capture_discard)
    monkeypatch.setattr(checkpoints, "save", fail_checkpoint_save)

    with pytest.raises(RuntimeError, match="H002 awaiting-approval checkpoint failure"):
        runtime.prepare(replace(request, run_id="run:h002-awaiting-approval-failure"))

    durable = recovery.get(captured["record_id"])
    assert durable.state is PreparedCallState.AWAITING_APPROVAL
    assert durable.approval_ref == captured["approval_ref"]
    assert approval.get(captured["approval_ref"]).status is ApprovalStatus.PENDING
    assert discarded == [(captured["prepared_ref"], True)]
    assert runtime._pending == pending_before
    assert adapter.calls == []
    assert policy.calls == policy_calls_before + 1


def test_e4_approval_creation_failure_aborts_durable_record_and_discards_h003(tmp_path):
    case = make_case(tmp_path)
    runtime, approval, adapter, policy, recovery, _, request, _, _, _ = case
    pending_before = dict(runtime._pending)
    policy_calls_before = policy.calls
    coordinator = runtime.recovery_coordinator
    original_prepare = runtime.tool_gateway.prepare
    original_create_record = coordinator.create_record
    original_discard = runtime.tool_gateway.discard_prepared
    captured = {}
    discarded = []

    def capture_prepare(tool_request):
        prepared = original_prepare(tool_request)
        captured["prepared_ref"] = prepared.prepared_call_ref
        return prepared

    def capture_create_record(**kwargs):
        record = original_create_record(**kwargs)
        captured["record_id"] = record.record_id
        return record

    def capture_discard(prepared_ref):
        result = original_discard(prepared_ref)
        discarded.append((prepared_ref, result))
        return result

    def fail_create_request(*args, **kwargs):
        raise RuntimeError("injected H004 approval request creation failure")

    runtime.tool_gateway.prepare = capture_prepare
    coordinator.create_record = capture_create_record
    runtime.tool_gateway.discard_prepared = capture_discard
    approval.create_request = fail_create_request
    approval_events_before = approval._store.list_events()

    with pytest.raises(RuntimeError, match="H004 approval request creation failure"):
        runtime.prepare(replace(request, run_id="run:approval-creation-failure"))

    durable = recovery.get(captured["record_id"])
    assert durable.state is PreparedCallState.ABORTED
    assert durable.reason_code == "prepare_approval_setup_failed"
    assert approval._store.list_events() == approval_events_before
    assert discarded == [(captured["prepared_ref"], True)]
    assert runtime._pending == pending_before
    assert adapter.calls == []
    assert policy.calls == policy_calls_before + 1


def test_e4_approval_binding_failure_aborts_durable_record_and_discards_h003(tmp_path):
    case = make_case(tmp_path)
    runtime, approval, adapter, policy, recovery, _, request, _, _, _ = case
    pending_before = dict(runtime._pending)
    policy_calls_before = policy.calls
    coordinator = runtime.recovery_coordinator
    captured = {}
    original_prepare = runtime.tool_gateway.prepare
    original_create_record = coordinator.create_record
    original_create_request = approval.create_request
    original_discard = runtime.tool_gateway.discard_prepared

    def capture_prepare(tool_request):
        prepared = original_prepare(tool_request)
        captured["prepared_ref"] = prepared.prepared_call_ref
        return prepared

    def capture_create_record(**kwargs):
        record = original_create_record(**kwargs)
        captured["record_id"] = record.record_id
        return record

    def capture_create_request(permission, decision, *, requested_by):
        record = original_create_request(
            permission, decision, requested_by=requested_by,
        )
        captured["approval_ref"] = record.approval_ref
        return record

    discarded = []

    def capture_discard(prepared_ref):
        result = original_discard(prepared_ref)
        discarded.append((prepared_ref, result))
        return result

    runtime.tool_gateway.prepare = capture_prepare
    coordinator.create_record = capture_create_record
    approval.create_request = capture_create_request
    runtime.tool_gateway.discard_prepared = capture_discard

    def fail_binding(_record_id, _approval_ref):
        raise RuntimeError("injected H004-D3 approval binding failure")

    coordinator.bind_approval = fail_binding

    with pytest.raises(RuntimeError, match="injected H004-D3 approval binding failure"):
        runtime.prepare(replace(request, run_id="run:approval-binding-failure"))

    durable = recovery.get(captured["record_id"])
    assert durable.state is PreparedCallState.ABORTED
    assert durable.reason_code == "prepare_approval_setup_failed"
    assert approval.get(captured["approval_ref"]).status is ApprovalStatus.PENDING
    assert discarded == [(captured["prepared_ref"], True)]
    # make_case already prepared a separate run; the failed preparation must
    # not add or remove entries belonging to that existing run.
    assert runtime._pending == pending_before
    assert adapter.calls == []
    assert policy.calls == policy_calls_before + 1



def test_recovery_store_verifies_mixed_historical_and_active_key_versions(tmp_path):
    case = make_case(tmp_path)
    recovery_a = case[4]
    record = case[8]
    recovery_a.close()

    key_a = HMACSHA256RecordProtector(b"e" * 32)
    key_b = HMACSHA256RecordProtector(b"b" * 32, key_id="recovery:key-b")
    resolver = StaticPreparedCallRecordKeyResolver({
        key_a.key_id: key_a,
        key_b.key_id: key_b,
    })
    recovery_b = SQLitePreparedCallRecoveryStore(
        str(tmp_path / "recovery.db"),
        protector=key_b,
        key_resolver=resolver,
    )

    assert recovery_b.get(record.record_id) == record
    updated = recovery_b.transition(
        record.record_id,
        expected_version=record.version,
        new_state=PreparedCallState.ABORTED,
        reason_code="rotate_to_key_b",
    )
    assert updated.version == record.version + 1
    assert recovery_b.get(record.record_id) == updated

    events = recovery_b.list_events(record.record_id)
    assert [event["record_version"] for event in events] == list(
        range(1, updated.version + 1)
    )

    rows = recovery_b._db.execute(
        "SELECT record_version, key_id FROM prepared_call_recovery_events "
        "WHERE record_id = ? ORDER BY record_version",
        (record.record_id,),
    ).fetchall()
    assert [row["key_id"] for row in rows] == (
        [key_a.key_id] * record.version + [key_b.key_id]
    )

    record_row = recovery_b._db.execute(
        "SELECT key_id FROM prepared_call_recovery WHERE record_id = ?",
        (record.record_id,),
    ).fetchone()
    head_row = recovery_b._db.execute(
        "SELECT key_id FROM prepared_call_recovery_event_chain_heads WHERE record_id = ?",
        (record.record_id,),
    ).fetchone()
    assert record_row["key_id"] == key_b.key_id
    assert head_row["key_id"] == key_b.key_id
    recovery_b.close()


def test_recovery_v4_migration_preserves_old_key_when_active_key_rotates(tmp_path):
    case = make_case(tmp_path)
    recovery_a = case[4]
    record = case[8]
    recovery_a.close()

    db_path = tmp_path / "recovery.db"
    with sqlite3.connect(db_path) as raw:
        raw.execute("DROP TABLE prepared_call_recovery_event_id_allocator")
        raw.execute("ALTER TABLE prepared_call_recovery DROP COLUMN key_id")
        raw.execute("PRAGMA user_version = 4")
        raw.commit()

    key_a = HMACSHA256RecordProtector(b"e" * 32)
    key_b = HMACSHA256RecordProtector(b"b" * 32, key_id="recovery:key-b")
    resolver = StaticPreparedCallRecordKeyResolver({
        key_a.key_id: key_a,
        key_b.key_id: key_b,
    })
    rotated = SQLitePreparedCallRecoveryStore(
        str(db_path), protector=key_b, key_resolver=resolver,
    )
    try:
        assert rotated.get(record.record_id) == record
        with sqlite3.connect(db_path) as raw:
            assert raw.execute("PRAGMA user_version").fetchone()[0] == 7
            assert raw.execute(
                "SELECT key_id FROM prepared_call_recovery WHERE record_id = ?",
                (record.record_id,),
            ).fetchone()[0] == key_a.key_id
        updated = rotated.transition(
            record.record_id, expected_version=record.version,
            new_state=PreparedCallState.ABORTED,
            reason_code="v4_migration_rotation",
        )
        assert updated.version == record.version + 1
        assert rotated.get(record.record_id) == updated
        assert [e["record_version"] for e in rotated.list_events(record.record_id)] == list(
            range(1, updated.version + 1)
        )
    finally:
        rotated.close()


def test_recovery_store_unknown_historical_key_fails_closed(tmp_path):
    case = make_case(tmp_path)
    recovery_a = case[4]
    record = case[8]
    recovery_a.close()

    key_b = HMACSHA256RecordProtector(b"b" * 32, key_id="recovery:key-b")
    recovery_b = SQLitePreparedCallRecoveryStore(
        str(tmp_path / "recovery.db"),
        protector=key_b,
        key_resolver=StaticPreparedCallRecordKeyResolver({key_b.key_id: key_b}),
    )
    from aios_harness.recovery import RecoveryKeyUnavailable

    with pytest.raises(RecoveryKeyUnavailable):
        recovery_b.get(record.record_id)
    recovery_b.close()


def test_e4_restore_contract_failure_does_not_leak_registered_h003_handle(tmp_path, monkeypatch):
    case = make_case(tmp_path)
    runtime, approval, _, _, _, _, request, pending, _, _ = case
    approval.approve(pending.approval_ref, approver_ref="approver:1")

    def fail_contract(**_kwargs):
        raise RuntimeError("injected restored-handle contract construction failure")

    prepared_before = dict(runtime.tool_gateway._prepared)
    monkeypatch.setattr(gateway_module, "PreparedToolCall", fail_contract)
    with pytest.raises(RuntimeError, match="injected restored-handle contract construction failure"):
        runtime.recovery_coordinator.restore(
            pending.recovery_record_id, request.tool_request,
        )

    # The pre-existing pending handle belongs to the original runtime; failed
    # restoration must not add a second, unreachable process-local capability.
    assert runtime.tool_gateway._prepared == prepared_before
    assert runtime.recovery_coordinator.recovery_store.get(
        pending.recovery_record_id
    ).state is PreparedCallState.APPROVED




def test_e4_h004_approval_commit_then_d3_sync_failure_is_reconciled_without_execution(tmp_path):
    case = make_case(tmp_path)
    runtime, approval, adapter, _, recovery, checkpoints, request, pending, _, reconciler = case
    coordinator = runtime.recovery_coordinator

    def fail_after_h004_commit(_record_id):
        raise RuntimeError("injected D3 approval synchronization failure")

    coordinator.synchronize_approval = fail_after_h004_commit

    with pytest.raises(RuntimeError, match="injected D3 approval synchronization failure"):
        runtime.approve(
            request.run_id, pending.approval_ref, approver_ref="approver:1",
        )

    # H004 is the approval authority and its commit succeeded. D3 and H002
    # remain at the approval-wait boundary; no tool adapter may be reached.
    assert approval.get(pending.approval_ref).status is ApprovalStatus.APPROVED
    assert recovery.get(pending.recovery_record_id).state is PreparedCallState.AWAITING_APPROVAL
    checkpoint = checkpoints.load(request.run_id)
    assert checkpoint.run.state is RunState.AWAITING_APPROVAL
    assert checkpoint.steps[0].state is StepState.AWAITING_APPROVAL
    assert adapter.calls == []

    # State-only reconciliation repairs the cross-store gap without restoring
    # an H003 capability or executing the approved side effect.
    reconciled = reconciler.reconcile(
        pending.recovery_record_id, request.tool_request,
        tool_spec_digest=recovery.get(pending.recovery_record_id).tool_spec_digest,
        policy_version="policy:e2:v1",
    )
    assert reconciled.classification is RestartRecoveryClass.APPROVED_WAITING_EXECUTION
    assert recovery.get(pending.recovery_record_id).state is PreparedCallState.APPROVED
    assert checkpoints.load(request.run_id).run.state is RunState.AWAITING_APPROVAL
    assert adapter.calls == []


def test_e4_cross_process_d3_claim_and_h004_revoke_split_brain_reconciles_unknown(tmp_path):
    case = make_case(tmp_path)
    runtime, approval, adapter, _, recovery, checkpoints, request, pending, record, _ = case
    approval.approve(pending.approval_ref, approver_ref="approver:1")
    runtime.recovery_coordinator.synchronize_approval(pending.recovery_record_id)
    approved_record = recovery.get(pending.recovery_record_id)
    assert approved_record.state is PreparedCallState.APPROVED

    recovery.close()
    checkpoints.close()
    approval._store.close()

    context = multiprocessing.get_context("spawn")
    barrier = context.Barrier(2)
    result_queue = context.Queue()
    workers = [
        context.Process(
            target=_claim_recovery_record_in_process,
            args=(
                str(tmp_path / "recovery.db"), pending.recovery_record_id,
                approved_record.version, barrier, result_queue,
            ),
        ),
        context.Process(
            target=_revoke_approval_in_process,
            args=(
                str(tmp_path / "approval.db"), pending.approval_ref,
                barrier, result_queue,
            ),
        ),
    ]
    for worker in workers:
        worker.start()
    results = [result_queue.get(timeout=30) for _ in workers]
    for worker in workers:
        worker.join(timeout=15)
        if worker.is_alive():
            worker.terminate()
            worker.join(timeout=5)
            pytest.fail("cross-store race worker did not exit")
        assert worker.exitcode == 0

    assert {item[0] for item in results} == {"claim", "revoke"}, results
    assert all(item[1] == "success" for item in results), results

    reopened_recovery, reopened_approval, reopened_checkpoints = _reopen_e4_stores(tmp_path)
    try:
        claimed = reopened_recovery.get(pending.recovery_record_id)
        revoked = reopened_approval.get(pending.approval_ref)
        assert claimed.state is PreparedCallState.EXECUTION_CLAIMED
        assert revoked.status is ApprovalStatus.REVOKED

        reconciler = RestartRecoveryReconciler(
            recovery_store=reopened_recovery,
            approval_service=reopened_approval,
            checkpoint_store=reopened_checkpoints,
        )
        result = reconciler.reconcile(
            pending.recovery_record_id, request.tool_request,
            tool_spec_digest=record.tool_spec_digest,
            policy_version="policy:e2:v1",
        )
        assert result.classification is RestartRecoveryClass.UNKNOWN_RECONCILE
        assert reopened_recovery.get(pending.recovery_record_id).state is PreparedCallState.UNKNOWN
        assert reopened_approval.get(pending.approval_ref).status is ApprovalStatus.REVOKED
        checkpoint = reopened_checkpoints.load(request.run_id)
        assert checkpoint.run.state is RunState.AWAITING_APPROVAL
        assert checkpoint.steps[0].state is StepState.AWAITING_APPROVAL
        assert adapter.calls == []
    finally:
        reopened_recovery.close()
        reopened_approval._store.close()
        reopened_checkpoints.close()

def test_e4_two_processes_run_full_reconciler_concurrently_and_converge_unknown(tmp_path):
    case = make_case(tmp_path)
    _, approval, adapter, _, recovery, checkpoints, request, pending, record, _ = case
    approval.approve(pending.approval_ref, approver_ref="approver:1")
    recovery.transition(
        pending.recovery_record_id, expected_version=2,
        new_state=PreparedCallState.APPROVED, reason_code="approved",
    )
    recovery.transition(
        pending.recovery_record_id, expected_version=3,
        new_state=PreparedCallState.EXECUTION_CLAIMED, reason_code="claimed",
    )
    _move_checkpoint_to_running(case)

    recovery.close()
    checkpoints.close()
    approval._store.close()

    context = multiprocessing.get_context("spawn")
    barrier = context.Barrier(2)
    result_queue = context.Queue()
    database_dir = str(tmp_path)
    workers = [
        context.Process(
            target=_reconcile_claimed_record_in_process,
            args=(
                database_dir, pending.recovery_record_id, request.tool_request,
                record.tool_spec_digest, "policy:e2:v1", barrier, result_queue,
            ),
        )
        for _ in range(2)
    ]
    for worker in workers:
        worker.start()
    results = [result_queue.get(timeout=45) for _ in workers]
    for worker in workers:
        worker.join(timeout=20)
        if worker.is_alive():
            worker.terminate()
            worker.join(timeout=5)
            pytest.fail("full cross-process reconciler worker did not exit")
        assert worker.exitcode == 0

    assert all(result[0] == "success" for result in results), results
    assert all(result[1] == RestartRecoveryClass.UNKNOWN_RECONCILE.value for result in results)
    assert all(result[2] == PreparedCallState.UNKNOWN.value for result in results)
    assert all(result[3] == RunState.FAILED.value for result in results)
    assert sum(bool(result[4]) for result in results) == 1

    reopened_recovery, reopened_approval, reopened_checkpoints = _reopen_e4_stores(tmp_path)
    try:
        persisted = reopened_recovery.get(pending.recovery_record_id)
        checkpoint = reopened_checkpoints.load(request.run_id)
        assert persisted.state is PreparedCallState.UNKNOWN
        assert checkpoint.run.state is RunState.FAILED
        assert checkpoint.steps[0].state is StepState.UNKNOWN
        assert reopened_approval.get(pending.approval_ref).status is ApprovalStatus.APPROVED
    finally:
        reopened_recovery.close()
        reopened_approval._store.close()
        reopened_checkpoints.close()

    assert adapter.calls == []

@pytest.mark.parametrize(
    ("terminal_state", "expected_classification", "expected_run", "expected_step"),
    [
        (PreparedCallState.SUCCEEDED, RestartRecoveryClass.SUCCEEDED, RunState.SUCCEEDED, StepState.SUCCEEDED),
        (PreparedCallState.FAILED, RestartRecoveryClass.FAILED, RunState.FAILED, StepState.FAILED),
    ],
)
def test_e4_reconciler_accepts_concurrent_terminal_recovery_version_conflict(
    tmp_path, terminal_state, expected_classification, expected_run, expected_step,
):
    case = make_case(tmp_path)
    _, approval, adapter, _, recovery, checkpoints, request, pending, record, _ = case
    approval.approve(pending.approval_ref, approver_ref="approver:1")
    recovery.transition(
        pending.recovery_record_id, expected_version=2,
        new_state=PreparedCallState.APPROVED, reason_code="approved",
    )
    recovery.transition(
        pending.recovery_record_id, expected_version=3,
        new_state=PreparedCallState.EXECUTION_CLAIMED, reason_code="claimed",
    )
    _consume_approval_for_case(case)
    _move_checkpoint_to_running(case)

    class ConcurrentTerminalRecoveryStore:
        def get(self, record_id):
            return recovery.get(record_id)

        def transition(self, record_id, *, expected_version, new_state, reason_code):
            if new_state is PreparedCallState.UNKNOWN:
                recovery.transition(
                    record_id, expected_version=expected_version,
                    new_state=terminal_state, reason_code="concurrent_executor_terminal",
                )
                raise RecoveryVersionConflict("injected concurrent terminal transition")
            return recovery.transition(
                record_id, expected_version=expected_version,
                new_state=new_state, reason_code=reason_code,
            )

    reconciler = RestartRecoveryReconciler(
        recovery_store=ConcurrentTerminalRecoveryStore(),
        approval_service=approval, checkpoint_store=checkpoints,
    )
    result = reconciler.reconcile(
        pending.recovery_record_id, request.tool_request,
        tool_spec_digest=record.tool_spec_digest, policy_version="policy:e2:v1",
    )

    assert result.classification is expected_classification
    assert result.recovery_state is terminal_state
    assert result.checkpoint_repaired is True
    assert recovery.get(pending.recovery_record_id).state is terminal_state
    checkpoint = checkpoints.load(request.run_id)
    assert checkpoint.run.state is expected_run
    assert checkpoint.steps[0].state is expected_step
    assert adapter.calls == []


def test_unknown_checkpoint_cas_conflict_with_nonterminal_latest_returns_conflict(tmp_path):
    from aios_harness.kernel import CheckpointConflict

    case = make_case(tmp_path)
    _, approval, adapter, _, recovery, checkpoints, request, pending, record, _ = case
    approval.approve(pending.approval_ref, approver_ref="approver:1")
    recovery.transition(
        pending.recovery_record_id, expected_version=2,
        new_state=PreparedCallState.APPROVED, reason_code="approved",
    )
    recovery.transition(
        pending.recovery_record_id, expected_version=3,
        new_state=PreparedCallState.EXECUTION_CLAIMED, reason_code="claimed",
    )
    _move_checkpoint_to_running(case)

    class ConflictingCheckpointStore:
        def load(self, run_id):
            return checkpoints.load(run_id)

        def save(self, checkpoint, *, expected_version):
            raise CheckpointConflict("injected concurrent checkpoint version change")

    conflicted = RestartRecoveryReconciler(
        recovery_store=recovery, approval_service=approval,
        checkpoint_store=ConflictingCheckpointStore(),
    )
    result = conflicted.reconcile(
        pending.recovery_record_id, request.tool_request,
        tool_spec_digest=record.tool_spec_digest, policy_version="policy:e2:v1",
    )

    assert result.classification is RestartRecoveryClass.UNKNOWN_RECONCILE
    assert result.reason_code == "explicit_reconciliation_required"
    assert result.checkpoint_repaired is False
    assert recovery.get(pending.recovery_record_id).state is PreparedCallState.UNKNOWN
    latest = checkpoints.load(request.run_id)
    assert latest.run.state is RunState.RUNNING
    assert latest.steps[0].state is StepState.RUNNING
    assert adapter.calls == []


def test_unknown_checkpoint_cas_conflict_propagates_followup_load_failure(tmp_path):
    from aios_harness.kernel import CheckpointConflict

    case = make_case(tmp_path)
    _, approval, adapter, _, recovery, checkpoints, request, pending, record, _ = case
    approval.approve(pending.approval_ref, approver_ref="approver:1")
    recovery.transition(
        pending.recovery_record_id, expected_version=2,
        new_state=PreparedCallState.APPROVED, reason_code="approved",
    )
    recovery.transition(
        pending.recovery_record_id, expected_version=3,
        new_state=PreparedCallState.EXECUTION_CLAIMED, reason_code="claimed",
    )
    _move_checkpoint_to_running(case)

    class FailingReadAfterConflict:
        def __init__(self):
            self.loads = 0

        def load(self, run_id):
            self.loads += 1
            if self.loads == 1:
                return checkpoints.load(run_id)
            raise OSError("injected checkpoint read failure after CAS conflict")

        def save(self, checkpoint, *, expected_version):
            raise CheckpointConflict("injected checkpoint CAS conflict")

    reconciler = RestartRecoveryReconciler(
        recovery_store=recovery, approval_service=approval,
        checkpoint_store=FailingReadAfterConflict(),
    )
    with pytest.raises(OSError, match="checkpoint read failure after CAS conflict"):
        reconciler.reconcile(
            pending.recovery_record_id, request.tool_request,
            tool_spec_digest=record.tool_spec_digest, policy_version="policy:e2:v1",
        )

    # Only the expected CAS conflict is classified; an inability to inspect
    # durable state remains an observable storage failure.
    assert recovery.get(pending.recovery_record_id).state is PreparedCallState.UNKNOWN
    assert adapter.calls == []


def test_terminal_checkpoint_cas_conflict_with_nonterminal_latest_returns_conflict(tmp_path):
    from aios_harness.kernel import CheckpointConflict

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
    _consume_approval_for_case(case)
    recovery.transition(
        pending.recovery_record_id, expected_version=4,
        new_state=PreparedCallState.SUCCEEDED, reason_code="adapter_succeeded",
    )
    _move_checkpoint_to_running(case)

    class ConflictingCheckpointStore:
        def load(self, run_id):
            return checkpoints.load(run_id)

        def save(self, checkpoint, *, expected_version):
            raise CheckpointConflict("injected concurrent checkpoint version change")

    conflicted = RestartRecoveryReconciler(
        recovery_store=recovery, approval_service=approval,
        checkpoint_store=ConflictingCheckpointStore(),
    )
    result = conflicted.reconcile(
        pending.recovery_record_id, request.tool_request,
        tool_spec_digest=record.tool_spec_digest, policy_version="policy:e2:v1",
    )

    assert result.classification is RestartRecoveryClass.CONFLICT
    assert result.reason_code == "terminal_recovery_checkpoint_state_mismatch"
    assert result.checkpoint_repaired is False
    latest = checkpoints.load(request.run_id)
    assert latest.run.state is RunState.RUNNING
    assert latest.steps[0].state is StepState.RUNNING
    assert recovery.get(pending.recovery_record_id).state is PreparedCallState.SUCCEEDED
    assert approval.get(pending.approval_ref).status is ApprovalStatus.CONSUMED
    assert adapter.calls == []


@pytest.mark.parametrize(
    ("terminal_state", "expected_classification", "expected_run", "expected_step", "reason"),
    [
        (
            PreparedCallState.SUCCEEDED, RestartRecoveryClass.SUCCEEDED,
            RunState.SUCCEEDED, StepState.SUCCEEDED, "adapter_succeeded",
        ),
        (
            PreparedCallState.FAILED, RestartRecoveryClass.FAILED,
            RunState.FAILED, StepState.FAILED, "adapter_failed",
        ),
    ],
)
def test_e4_two_processes_reconcile_terminal_checkpoint_and_converge(
    tmp_path, terminal_state, expected_classification, expected_run, expected_step, reason,
):
    case = make_case(tmp_path)
    _, approval, adapter, _, recovery, checkpoints, request, pending, record, _ = case
    approval.approve(pending.approval_ref, approver_ref="approver:1")
    recovery.transition(
        pending.recovery_record_id, expected_version=2,
        new_state=PreparedCallState.APPROVED, reason_code="approved",
    )
    recovery.transition(
        pending.recovery_record_id, expected_version=3,
        new_state=PreparedCallState.EXECUTION_CLAIMED, reason_code="claimed",
    )
    _consume_approval_for_case(case)
    recovery.transition(
        pending.recovery_record_id, expected_version=4,
        new_state=terminal_state, reason_code=reason,
    )
    _move_checkpoint_to_running(case)

    recovery.close()
    checkpoints.close()
    approval._store.close()

    context = multiprocessing.get_context("spawn")
    barrier = context.Barrier(2)
    result_queue = context.Queue()
    workers = [
        context.Process(
            target=_reconcile_terminal_record_in_process,
            args=(
                str(tmp_path), pending.recovery_record_id, request.tool_request,
                record.tool_spec_digest, "policy:e2:v1", barrier, result_queue,
            ),
        )
        for _ in range(2)
    ]
    for worker in workers:
        worker.start()
    results = [result_queue.get(timeout=45) for _ in workers]
    for worker in workers:
        worker.join(timeout=20)
        if worker.is_alive():
            worker.terminate()
            worker.join(timeout=5)
            pytest.fail("terminal reconciler worker did not exit")
        assert worker.exitcode == 0

    assert all(result[0] == "success" for result in results), results
    assert all(result[1] == expected_classification.value for result in results)
    assert all(result[2] == terminal_state.value for result in results)
    assert all(result[3] == expected_run.value for result in results)
    assert sum(bool(result[4]) for result in results) == 1

    reopened_recovery, reopened_approval, reopened_checkpoints = _reopen_e4_stores(tmp_path)
    try:
        persisted = reopened_recovery.get(pending.recovery_record_id)
        checkpoint = reopened_checkpoints.load(request.run_id)
        assert persisted.state is terminal_state
        assert checkpoint.run.state is expected_run
        assert checkpoint.steps[0].state is expected_step
        assert reopened_approval.get(pending.approval_ref).status is ApprovalStatus.CONSUMED
    finally:
        reopened_recovery.close()
        reopened_approval._store.close()
        reopened_checkpoints.close()

    assert adapter.calls == []


def test_e4_unknown_reconciliation_checkpoint_write_failure_is_retryable_without_replay(tmp_path):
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
    _move_checkpoint_to_running(case)

    class FailUnknownCheckpointSaveOnce:
        def __init__(self):
            self.failed = False

        def load(self, run_id):
            return checkpoints.load(run_id)

        def save(self, checkpoint, *, expected_version):
            if checkpoint.run.state is RunState.FAILED and not self.failed:
                self.failed = True
                raise RuntimeError("injected H002 UNKNOWN checkpoint persistence failure")
            return checkpoints.save(checkpoint, expected_version=expected_version)

    flaky_checkpoints = FailUnknownCheckpointSaveOnce()
    reconciler.checkpoint_store = flaky_checkpoints

    with pytest.raises(RuntimeError, match="UNKNOWN checkpoint persistence failure"):
        reconciler.reconcile(
            pending.recovery_record_id, request.tool_request,
            tool_spec_digest=record.tool_spec_digest,
            policy_version="policy:e2:v1",
        )

    # D3's UNKNOWN transition is durable even though H002 repair failed.
    # A retry must resume repair from UNKNOWN and must never replay the adapter.
    assert recovery.get(pending.recovery_record_id).state is PreparedCallState.UNKNOWN
    checkpoint_after_failure = checkpoints.load(request.run_id)
    assert checkpoint_after_failure.run.state is RunState.RUNNING
    assert checkpoint_after_failure.steps[0].state is StepState.RUNNING
    assert adapter.calls == []

    retried = reconciler.reconcile(
        pending.recovery_record_id, request.tool_request,
        tool_spec_digest=record.tool_spec_digest,
        policy_version="policy:e2:v1",
    )
    assert retried.classification is RestartRecoveryClass.UNKNOWN_RECONCILE
    assert retried.checkpoint_repaired is True
    repaired = checkpoints.load(request.run_id)
    assert repaired.run.state is RunState.FAILED
    assert repaired.steps[0].state is StepState.UNKNOWN
    assert adapter.calls == []

def test_e4_terminal_reconciliation_checkpoint_write_failure_is_retryable_without_replay(tmp_path):
    case = make_case(tmp_path)
    runtime, approval, adapter, _, recovery, checkpoints, request, pending, record, reconciler = case
    approval.approve(pending.approval_ref, approver_ref="approver:1")

    class FailSucceededCheckpointStoreTwice:
        def __init__(self):
            self.failures_remaining = 2

        def load(self, run_id):
            return checkpoints.load(run_id)

        def save(self, checkpoint, *, expected_version):
            if checkpoint.run.state is RunState.SUCCEEDED and self.failures_remaining:
                self.failures_remaining -= 1
                raise RuntimeError("injected terminal checkpoint persistence failure")
            return checkpoints.save(checkpoint, expected_version=expected_version)

    flaky_checkpoints = FailSucceededCheckpointStoreTwice()
    runtime.checkpoint_store = flaky_checkpoints
    with pytest.raises(RuntimeError, match="terminal checkpoint persistence failure"):
        runtime.resume_approved(
            request, recovery_record_id=pending.recovery_record_id,
            tool_spec_digest=record.tool_spec_digest, policy_version="policy:e2:v1",
            authorize_restart=lambda submitted: True,
        )

    # The adapter returned and D3 committed SUCCEEDED; only H002 persistence failed.
    assert len(adapter.calls) == 1
    assert recovery.get(pending.recovery_record_id).state is PreparedCallState.SUCCEEDED
    assert approval.get(pending.approval_ref).status is ApprovalStatus.CONSUMED
    assert checkpoints.load(request.run_id).run.state is RunState.RUNNING

    reconciler.checkpoint_store = flaky_checkpoints
    with pytest.raises(RuntimeError, match="terminal checkpoint persistence failure"):
        reconciler.reconcile(
            pending.recovery_record_id, request.tool_request,
            tool_spec_digest=record.tool_spec_digest,
            policy_version="policy:e2:v1",
        )

    # A second failure still leaves the authenticated terminal recovery record intact.
    assert recovery.get(pending.recovery_record_id).state is PreparedCallState.SUCCEEDED
    assert checkpoints.load(request.run_id).run.state is RunState.RUNNING
    assert len(adapter.calls) == 1

    retried = reconciler.reconcile(
        pending.recovery_record_id, request.tool_request,
        tool_spec_digest=record.tool_spec_digest,
        policy_version="policy:e2:v1",
    )
    assert retried.classification is RestartRecoveryClass.SUCCEEDED
    assert retried.checkpoint_repaired is True
    repaired = checkpoints.load(request.run_id)
    assert repaired.run.state is RunState.SUCCEEDED
    assert repaired.steps[0].state is StepState.SUCCEEDED
    assert len(adapter.calls) == 1


def _crash_after_unknown_commit_before_checkpoint_worker(
    database_dir, record_id, request, tool_spec_digest, policy_version,
):
    recovery, approval, checkpoints = _reopen_e4_stores(Path(database_dir))

    class CrashBeforeCheckpointCommit:
        def load(self, run_id):
            return checkpoints.load(run_id)

        def save(self, checkpoint, *, expected_version):
            if (
                checkpoint.run.state is RunState.FAILED
                and checkpoint.steps[0].state is StepState.UNKNOWN
            ):
                # Simulate abrupt process death after D3 UNKNOWN is durable,
                # but before the H002 checkpoint repair can commit.
                os._exit(73)
            return checkpoints.save(checkpoint, expected_version=expected_version)

    reconciler = RestartRecoveryReconciler(
        recovery_store=recovery,
        approval_service=approval,
        checkpoint_store=CrashBeforeCheckpointCommit(),
    )
    reconciler.reconcile(
        record_id, request.tool_request,
        tool_spec_digest=tool_spec_digest,
        policy_version=policy_version,
    )


def test_e4_process_crash_after_unknown_commit_recovers_checkpoint_without_replay(tmp_path):
    case = make_case(tmp_path)
    _, approval, adapter, _, recovery, checkpoints, request, pending, record, _ = case
    approval.approve(pending.approval_ref, approver_ref="approver:1")
    recovery.transition(
        pending.recovery_record_id, expected_version=2,
        new_state=PreparedCallState.APPROVED, reason_code="approved",
    )
    recovery.transition(
        pending.recovery_record_id, expected_version=3,
        new_state=PreparedCallState.EXECUTION_CLAIMED, reason_code="claimed",
    )
    _move_checkpoint_to_running(case)

    recovery.close()
    checkpoints.close()
    approval._store.close()

    context = multiprocessing.get_context("spawn")
    worker = context.Process(
        target=_crash_after_unknown_commit_before_checkpoint_worker,
        args=(
            str(tmp_path), pending.recovery_record_id, request,
            record.tool_spec_digest, "policy:e2:v1",
        ),
    )
    worker.start()
    worker.join(timeout=30)
    if worker.is_alive():
        worker.terminate()
        worker.join(timeout=5)
        pytest.fail("crash-injection reconciliation worker did not exit")
    assert worker.exitcode == 73

    reopened_recovery, reopened_approval, reopened_checkpoints = _reopen_e4_stores(tmp_path)
    try:
        # The process died after D3 committed UNKNOWN but before H002 repair.
        assert reopened_recovery.get(pending.recovery_record_id).state is PreparedCallState.UNKNOWN
        interrupted = reopened_checkpoints.load(request.run_id)
        assert interrupted.run.state is RunState.RUNNING
        assert interrupted.steps[0].state is StepState.RUNNING

        # A fresh process context can resume the state-only repair from durable UNKNOWN.
        reconciler = RestartRecoveryReconciler(
            recovery_store=reopened_recovery,
            approval_service=reopened_approval,
            checkpoint_store=reopened_checkpoints,
        )
        result = reconciler.reconcile(
            pending.recovery_record_id, request.tool_request,
            tool_spec_digest=record.tool_spec_digest,
            policy_version="policy:e2:v1",
        )
        assert result.classification is RestartRecoveryClass.UNKNOWN_RECONCILE
        assert result.checkpoint_repaired is True
        repaired = reopened_checkpoints.load(request.run_id)
        assert repaired.run.state is RunState.FAILED
        assert repaired.steps[0].state is StepState.UNKNOWN
        assert reopened_approval.get(pending.approval_ref).status is ApprovalStatus.APPROVED
        assert adapter.calls == []
    finally:
        reopened_recovery.close()
        reopened_approval._store.close()
        reopened_checkpoints.close()



def test_e4_process_crash_after_succeeded_commit_repairs_checkpoint_without_replay(tmp_path):
    case = make_case(tmp_path)
    marker_path, request, pending, record = _run_e4_process_crash(
        tmp_path, case, "after_terminal_commit_before_checkpoint",
    )
    assert Path(marker_path).read_text(encoding="utf-8").splitlines() == ["invoked"]

    recovery, approval, checkpoints = _reopen_e4_stores(tmp_path)
    try:
        # D3 terminal success is durable while H002 still reflects RUNNING.
        assert recovery.get(pending.recovery_record_id).state is PreparedCallState.SUCCEEDED
        assert approval.get(pending.approval_ref).status is ApprovalStatus.CONSUMED
        interrupted = checkpoints.load(request.run_id)
        assert interrupted.run.state is RunState.RUNNING
        assert interrupted.steps[0].state is StepState.RUNNING

        reconciler = RestartRecoveryReconciler(
            recovery_store=recovery, approval_service=approval,
            checkpoint_store=checkpoints,
        )
        repaired = reconciler.reconcile(
            pending.recovery_record_id, request.tool_request,
            tool_spec_digest=record.tool_spec_digest,
            policy_version="policy:e2:v1",
        )
        assert repaired.classification is RestartRecoveryClass.SUCCEEDED
        assert repaired.checkpoint_repaired is True
        final_checkpoint = checkpoints.load(request.run_id)
        assert final_checkpoint.run.state is RunState.SUCCEEDED
        assert final_checkpoint.steps[0].state is StepState.SUCCEEDED
    finally:
        recovery.close()
        approval._store.close()
        checkpoints.close()

    # Reopening a runtime and attempting continuation cannot replay the side effect.
    replay_adapter = _ProcessMarkerAdapter(marker_path)
    replay_runtime, _, replay_recovery, replay_checkpoints, _ = _make_independent_runtime(
        tmp_path, replay_adapter,
    )
    with pytest.raises(ToolRuntimePolicyError, match="not an eligible unclaimed restart candidate"):
        replay_runtime.resume_approved(
            request, recovery_record_id=pending.recovery_record_id,
            tool_spec_digest=record.tool_spec_digest,
            policy_version="policy:e2:v1",
            authorize_restart=lambda submitted: True,
        )
    assert Path(marker_path).read_text(encoding="utf-8").splitlines() == ["invoked"]
    replay_recovery.close()
    replay_runtime.approval_service._store.close()
    replay_checkpoints.close()

@pytest.mark.parametrize("step_layout", ["conflicting", "missing", "duplicate"])
def test_terminal_recovery_checkpoint_shape_conflicts_fail_closed_without_overwrite(tmp_path, step_layout):
    case = make_case(tmp_path)
    _, approval, adapter, _, recovery, checkpoints, request, pending, record, _ = case
    approval.approve(pending.approval_ref, approver_ref="approver:1")
    recovery.transition(
        pending.recovery_record_id, expected_version=2,
        new_state=PreparedCallState.APPROVED, reason_code="approved",
    )
    recovery.transition(
        pending.recovery_record_id, expected_version=3,
        new_state=PreparedCallState.EXECUTION_CLAIMED, reason_code="claimed",
    )
    _consume_approval_for_case(case)
    recovery.transition(
        pending.recovery_record_id, expected_version=4,
        new_state=PreparedCallState.SUCCEEDED, reason_code="adapter_succeeded",
    )
    _move_checkpoint_to_running(case)

    checkpoint = checkpoints.load(request.run_id)
    failed_run = transition_run(
        checkpoint.run, RunState.FAILED, actor="test",
        reason="contradictory_terminal_fixture",
        expected_version=checkpoint.run.version,
    )
    failed_step = transition_step(
        checkpoint.steps[0], StepState.FAILED, actor="test",
        reason="contradictory_terminal_fixture",
        expected_version=checkpoint.steps[0].version,
    )
    if step_layout == "missing":
        malformed_steps = ()
    elif step_layout == "duplicate":
        malformed_steps = (failed_step, failed_step)
    else:
        malformed_steps = (failed_step,)
    checkpoints.save(
        replace(
            checkpoint, run=failed_run, steps=malformed_steps,
            checkpoint_version=checkpoint.checkpoint_version + 1,
        ),
        expected_version=checkpoint.checkpoint_version,
    )
    before = checkpoints.load(request.run_id)

    if step_layout in {"missing", "duplicate"}:
        # Invalid checkpoint identity is rejected before terminal-state repair.
        # This is fail-closed: preserve the malformed durable checkpoint and
        # never invoke the adapter.
        with pytest.raises(RestartBindingError, match="H002 checkpoint identity"):
            reconcile(case)
        after = checkpoints.load(request.run_id)
        assert after == before
        assert adapter.calls == []
        return

    result = reconcile(case)
    after = checkpoints.load(request.run_id)
    assert result.classification is RestartRecoveryClass.CONFLICT
    assert result.reason_code == "terminal_recovery_checkpoint_state_mismatch"
    assert result.checkpoint_repaired is False
    assert after == before
    assert adapter.calls == []



def test_e4_reconciler_preserves_concurrent_reconciled_record_without_checkpoint_repair(tmp_path):
    case = make_case(tmp_path)
    _, approval, adapter, _, recovery, checkpoints, request, pending, record, _ = case
    approval.approve(pending.approval_ref, approver_ref="approver:1")
    recovery.transition(
        pending.recovery_record_id, expected_version=2,
        new_state=PreparedCallState.APPROVED, reason_code="approved",
    )
    recovery.transition(
        pending.recovery_record_id, expected_version=3,
        new_state=PreparedCallState.EXECUTION_CLAIMED, reason_code="claimed",
    )
    _consume_approval_for_case(case)
    _move_checkpoint_to_running(case)
    checkpoint_before = checkpoints.load(request.run_id)

    class ConcurrentReconciledRecoveryStore:
        def get(self, record_id):
            return recovery.get(record_id)

        def transition(self, record_id, *, expected_version, new_state, reason_code):
            if new_state is PreparedCallState.UNKNOWN:
                unknown = recovery.transition(
                    record_id, expected_version=expected_version,
                    new_state=PreparedCallState.UNKNOWN,
                    reason_code="concurrent_reconciler_marked_unknown",
                )
                recovery.reconcile_unknown(
                    record_id, expected_version=unknown.version,
                    attestation=_test_attestation(unknown),
                )
                raise RecoveryVersionConflict("injected concurrent reconciliation")
            return recovery.transition(
                record_id, expected_version=expected_version,
                new_state=new_state, reason_code=reason_code,
            )

    reconciler = RestartRecoveryReconciler(
        recovery_store=ConcurrentReconciledRecoveryStore(),
        approval_service=approval, checkpoint_store=checkpoints,
    )
    result = reconciler.reconcile(
        pending.recovery_record_id, request.tool_request,
        tool_spec_digest=record.tool_spec_digest, policy_version="policy:e2:v1",
    )

    assert result.classification is RestartRecoveryClass.RECONCILED
    assert result.reason_code == "reconciled_record_is_terminal_checkpoint_outcome_not_persisted"
    assert result.recovery_state is PreparedCallState.RECONCILED
    assert result.approval_status is ApprovalStatus.CONSUMED
    assert result.checkpoint_repaired is False
    assert recovery.get(pending.recovery_record_id).state is PreparedCallState.RECONCILED
    assert checkpoints.load(request.run_id) == checkpoint_before
    assert adapter.calls == []


@pytest.mark.parametrize(
    "approval_status",
    [
        ApprovalStatus.PENDING,
        ApprovalStatus.APPROVED,
        ApprovalStatus.REVOKED,
        ApprovalStatus.EXPIRED,
    ],
)
def test_e4_reconciled_recovery_requires_consumed_approval(tmp_path, approval_status):
    case = make_case(tmp_path)
    _, approval, adapter, _, recovery, checkpoints, request, pending, record, _ = case
    approval.approve(pending.approval_ref, approver_ref="approver:1")
    recovery.transition(
        pending.recovery_record_id, expected_version=2,
        new_state=PreparedCallState.APPROVED, reason_code="approved",
    )
    recovery.transition(
        pending.recovery_record_id, expected_version=3,
        new_state=PreparedCallState.EXECUTION_CLAIMED, reason_code="claimed",
    )
    _consume_approval_for_case(case)
    recovery.transition(
        pending.recovery_record_id, expected_version=4,
        new_state=PreparedCallState.UNKNOWN, reason_code="interrupted",
    )
    unknown = recovery.get(pending.recovery_record_id)
    recovery.reconcile_unknown(
        pending.recovery_record_id, expected_version=unknown.version,
        attestation=_test_attestation(unknown),
    )
    checkpoint_before = checkpoints.load(request.run_id)
    actual_approval = approval.get(pending.approval_ref)
    mismatched_approval = replace(actual_approval, status=approval_status)

    class MismatchedApprovalService:
        def get(self, approval_ref):
            assert approval_ref == pending.approval_ref
            return mismatched_approval

        def expire_if_due(self, approval_ref):
            assert approval_ref == pending.approval_ref
            return mismatched_approval

    reconciler = RestartRecoveryReconciler(
        recovery_store=recovery,
        approval_service=MismatchedApprovalService(),
        checkpoint_store=checkpoints,
    )
    result = reconciler.reconcile(
        pending.recovery_record_id, request.tool_request,
        tool_spec_digest=record.tool_spec_digest, policy_version="policy:e2:v1",
    )

    assert result.classification is RestartRecoveryClass.CONFLICT
    assert result.reason_code == "reconciled_record_requires_matching_consumed_approval"
    assert result.recovery_state is PreparedCallState.RECONCILED
    assert result.approval_status is approval_status
    assert result.checkpoint_repaired is False
    assert checkpoints.load(request.run_id) == checkpoint_before
    assert recovery.get(pending.recovery_record_id).state is PreparedCallState.RECONCILED
    assert adapter.calls == []

def test_e4_reconciled_recovery_rejects_consumed_but_wrong_approval_binding(tmp_path):
    case = make_case(tmp_path)
    _, approval, adapter, _, recovery, checkpoints, request, pending, record, _ = case
    approval.approve(pending.approval_ref, approver_ref="approver:1")
    recovery.transition(
        pending.recovery_record_id, expected_version=2,
        new_state=PreparedCallState.APPROVED, reason_code="approved",
    )
    recovery.transition(
        pending.recovery_record_id, expected_version=3,
        new_state=PreparedCallState.EXECUTION_CLAIMED, reason_code="claimed",
    )
    _consume_approval_for_case(case)
    recovery.transition(
        pending.recovery_record_id, expected_version=4,
        new_state=PreparedCallState.UNKNOWN, reason_code="interrupted",
    )
    unknown = recovery.get(pending.recovery_record_id)
    recovery.reconcile_unknown(
        pending.recovery_record_id, expected_version=unknown.version,
        attestation=_test_attestation(unknown),
    )
    checkpoint_before = checkpoints.load(request.run_id)
    actual_approval = approval.get(pending.approval_ref)
    assert actual_approval.status is ApprovalStatus.CONSUMED
    mismatched_approval = replace(actual_approval, decision_ref="decision:other")

    class MismatchedApprovalService:
        def get(self, approval_ref):
            assert approval_ref == pending.approval_ref
            return mismatched_approval

        def expire_if_due(self, approval_ref):
            assert approval_ref == pending.approval_ref
            return mismatched_approval

    reconciler = RestartRecoveryReconciler(
        recovery_store=recovery,
        approval_service=MismatchedApprovalService(),
        checkpoint_store=checkpoints,
    )
    result = reconciler.reconcile(
        pending.recovery_record_id, request.tool_request,
        tool_spec_digest=record.tool_spec_digest, policy_version="policy:e2:v1",
    )

    assert result.classification is RestartRecoveryClass.CONFLICT
    assert result.reason_code == "reconciled_record_requires_matching_consumed_approval"
    assert result.recovery_state is PreparedCallState.RECONCILED
    assert result.approval_status is ApprovalStatus.CONSUMED
    assert result.checkpoint_repaired is False
    assert checkpoints.load(request.run_id) == checkpoint_before
    assert recovery.get(pending.recovery_record_id).state is PreparedCallState.RECONCILED
    assert adapter.calls == []

