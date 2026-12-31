import multiprocessing
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
import sqlite3
from dataclasses import replace
from datetime import datetime, timedelta, timezone

import pytest

from aios_harness.contracts import SideEffectClass
from aios_harness.gateway import (
    PermissionDecision, PermissionEffect, PermissionRequest,
)
from aios_harness.approval import (
    ApprovalActorAuthorizer, ApprovalAuthorizationDenied, ApprovalError,
    ApprovalEventType, ApprovalExpired, ApprovalNotFound, ApprovalRecord,
    ApprovalVersionConflict,
    ApprovalService, ApprovalStateError, ApprovalStatus, InMemoryApprovalStore,
    SQLiteApprovalStore,
    SelfApprovalDenied,
)


NOW = datetime(2026, 12, 28, 5, 0, tzinfo=timezone.utc)


class Authorizer:
    def can_approve(self, actor_ref, record):
        return actor_ref == "manager:1"

    def can_revoke(self, actor_ref, record):
        return actor_ref == "admin:1"


class DenyAuthorizer:
    def can_approve(self, actor_ref, record):
        return False

    def can_revoke(self, actor_ref, record):
        return False


def make_permission_request(**overrides):
    values = dict(
        task_id="task:1",
        plan_id="plan:1",
        plan_version=3,
        step_id="step:7",
        actor_ref="requester:1",
        scope="project:1",
        tool_name="crm",
        tool_version="v1",
        action="update_customer",
        resource_ref="customer:42",
        side_effect_class=SideEffectClass.CONSEQUENTIAL,
        arguments_digest="a" * 64,
    )
    values.update(overrides)
    return PermissionRequest(**values)


def make_decision(request, effect=PermissionEffect.REQUIRE_APPROVAL):
    return PermissionDecision(
        decision_ref="decision:1",
        effect=effect,
        reason_code="APPROVAL_REQUIRED",
        request_digest=request.request_digest,
        plan_id=request.plan_id,
        plan_version=request.plan_version,
        actor_ref=request.actor_ref,
        scope=request.scope,
        tool_name=request.tool_name,
        action=request.action,
        resource_ref=request.resource_ref,
    )


def make_service(authorizer=None, **kwargs):
    return ApprovalService(authorizer or Authorizer(), **kwargs)


def create_pending(service=None, *, ttl_seconds=300):
    service = service or make_service()
    request = make_permission_request()
    decision = make_decision(request)
    record = service.create_request(
        request, decision, requested_by=request.actor_ref,
        ttl_seconds=ttl_seconds, at=NOW,
    )
    return service, request, decision, record


def _consume_approval_in_process(db_path, approval_ref, request, decision, start_event, result_queue):
    store = SQLiteApprovalStore(db_path)
    service = make_service(store=store)
    try:
        if not start_event.wait(timeout=10):
            raise TimeoutError("approval consume worker start timed out")
        result = service.verify(
            approval_ref, request, decision, at=NOW + timedelta(seconds=2)
        )
        result_queue.put(("consume", result))
    finally:
        store.close()


def _revoke_approval_in_process(db_path, approval_ref, start_event, result_queue):
    store = SQLiteApprovalStore(db_path)
    service = make_service(store=store)
    try:
        if not start_event.wait(timeout=10):
            raise TimeoutError("approval revoke worker start timed out")
        try:
            record = service.revoke(
                approval_ref, actor_ref="admin:1", at=NOW + timedelta(seconds=2)
            )
            result_queue.put(("revoke", "success", record.status.value))
        except (ApprovalStateError, ApprovalVersionConflict) as exc:
            result_queue.put(("revoke", "rejected", type(exc).__name__))
    finally:
        store.close()



def _verify_approval_at_in_process(
    db_path, approval_ref, request, decision, verify_at, start_event, result_queue,
):
    store = SQLiteApprovalStore(db_path)
    service = make_service(store=store)
    try:
        if not start_event.wait(timeout=10):
            raise TimeoutError("approval verification worker start timed out")
        result = service.verify(approval_ref, request, decision, at=verify_at)
        result_queue.put((verify_at, result))
    finally:
        store.close()


def test_create_request_persists_exact_action_binding_and_audit_event():
    service, request, decision, record = create_pending()
    assert record.status is ApprovalStatus.PENDING
    assert record.permission_request == request
    assert record.decision_ref == decision.decision_ref
    assert record.expires_at == NOW + timedelta(seconds=300)
    events = service.events(record.approval_ref)
    assert [event.event_type for event in events] == [ApprovalEventType.CREATED]
    assert events[0].binding_digest == request.request_digest


def test_only_require_approval_decisions_can_create_requests():
    service = make_service()
    request = make_permission_request()
    with pytest.raises(ApprovalStateError, match="REQUIRE_APPROVAL"):
        service.create_request(
            request, make_decision(request, PermissionEffect.ALLOW),
            requested_by=request.actor_ref, at=NOW,
        )


def test_requester_must_match_authenticated_task_actor():
    service = make_service()
    request = make_permission_request()
    with pytest.raises(ApprovalStateError, match="authenticated task actor"):
        service.create_request(
            request, make_decision(request), requested_by="other-user", at=NOW,
        )


def test_approval_decision_must_match_plan_actor_scope_and_arguments():
    service = make_service()
    request = make_permission_request()
    decision = replace(make_decision(request), plan_version=99)
    with pytest.raises(ApprovalStateError, match="does not bind"):
        service.create_request(request, decision, requested_by=request.actor_ref, at=NOW)


def test_ttl_must_be_positive_and_below_configured_maximum():
    service = make_service(max_ttl_seconds=120, default_ttl_seconds=60)
    request = make_permission_request()
    decision = make_decision(request)
    with pytest.raises(ValueError, match="finite and positive"):
        service.create_request(request, decision, requested_by=request.actor_ref, ttl_seconds=0, at=NOW)
    with pytest.raises(ValueError, match="max_ttl_seconds"):
        service.create_request(request, decision, requested_by=request.actor_ref, ttl_seconds=121, at=NOW)


def test_self_approval_is_denied_by_default():
    service, _, _, record = create_pending()
    with pytest.raises(SelfApprovalDenied):
        service.approve(record.approval_ref, approver_ref="requester:1", at=NOW + timedelta(seconds=1))
    assert service.get(record.approval_ref).status is ApprovalStatus.PENDING


def test_unauthorized_approver_fails_closed():
    service, _, _, record = create_pending(make_service(authorizer=DenyAuthorizer()))
    with pytest.raises(ApprovalAuthorizationDenied):
        service.approve(record.approval_ref, approver_ref="manager:1", at=NOW + timedelta(seconds=1))
    assert service.get(record.approval_ref).status is ApprovalStatus.PENDING


def test_approve_then_verify_exact_request_consumes_approval_once():
    service, request, decision, record = create_pending()
    approved = service.approve(record.approval_ref, approver_ref="manager:1", at=NOW + timedelta(seconds=1))
    assert approved.status is ApprovalStatus.APPROVED
    assert approved.approved_by == "manager:1"
    assert service.verify(
        record.approval_ref, request, decision, at=NOW + timedelta(seconds=2)
    ) is True
    assert service.get(record.approval_ref).status is ApprovalStatus.CONSUMED
    assert service.verify(
        record.approval_ref, request, decision, at=NOW + timedelta(seconds=3)
    ) is False
    assert [e.event_type for e in service.events(record.approval_ref)] == [
        ApprovalEventType.CREATED, ApprovalEventType.APPROVED,
        ApprovalEventType.CONSUMED, ApprovalEventType.VERIFICATION_DENIED,
    ]


def test_verification_rejects_material_request_changes_without_consuming():
    service, request, decision, record = create_pending()
    service.approve(record.approval_ref, approver_ref="manager:1", at=NOW + timedelta(seconds=1))
    changed = replace(request, plan_version=request.plan_version + 1)
    assert service.verify(
        record.approval_ref, changed, decision, at=NOW + timedelta(seconds=2)
    ) is False
    assert service.get(record.approval_ref).status is ApprovalStatus.APPROVED
    assert service.verify(
        record.approval_ref, request, decision, at=NOW + timedelta(seconds=3)
    ) is True


def test_expired_pending_request_cannot_be_approved():
    service, _, _, record = create_pending(ttl_seconds=10)
    with pytest.raises(ApprovalExpired):
        service.approve(record.approval_ref, approver_ref="manager:1", at=NOW + timedelta(seconds=10))
    assert service.get(record.approval_ref).status is ApprovalStatus.EXPIRED
    assert service.events(record.approval_ref)[-1].event_type is ApprovalEventType.EXPIRED


def test_approved_request_expires_before_gateway_verification():
    service, request, decision, record = create_pending(ttl_seconds=10)
    service.approve(record.approval_ref, approver_ref="manager:1", at=NOW + timedelta(seconds=1))
    assert service.verify(
        record.approval_ref, request, decision, at=NOW + timedelta(seconds=10)
    ) is False
    assert service.get(record.approval_ref).status is ApprovalStatus.EXPIRED


def test_rejected_request_cannot_be_verified():
    service, request, decision, record = create_pending()
    rejected = service.reject(
        record.approval_ref, approver_ref="manager:1",
        reason_code="business_policy_rejected", at=NOW + timedelta(seconds=1),
    )
    assert rejected.status is ApprovalStatus.REJECTED
    assert service.verify(record.approval_ref, request, decision, at=NOW + timedelta(seconds=2)) is False


def test_revoked_approval_cannot_be_verified():
    service, request, decision, record = create_pending()
    service.approve(record.approval_ref, approver_ref="manager:1", at=NOW + timedelta(seconds=1))
    revoked = service.revoke(
        record.approval_ref, actor_ref="admin:1",
        reason_code="plan_changed", at=NOW + timedelta(seconds=2),
    )
    assert revoked.status is ApprovalStatus.REVOKED
    assert service.verify(record.approval_ref, request, decision, at=NOW + timedelta(seconds=3)) is False


def test_missing_approval_returns_false_and_missing_record_lookup_raises():
    service = make_service()
    request = make_permission_request()
    decision = make_decision(request)
    assert service.verify("approval:missing", request, decision, at=NOW) is False
    with pytest.raises(ApprovalNotFound):
        service.get("approval:missing")


def test_concurrent_verification_is_single_use():
    service, request, decision, record = create_pending()
    service.approve(record.approval_ref, approver_ref="manager:1", at=NOW + timedelta(seconds=1))
    def verify_once(_):
        return service.verify(record.approval_ref, request, decision, at=NOW + timedelta(seconds=2))
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(verify_once, range(2)))
    assert sorted(results) == [False, True]
    assert service.get(record.approval_ref).status is ApprovalStatus.CONSUMED
    consumed = [e for e in service.events(record.approval_ref) if e.event_type is ApprovalEventType.CONSUMED]
    assert len(consumed) == 1


def test_audit_events_are_append_only_and_versioned():
    service, _, _, record = create_pending()
    service.approve(record.approval_ref, approver_ref="manager:1", at=NOW + timedelta(seconds=1))
    service.revoke(record.approval_ref, actor_ref="admin:1", at=NOW + timedelta(seconds=2))
    events = service.events(record.approval_ref)
    assert [event.record_version for event in events] == [0, 1, 2]
    assert [event.event_type for event in events] == [
        ApprovalEventType.CREATED, ApprovalEventType.APPROVED, ApprovalEventType.REVOKED
    ]


def test_invalid_state_transitions_are_rejected():
    service, _, _, record = create_pending()
    service.reject(record.approval_ref, approver_ref="manager:1", at=NOW + timedelta(seconds=1))
    with pytest.raises(ApprovalStateError):
        service.approve(record.approval_ref, approver_ref="manager:1", at=NOW + timedelta(seconds=2))


def test_store_compare_and_set_rejects_stale_version():
    service, _, _, record = create_pending()
    approved = service.approve(record.approval_ref, approver_ref="manager:1", at=NOW + timedelta(seconds=1))
    store = service._store
    with pytest.raises(ApprovalVersionConflict):
        store.transition(
            record.approval_ref, expected_version=0, updated=approved,
            event=service.events(record.approval_ref)[-1],
        )


def test_service_requires_authorizer_and_valid_configuration():
    with pytest.raises(ValueError):
        ApprovalService(None)
    with pytest.raises(ValueError):
        ApprovalService(Authorizer(), max_ttl_seconds=float("inf"))
    with pytest.raises(ValueError):
        ApprovalService(Authorizer(), max_ttl_seconds=30, default_ttl_seconds=60)


def test_sqlite_store_persists_approval_and_audit_across_service_restart(tmp_path):
    database = tmp_path / "approval-ledger.sqlite3"
    store = SQLiteApprovalStore(database)
    service, request, decision, record = create_pending(
        make_service(store=store)
    )
    service.approve(record.approval_ref, approver_ref="manager:1", at=NOW + timedelta(seconds=1))
    store.close()

    reopened = SQLiteApprovalStore(database)
    restarted_service = make_service(store=reopened)
    assert restarted_service.get(record.approval_ref).status is ApprovalStatus.APPROVED
    assert restarted_service.verify(
        record.approval_ref, request, decision, at=NOW + timedelta(seconds=2)
    ) is True
    assert restarted_service.get(record.approval_ref).status is ApprovalStatus.CONSUMED
    assert [event.event_type for event in restarted_service.events(record.approval_ref)] == [
        ApprovalEventType.CREATED, ApprovalEventType.APPROVED, ApprovalEventType.CONSUMED,
    ]
    reopened.close()


def test_sqlite_store_serializes_concurrent_single_use_verification(tmp_path):
    database = tmp_path / "approval-race.sqlite3"
    store_a = SQLiteApprovalStore(database)
    store_b = SQLiteApprovalStore(database)
    service_a, request, decision, record = create_pending(make_service(store=store_a))
    service_a.approve(record.approval_ref, approver_ref="manager:1", at=NOW + timedelta(seconds=1))
    service_b = make_service(store=store_b)

    with ThreadPoolExecutor(max_workers=2) as pool:
        outcomes = list(pool.map(
            lambda service: service.verify(
                record.approval_ref, request, decision, at=NOW + timedelta(seconds=2)
            ),
            (service_a, service_b),
        ))

    assert sorted(outcomes) == [False, True]
    assert service_a.get(record.approval_ref).status is ApprovalStatus.CONSUMED
    assert sum(event.event_type is ApprovalEventType.CONSUMED
               for event in service_a.events(record.approval_ref)) == 1
    store_a.close()
    store_b.close()


def test_sqlite_audit_events_are_append_only_at_database_layer(tmp_path):
    database = tmp_path / "approval-audit.sqlite3"
    approval_store = SQLiteApprovalStore(database)
    _, _, _, record = create_pending(make_service(store=approval_store))
    approval_store.close()
    connection = sqlite3.connect(database)
    with pytest.raises(sqlite3.IntegrityError, match="append-only"):
        connection.execute(
            "UPDATE approval_events SET event_json = '{}' WHERE approval_ref = ?",
            (record.approval_ref,),
        )
    connection.rollback()
    with pytest.raises(sqlite3.IntegrityError, match="append-only"):
        connection.execute(
            "DELETE FROM approval_events WHERE approval_ref = ?",
            (record.approval_ref,),
        )
    connection.rollback()
    connection.close()


def test_sqlite_revoke_races_with_single_use_consumption_across_connections(tmp_path):
    database = tmp_path / "approval-revoke-consume-race.sqlite3"
    store_a = SQLiteApprovalStore(database)
    store_b = SQLiteApprovalStore(database)
    service_a, request, decision, record = create_pending(make_service(store=store_a))
    service_a.approve(record.approval_ref, approver_ref="manager:1", at=NOW + timedelta(seconds=1))
    service_b = make_service(store=store_b)
    gate = Barrier(2)

    def consume():
        gate.wait(timeout=10)
        return service_a.verify(
            record.approval_ref, request, decision, at=NOW + timedelta(seconds=2)
        )

    def revoke():
        gate.wait(timeout=10)
        try:
            return service_b.revoke(
                record.approval_ref, actor_ref="admin:1", at=NOW + timedelta(seconds=2)
            )
        except (ApprovalStateError, ApprovalVersionConflict) as exc:
            return exc

    try:
        with ThreadPoolExecutor(max_workers=2) as pool:
            consume_future = pool.submit(consume)
            revoke_future = pool.submit(revoke)
            consumed = consume_future.result(timeout=15)
            revoked = revoke_future.result(timeout=15)

        final = service_a.get(record.approval_ref)
        terminal_events = [
            event for event in service_a.events(record.approval_ref)
            if event.event_type in {ApprovalEventType.CONSUMED, ApprovalEventType.REVOKED}
        ]
        assert len(terminal_events) == 1
        if final.status is ApprovalStatus.CONSUMED:
            assert consumed is True
            assert isinstance(revoked, (ApprovalStateError, ApprovalVersionConflict))
            assert terminal_events[0].event_type is ApprovalEventType.CONSUMED
        else:
            assert final.status is ApprovalStatus.REVOKED
            assert consumed is False
            assert not isinstance(revoked, Exception)
            assert revoked.status is ApprovalStatus.REVOKED
            assert terminal_events[0].event_type is ApprovalEventType.REVOKED
    finally:
        store_a.close()
        store_b.close()


def test_sqlite_revoke_races_with_single_use_consumption_across_processes(tmp_path):
    database = tmp_path / "approval-revoke-consume-process-race.sqlite3"
    store = SQLiteApprovalStore(database)
    service, request, decision, record = create_pending(make_service(store=store))
    service.approve(
        record.approval_ref, approver_ref="manager:1", at=NOW + timedelta(seconds=1)
    )
    store.close()

    context = multiprocessing.get_context("spawn")
    start_event = context.Event()
    result_queue = context.Queue()
    processes = [
        context.Process(
            target=_consume_approval_in_process,
            args=(str(database), record.approval_ref, request, decision, start_event, result_queue),
        ),
        context.Process(
            target=_revoke_approval_in_process,
            args=(str(database), record.approval_ref, start_event, result_queue),
        ),
    ]
    for process in processes:
        process.start()
    start_event.set()

    results = [result_queue.get(timeout=20) for _ in processes]
    for process in processes:
        process.join(timeout=20)
        if process.is_alive():
            process.terminate()
            process.join(timeout=5)
            pytest.fail("approval race worker did not exit")
        assert process.exitcode == 0

    consumed = next(result[1] for result in results if result[0] == "consume")
    revoked = next(result[1:] for result in results if result[0] == "revoke")

    reopened = SQLiteApprovalStore(database)
    final_service = make_service(store=reopened)
    try:
        final = final_service.get(record.approval_ref)
        terminal_events = [
            event for event in final_service.events(record.approval_ref)
            if event.event_type in {ApprovalEventType.CONSUMED, ApprovalEventType.REVOKED}
        ]
        assert len(terminal_events) == 1
        if final.status is ApprovalStatus.CONSUMED:
            assert consumed is True
            assert revoked[0] == "rejected"
            assert terminal_events[0].event_type is ApprovalEventType.CONSUMED
        else:
            assert final.status is ApprovalStatus.REVOKED
            assert consumed is False
            assert revoked == ("success", ApprovalStatus.REVOKED.value)
            assert terminal_events[0].event_type is ApprovalEventType.REVOKED
    finally:
        reopened.close()


def test_sqlite_expiry_races_with_single_use_consumption_across_processes(tmp_path):
    database = tmp_path / "approval-expiry-consume-process-race.sqlite3"
    store = SQLiteApprovalStore(database)
    service, request, decision, record = create_pending(make_service(store=store))
    service.approve(
        record.approval_ref, approver_ref="manager:1", at=NOW + timedelta(seconds=1)
    )
    store.close()

    context = multiprocessing.get_context("spawn")
    start_event = context.Event()
    result_queue = context.Queue()
    verify_times = (NOW + timedelta(seconds=2), NOW + timedelta(seconds=300))
    processes = [
        context.Process(
            target=_verify_approval_at_in_process,
            args=(
                str(database), record.approval_ref, request, decision,
                verify_at, start_event, result_queue,
            ),
        )
        for verify_at in verify_times
    ]
    for process in processes:
        process.start()
    start_event.set()

    results = [result_queue.get(timeout=20) for _ in processes]
    for process in processes:
        process.join(timeout=20)
        if process.is_alive():
            process.terminate()
            process.join(timeout=5)
            pytest.fail("approval expiry race worker did not exit")
        assert process.exitcode == 0

    outcomes = {verify_at: result for verify_at, result in results}
    reopened = SQLiteApprovalStore(database)
    final_service = make_service(store=reopened)
    try:
        final = final_service.get(record.approval_ref)
        terminal_events = [
            event for event in final_service.events(record.approval_ref)
            if event.event_type in {ApprovalEventType.CONSUMED, ApprovalEventType.EXPIRED}
        ]
        assert len(terminal_events) == 1
        if final.status is ApprovalStatus.CONSUMED:
            assert outcomes[NOW + timedelta(seconds=2)] is True
            assert outcomes[NOW + timedelta(seconds=300)] is False
            assert terminal_events[0].event_type is ApprovalEventType.CONSUMED
        else:
            assert final.status is ApprovalStatus.EXPIRED
            assert outcomes[NOW + timedelta(seconds=2)] is False
            assert outcomes[NOW + timedelta(seconds=300)] is False
            assert terminal_events[0].event_type is ApprovalEventType.EXPIRED
    finally:
        reopened.close()
