from datetime import datetime, timedelta, timezone
import hashlib
import json
import sqlite3

import pytest

from aios_harness.recovery import (
    HMACSHA256RecordProtector,
    PreparedCallRecoveryRecord,
    PreparedCallState,
    ReconciliationAttestation,
    ReconciliationDisposition,
    RecoveryIntegrityError,
    RecoveryProtectionError,
    RecoveryTransitionError,
    RecoveryVersionConflict,
    SQLitePreparedCallRecoveryStore,
)


def record(**updates):
    now = datetime.now(timezone.utc).isoformat()
    binding = {
        "task_id": "task:1", "plan_id": "plan:1", "plan_version": 1,
        "step_id": "step:1", "actor_ref": "actor:1", "scope": "tenant:1",
        "tool_name": "crm", "tool_version": "v1", "action": "update",
        "resource_ref": "customer:1", "side_effect_class": "consequential",
        "arguments_digest": "a" * 64,
    }
    request_digest = hashlib.sha256(json.dumps(
        binding, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")).hexdigest()
    values = dict(
        record_id="prepared:1", run_id="run:1", task_id="task:1",
        plan_id="plan:1", plan_version=1, step_id="step:1",
        actor_ref="actor:1", scope="tenant:1", tool_name="crm",
        tool_version="v1", action="update", resource_ref="customer:1",
        tool_spec_digest="c" * 64, argument_digest="a" * 64,
        idempotency_key_digest=None, side_effect_class="consequential",
        decision_ref="decision:1", decision_effect="require_approval",
        decision_reason_code="approval_required",
        decision_request_digest=request_digest, approval_ref=None,
        policy_version="policy:v1", state=PreparedCallState.PREPARED,
        version=1, created_at=now, updated_at=now,
    )
    values.update(updates)
    return PreparedCallRecoveryRecord(**values)



class _TestReconciliationVerifier:
    def verify(self, attestation, record, *, now):
        return attestation.signature == b"test-only-signature"


def _test_attestation(record):
    issued = datetime.now(timezone.utc)
    return ReconciliationAttestation(
        attestation_id=f"test-attestation:{record.record_id}",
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


def store(tmp_path, name="recovery.db", key=b"k" * 32):
    return SQLitePreparedCallRecoveryStore(
        str(tmp_path / name), protector=HMACSHA256RecordProtector(key),
        reconciliation_verifier=_TestReconciliationVerifier(),
    )


def test_protector_requires_host_key_of_at_least_32_bytes():
    with pytest.raises(RecoveryProtectionError):
        HMACSHA256RecordProtector(b"short")


def test_store_requires_explicit_protector(tmp_path):
    with pytest.raises(RecoveryProtectionError):
        SQLitePreparedCallRecoveryStore(str(tmp_path / "x.db"), protector=None)


def test_create_cannot_skip_prepared_and_approval_states(tmp_path):
    with store(tmp_path) as db:
        with pytest.raises(ValueError):
            db.create(record(state=PreparedCallState.APPROVED))
        with pytest.raises(ValueError):
            db.create(record(state=PreparedCallState.EXECUTION_CLAIMED))


def test_create_get_and_transition_are_authenticated_and_versioned(tmp_path):
    with store(tmp_path) as db:
        original = record()
        db.create(original)
        assert db.get(original.record_id) == original
        waiting = db.transition(
            original.record_id, expected_version=1,
            new_state=PreparedCallState.AWAITING_APPROVAL,
            reason_code="approval_requested", approval_ref="approval:1",
        )
        assert waiting.version == 2
        assert waiting.approval_ref == "approval:1"
        approved = db.transition(
            original.record_id, expected_version=2,
            new_state=PreparedCallState.APPROVED, reason_code="approved",
        )
        assert approved.version == 3
        assert db.get(original.record_id) == approved


def test_stale_version_and_illegal_transition_fail_closed(tmp_path):
    with store(tmp_path) as db:
        db.create(record())
        db.transition(
            "prepared:1", expected_version=1,
            new_state=PreparedCallState.AWAITING_APPROVAL,
            reason_code="approval_requested", approval_ref="approval:1",
        )
        with pytest.raises(RecoveryVersionConflict):
            db.transition(
                "prepared:1", expected_version=1,
                new_state=PreparedCallState.ABORTED, reason_code="stale",
            )
        with pytest.raises(RecoveryTransitionError):
            db.transition(
                "prepared:1", expected_version=2,
                new_state=PreparedCallState.SUCCEEDED, reason_code="illegal",
            )


def test_claim_must_precede_terminal_result_and_unknown_only_reconciles(tmp_path):
    with store(tmp_path) as db:
        db.create(record())
        waiting = db.transition(
            "prepared:1", expected_version=1,
            new_state=PreparedCallState.AWAITING_APPROVAL,
            reason_code="approval_requested", approval_ref="approval:1",
        )
        approved = db.transition(
            "prepared:1", expected_version=waiting.version,
            new_state=PreparedCallState.APPROVED, reason_code="approved",
        )
        claimed = db.transition(
            "prepared:1", expected_version=approved.version,
            new_state=PreparedCallState.EXECUTION_CLAIMED, reason_code="claim",
        )
        unknown = db.transition(
            "prepared:1", expected_version=claimed.version,
            new_state=PreparedCallState.UNKNOWN, reason_code="crash_window",
        )
        reconciled = db.reconcile_unknown(
            "prepared:1", expected_version=unknown.version,
            attestation=_test_attestation(unknown),
        )
        assert reconciled.state is PreparedCallState.RECONCILED
        with pytest.raises(RecoveryTransitionError):
            db.transition(
                "prepared:1", expected_version=reconciled.version,
                new_state=PreparedCallState.EXECUTION_CLAIMED, reason_code="replay",
            )


def test_payload_tampering_is_detected_before_record_is_returned(tmp_path):
    path = str(tmp_path / "tamper.db")
    with store(tmp_path, "tamper.db") as db:
        db.create(record())
    raw = sqlite3.connect(path)
    raw.execute(
        "UPDATE prepared_call_recovery SET payload_json = replace(payload_json, 'actor:1', 'actor:2') WHERE record_id='prepared:1'"
    )
    raw.commit()
    raw.close()
    with store(tmp_path, "tamper.db") as db:
        with pytest.raises(RecoveryIntegrityError):
            db.get("prepared:1")


def test_wrong_key_cannot_open_an_existing_record(tmp_path):
    with store(tmp_path) as db:
        db.create(record())
    with store(tmp_path, key=b"z" * 32) as db:
        with pytest.raises(RecoveryIntegrityError):
            db.get("prepared:1")


def test_raw_arguments_and_credentials_are_not_record_fields():
    names = set(PreparedCallRecoveryRecord.__dataclass_fields__)
    assert "arguments" not in names
    assert "credentials" not in names
    assert "access_token" not in names


def test_append_only_transition_events_are_recorded(tmp_path):
    with store(tmp_path) as db:
        db.create(record())
        db.transition(
            "prepared:1", expected_version=1,
            new_state=PreparedCallState.AWAITING_APPROVAL,
            reason_code="approval_requested", approval_ref="approval:1",
        )
        events = db.list_events("prepared:1")
        assert [event["record_version"] for event in events] == [1, 2]
        assert len(events) == 2


def test_terminal_states_cannot_be_reopened(tmp_path):
    with store(tmp_path) as db:
        db.create(record())
        waiting = db.transition(
            "prepared:1", expected_version=1,
            new_state=PreparedCallState.AWAITING_APPROVAL,
            reason_code="approval_requested", approval_ref="approval:1",
        )
        approved = db.transition(
            "prepared:1", expected_version=waiting.version,
            new_state=PreparedCallState.APPROVED, reason_code="approved",
        )
        claimed = db.transition(
            "prepared:1", expected_version=approved.version,
            new_state=PreparedCallState.EXECUTION_CLAIMED, reason_code="claim",
        )
        done = db.transition(
            "prepared:1", expected_version=claimed.version,
            new_state=PreparedCallState.SUCCEEDED, reason_code="success",
        )
        with pytest.raises(RecoveryTransitionError):
            db.transition(
                "prepared:1", expected_version=done.version,
                new_state=PreparedCallState.FAILED, reason_code="rewrite",
            )



def test_decision_request_digest_must_match_recovery_binding():
    with pytest.raises(ValueError):
        record(decision_request_digest="b" * 64)


def test_recovery_record_preserves_original_permission_decision_fields():
    item = record()
    assert item.decision_effect == "require_approval"
    assert item.decision_reason_code == "approval_required"
    assert len(item.decision_request_digest) == 64

@pytest.mark.parametrize(
    ("source_state", "target_state"),
    [
        (PreparedCallState.PREPARED, PreparedCallState.ABORTED),
        (PreparedCallState.AWAITING_APPROVAL, PreparedCallState.REJECTED),
        (PreparedCallState.AWAITING_APPROVAL, PreparedCallState.EXPIRED),
        (PreparedCallState.AWAITING_APPROVAL, PreparedCallState.REVOKED),
        (PreparedCallState.AWAITING_APPROVAL, PreparedCallState.ABORTED),
        (PreparedCallState.APPROVED, PreparedCallState.EXPIRED),
        (PreparedCallState.APPROVED, PreparedCallState.ABORTED),
    ],
)
def test_remaining_allowed_recovery_transitions_preserve_binding_and_append_event(
    tmp_path, source_state, target_state,
):
    with store(tmp_path) as db:
        original = record()
        db.create(original)
        current = original
        if source_state in {
            PreparedCallState.AWAITING_APPROVAL,
            PreparedCallState.APPROVED,
        }:
            current = db.transition(
                original.record_id,
                expected_version=current.version,
                new_state=PreparedCallState.AWAITING_APPROVAL,
                reason_code="approval_requested",
                approval_ref="approval:allowed-edge",
            )
        if source_state is PreparedCallState.APPROVED:
            current = db.transition(
                original.record_id,
                expected_version=current.version,
                new_state=PreparedCallState.APPROVED,
                reason_code="approved",
            )

        assert current.state is source_state
        before_events = db.list_events(original.record_id)
        updated = db.transition(
            original.record_id,
            expected_version=current.version,
            new_state=target_state,
            reason_code="allowed-transition-test",
        )

        assert updated.state is target_state
        assert updated.version == current.version + 1
        assert updated.approval_ref == current.approval_ref
        events = db.list_events(original.record_id)
        assert len(events) == len(before_events) + 1
        assert events[-1]["record_version"] == updated.version

def test_rejected_transition_reserves_event_id_without_committing_state_or_event(tmp_path):
    path = str(tmp_path / "recovery.db")
    with store(tmp_path) as db:
        original = record()
        db.create(original)
        waiting = db.transition(
            original.record_id,
            expected_version=original.version,
            new_state=PreparedCallState.AWAITING_APPROVAL,
            reason_code="approval_requested",
            approval_ref="approval:1",
        )
        before_events = db.list_events(original.record_id)
        with pytest.raises(RecoveryTransitionError):
            db.transition(
                original.record_id,
                expected_version=waiting.version,
                new_state=PreparedCallState.SUCCEEDED,
                reason_code="illegal_direct_success",
            )
        current = db.get(original.record_id)
        after_events = db.list_events(original.record_id)

    raw = sqlite3.connect(path)
    try:
        high_water = raw.execute(
            "SELECT high_water FROM prepared_call_recovery_event_id_allocator "
            "WHERE singleton = 1"
        ).fetchone()[0]
        maximum_event_id = raw.execute(
            "SELECT COALESCE(MAX(event_id), 0) FROM prepared_call_recovery_events"
        ).fetchone()[0]
    finally:
        raw.close()

    assert current.state is PreparedCallState.AWAITING_APPROVAL
    assert current.version == waiting.version
    assert after_events == before_events
    assert high_water == maximum_event_id + 1

