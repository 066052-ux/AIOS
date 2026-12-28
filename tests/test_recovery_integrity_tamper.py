from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
import sqlite3

import pytest

from aios_harness.recovery import (
    HMACSHA256RecordProtector,
    PreparedCallRecoveryRecord,
    PreparedCallState,
    RecoveryIntegrityError,
    SQLitePreparedCallRecoveryStore,
)


_KEY = b"integrity-test-key-material-32-bytes!!"


def _record():
    binding = {
        "task_id": "task:integrity",
        "plan_id": "plan:integrity",
        "plan_version": 1,
        "step_id": "step:integrity",
        "actor_ref": "actor:integrity",
        "scope": "scope:integrity",
        "tool_name": "crm",
        "tool_version": "v1",
        "action": "update_customer",
        "resource_ref": "customer:integrity",
        "side_effect_class": "consequential",
        "arguments_digest": hashlib.sha256(b"arguments").hexdigest(),
    }
    request_digest = hashlib.sha256(
        json.dumps(binding, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    now = datetime.now(timezone.utc).isoformat()
    return PreparedCallRecoveryRecord(
        record_id="recovery:integrity",
        run_id="run:integrity",
        task_id=binding["task_id"],
        plan_id=binding["plan_id"],
        plan_version=1,
        step_id=binding["step_id"],
        actor_ref=binding["actor_ref"],
        scope=binding["scope"],
        tool_name=binding["tool_name"],
        tool_version=binding["tool_version"],
        action=binding["action"],
        resource_ref=binding["resource_ref"],
        tool_spec_digest=hashlib.sha256(b"tool-spec").hexdigest(),
        argument_digest=binding["arguments_digest"],
        idempotency_key_digest=None,
        side_effect_class=binding["side_effect_class"],
        decision_ref="decision:integrity",
        decision_effect="require_approval",
        decision_reason_code="approval_required",
        decision_request_digest=request_digest,
        approval_ref=None,
        policy_version="policy:integrity:v1",
        state=PreparedCallState.PREPARED,
        version=1,
        created_at=now,
        updated_at=now,
    )


def _store(path):
    return SQLitePreparedCallRecoveryStore(
        str(path), protector=HMACSHA256RecordProtector(_KEY),
    )


def test_recovery_get_rejects_tampered_authenticated_payload(tmp_path):
    db_path = tmp_path / "recovery.db"
    store = _store(db_path)
    record = _record()
    store.create(record)
    store.close()

    with sqlite3.connect(db_path) as raw:
        raw.execute(
            "UPDATE prepared_call_recovery SET payload_json = payload_json || ' ' WHERE record_id = ?",
            (record.record_id,),
        )

    reopened = _store(db_path)
    try:
        with pytest.raises(RecoveryIntegrityError, match="authentication failed"):
            reopened.get(record.record_id)
    finally:
        reopened.close()


def test_recovery_transition_rejects_tampered_authenticator_without_writes(tmp_path):
    db_path = tmp_path / "recovery.db"
    store = _store(db_path)
    record = _record()
    store.create(record)
    events_before = store.list_events(record.record_id)
    store.close()

    with sqlite3.connect(db_path) as raw:
        raw.execute(
            "UPDATE prepared_call_recovery SET authenticator = ? WHERE record_id = ?",
            (b"tampered-authenticator", record.record_id),
        )
        tampered_row_before = raw.execute(
            "SELECT record_version, state, payload_json, authenticator, updated_at "
            "FROM prepared_call_recovery WHERE record_id = ?",
            (record.record_id,),
        ).fetchone()

    reopened = _store(db_path)
    try:
        with pytest.raises(RecoveryIntegrityError, match="authentication failed"):
            reopened.transition(
                record.record_id,
                expected_version=record.version,
                new_state=PreparedCallState.ABORTED,
                reason_code="tamper_must_fail_closed",
            )

        with sqlite3.connect(db_path) as raw:
            tampered_row_after = raw.execute(
                "SELECT record_version, state, payload_json, authenticator, updated_at "
                "FROM prepared_call_recovery WHERE record_id = ?",
                (record.record_id,),
            ).fetchone()
        assert tampered_row_after == tampered_row_before
        assert reopened.list_events(record.record_id) == events_before
    finally:
        reopened.close()
