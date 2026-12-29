from __future__ import annotations

import sqlite3

import pytest

import aios_harness.migration as migration


class _Verifier:
    def __init__(self, key_id: str):
        self.key_id = key_id

    def verify(self, payload: bytes, authenticator: bytes) -> bool:
        return True


class _Signer:
    key_id = "migration:v1"

    def __init__(self):
        self.calls = 0

    def sign(self, key_id: str, canonical_payload: bytes) -> bytes:
        self.calls += 1
        return b"signature"


def _inventory(*key_ids: str):
    return tuple((key_id, _Verifier(key_id)) for key_id in sorted(key_ids))


def test_explicit_migration_entrypoint_prepares_before_atomic_apply(monkeypatch):
    connection = sqlite3.connect(":memory:")
    signer = _Signer()
    verifier_inventory = _inventory("migration:v1")
    legacy_inventory = _inventory("migration:v1")
    prepared = object()
    calls = []

    def prepare(conn, **kwargs):
        assert conn is connection
        assert not conn.in_transaction
        calls.append(("prepare", kwargs["database_id"]))
        return prepared

    def apply(conn, actual, **kwargs):
        assert conn is connection
        assert actual is prepared
        assert not conn.in_transaction
        calls.append(("apply", kwargs["verifiers"], kwargs["legacy_record_verifiers"]))
        return 7

    monkeypatch.setattr(migration, "prepare_full_recovery_migration_sequence", prepare)
    monkeypatch.setattr(migration, "apply_recovery_migration_sequence", apply)

    result = migration.migrate_recovery_database(
        connection,
        database_id="recovery-db:test",
        signing_key_id="migration:v1",
        signer=signer,
        verifiers=verifier_inventory,
        legacy_record_key_id="migration:v1",
        legacy_record_verifiers=legacy_inventory,
    )

    assert result == 7
    assert calls[0] == ("prepare", "recovery-db:test")
    assert calls[1][0] == "apply"
    connection.close()


def test_explicit_migration_entrypoint_rejects_legacy_key_mismatch_before_signing(monkeypatch):
    connection = sqlite3.connect(":memory:")
    signer = _Signer()

    def unexpected(*args, **kwargs):
        pytest.fail("migration preparation must not start for incompatible key identities")

    monkeypatch.setattr(migration, "prepare_full_recovery_migration_sequence", unexpected)

    with pytest.raises(ValueError, match="legacy_record_key_id"):
        migration.migrate_recovery_database(
            connection,
            database_id="recovery-db:test",
            signing_key_id="migration:v1",
            signer=signer,
            verifiers=_inventory("migration:v1"),
            legacy_record_key_id="legacy:v2",
            legacy_record_verifiers=_inventory("legacy:v2"),
        )

    assert signer.calls == 0
    assert not connection.in_transaction
    connection.close()


def test_explicit_migration_entrypoint_requires_idle_connection():
    connection = sqlite3.connect(":memory:")
    connection.execute("BEGIN")
    signer = _Signer()

    with pytest.raises(RuntimeError, match="idle connection"):
        migration.migrate_recovery_database(
            connection,
            database_id="recovery-db:test",
            signing_key_id="migration:v1",
            signer=signer,
            verifiers=_inventory("migration:v1"),
            legacy_record_key_id="migration:v1",
            legacy_record_verifiers=_inventory("migration:v1"),
        )

    assert signer.calls == 0
    connection.rollback()
    connection.close()



def _historical_empty_recovery_database(source_version: int) -> sqlite3.Connection:
    """Build an actual historical schema version using production DDL primitives."""
    from aios_harness.recovery import (
        _create_recovery_base_schema,
        _apply_recovery_schema_v2,
        _apply_recovery_schema_v3,
        _apply_recovery_schema_v4,
        _apply_recovery_schema_v5,
        _apply_recovery_schema_v6,
    )

    connection = sqlite3.connect(":memory:")
    connection.execute("BEGIN IMMEDIATE")
    _create_recovery_base_schema(connection)
    connection.execute("PRAGMA user_version = 1")
    if source_version >= 2:
        _apply_recovery_schema_v2(connection)
    if source_version >= 3:
        _apply_recovery_schema_v3(connection, ())
    if source_version >= 4:
        _apply_recovery_schema_v4(connection, ())
    if source_version >= 5:
        _apply_recovery_schema_v5(connection, ())
    if source_version >= 6:
        _apply_recovery_schema_v6(connection, (), preserve_existing=False)
    connection.execute("COMMIT")
    assert connection.execute("PRAGMA user_version").fetchone()[0] == source_version
    return connection


@pytest.mark.parametrize("source_version", [1, 2, 3, 4, 5])
def test_explicit_migration_entrypoint_migrates_real_empty_historical_schemas_to_v7(
    source_version,
):
    """Exercise every v1-v5 source through real prepare, verify, and atomic apply."""
    connection = _historical_empty_recovery_database(source_version)
    signer = _Signer()
    inventory = _inventory("migration:v1")

    result = migration.migrate_recovery_database(
        connection,
        database_id=f"recovery-db:v{source_version}",
        signing_key_id="migration:v1",
        signer=signer,
        verifiers=inventory,
        legacy_record_key_id="migration:v1",
        legacy_record_verifiers=inventory,
    )

    assert result == 7
    assert connection.execute("PRAGMA user_version").fetchone()[0] == 7
    assert not connection.in_transaction
    assert signer.calls >= 1
    tables = {
        row[0]
        for row in connection.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table'"
        ).fetchall()
    }
    assert {
        "prepared_call_recovery",
        "prepared_call_recovery_events",
        "prepared_call_recovery_legacy_anchors",
        "prepared_call_recovery_event_chain_heads",
        "prepared_call_recovery_event_id_heads",
        "prepared_call_recovery_event_id_allocator",
    }.issubset(tables)
    assert connection.execute(
        "SELECT singleton, high_water FROM prepared_call_recovery_event_id_allocator"
    ).fetchall() == [(1, 0)]
    connection.close()


@pytest.mark.parametrize("source_version", [1, 2, 3, 4, 5])
def test_explicit_v1_v5_to_v7_migration_preserves_real_record_and_legacy_event_authenticity(source_version):
    import hashlib
    import json
    from datetime import datetime, timezone

    from aios_harness.recovery import (
        HMACSHA256RecordProtector,
        PreparedCallRecoveryRecord,
        PreparedCallState,
        _canonical,
        _legacy_anchor_payload,
        _legacy_prefix_digest,
        _canonical_event_chain_head,
        _EVENT_CHAIN_HEAD_AUTH_DOMAIN,
    )

    class HMACSigner:
        def __init__(self, protector):
            self.protector = protector
            self.key_id = protector.key_id

        def sign(self, key_id: str, canonical_payload: bytes) -> bytes:
            assert key_id == self.key_id
            return self.protector.protect(canonical_payload)

    now = datetime.now(timezone.utc).isoformat()
    binding = {
        "task_id": "task:migration-data",
        "plan_id": "plan:migration-data",
        "plan_version": 1,
        "step_id": "step:migration-data",
        "actor_ref": "actor:migration-data",
        "scope": "tenant:migration-data",
        "tool_name": "crm",
        "tool_version": "v1",
        "action": "update_customer",
        "resource_ref": "customer:migration-data",
        "side_effect_class": "consequential",
        "arguments_digest": hashlib.sha256(b"migration-arguments").hexdigest(),
    }
    request_digest = hashlib.sha256(
        json.dumps(binding, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    record = PreparedCallRecoveryRecord(
        record_id="recovery:migration-data",
        run_id="run:migration-data",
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
        tool_spec_digest=hashlib.sha256(b"migration-tool-spec").hexdigest(),
        argument_digest=binding["arguments_digest"],
        idempotency_key_digest=None,
        side_effect_class=binding["side_effect_class"],
        decision_ref="decision:migration-data",
        decision_effect="require_approval",
        decision_reason_code="approval_required",
        decision_request_digest=request_digest,
        approval_ref=None,
        policy_version="policy:migration-data:v1",
        state=PreparedCallState.PREPARED,
        version=1,
        created_at=now,
        updated_at=now,
    )
    protector = HMACSHA256RecordProtector(
        b"migration-data-key-material-32bytes", key_id="legacy:migration-data:v1",
    )
    raw_payload = _canonical(record)
    connection = _historical_empty_recovery_database(source_version)
    connection.execute(
        "INSERT INTO prepared_call_recovery "
        "(record_id, record_version, state, payload_json, authenticator, updated_at) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        (
            record.record_id, record.version, record.state.value,
            raw_payload.decode("utf-8"),
            protector.protect(raw_payload),
            record.updated_at,
        ),
    )
    event_payload = json.dumps(
        {"state": record.state.value, "reason_code": record.reason_code},
        sort_keys=True, separators=(",", ":"),
    )
    connection.execute(
        "INSERT INTO prepared_call_recovery_events "
        "(event_id, record_id, record_version, event_type, payload_json, created_at) "
        "VALUES (41, ?, 1, 'record.created', ?, ?)",
        (record.record_id, event_payload, record.updated_at),
    )
    connection.commit()

    if source_version >= 3:
        event_row = connection.execute(
            "SELECT event_id, record_id, record_version, event_type, payload_json, created_at "
            "FROM prepared_call_recovery_events WHERE record_id = ?",
            (record.record_id,),
        ).fetchone()
        event_dict = dict(zip(
            ("event_id", "record_id", "record_version", "event_type", "payload_json", "created_at"),
            event_row,
        ))
        prefix_digest = _legacy_prefix_digest([event_dict])
        anchored_at = record.updated_at
        anchor_payload = _legacy_anchor_payload(
            record_id=record.record_id,
            prefix_last_event_id=event_row[0],
            prefix_record_version=event_row[2],
            prefix_digest=prefix_digest,
            key_id=protector.key_id,
            anchored_at=anchored_at,
        )
        connection.execute(
            "INSERT INTO prepared_call_recovery_legacy_anchors "
            "(record_id, prefix_last_event_id, prefix_record_version, prefix_digest, "
            "key_id, protocol_version, anchored_at, authenticator) "
            "VALUES (?, ?, ?, ?, ?, 1, ?, ?)",
            (
                record.record_id, event_row[0], event_row[2], prefix_digest,
                protector.key_id, anchored_at, protector.protect(anchor_payload),
            ),
        )
        if source_version >= 4:
            canonical_head = _canonical_event_chain_head(
                record_id=record.record_id,
                last_event_id=event_row[0],
                last_record_version=event_row[2],
                chain_digest=prefix_digest,
                key_id=protector.key_id,
            )
            connection.execute(
                "INSERT INTO prepared_call_recovery_event_chain_heads "
                "(record_id, last_event_id, last_record_version, chain_digest, "
                "key_id, protocol_version, authenticator) "
                "VALUES (?, ?, ?, ?, ?, 1, ?)",
                (
                    record.record_id, event_row[0], event_row[2],
                    prefix_digest, protector.key_id,
                    protector.protect(_EVENT_CHAIN_HEAD_AUTH_DOMAIN + canonical_head),
                ),
            )
        if source_version >= 5:
            connection.execute(
                "UPDATE prepared_call_recovery SET key_id = ? WHERE record_id = ?",
                (protector.key_id, record.record_id),
            )
        connection.commit()

    before_record = connection.execute(
        "SELECT record_id, record_version, state, payload_json, authenticator, updated_at "
        "FROM prepared_call_recovery"
    ).fetchall()
    before_events = connection.execute(
        "SELECT event_id, record_id, record_version, event_type, payload_json, created_at "
        "FROM prepared_call_recovery_events"
    ).fetchall()
    inventory = ((protector.key_id, protector),)

    result = migration.migrate_recovery_database(
        connection,
        database_id="recovery-db:non-empty-v1",
        signing_key_id=protector.key_id,
        signer=HMACSigner(protector),
        verifiers=inventory,
        legacy_record_key_id=protector.key_id,
        legacy_record_verifiers=inventory,
    )

    assert result == 7
    assert connection.execute("PRAGMA user_version").fetchone()[0] == 7
    assert connection.execute(
        "SELECT record_id, record_version, state, payload_json, authenticator, updated_at "
        "FROM prepared_call_recovery"
    ).fetchall() == before_record
    assert connection.execute(
        "SELECT event_id, record_id, record_version, event_type, payload_json, created_at "
        "FROM prepared_call_recovery_events"
    ).fetchall() == before_events

    event = connection.execute(
        "SELECT integrity_status, protocol_version, key_id, previous_digest, "
        "event_digest, authenticator FROM prepared_call_recovery_events "
        "WHERE record_id = ?", (record.record_id,),
    ).fetchone()
    assert event == ("legacy_unverified", None, None, None, None, None)

    anchor = connection.execute(
        "SELECT record_id, prefix_last_event_id, prefix_record_version, prefix_digest, "
        "key_id, protocol_version, anchored_at, authenticator "
        "FROM prepared_call_recovery_legacy_anchors WHERE record_id = ?",
        (record.record_id,),
    ).fetchone()
    assert anchor is not None
    assert anchor[0:3] == (record.record_id, 41, 1)
    assert anchor[4:6] == (protector.key_id, 1)
    assert protector.verify(
        _legacy_anchor_payload(
            record_id=anchor[0],
            prefix_last_event_id=anchor[1],
            prefix_record_version=anchor[2],
            prefix_digest=anchor[3],
            key_id=anchor[4],
            anchored_at=anchor[6],
        ),
        anchor[7],
    )
    assert not connection.in_transaction
    connection.close()


def test_explicit_migration_rejects_invalid_historical_record_authenticator_without_mutation():
    import hashlib
    import json
    from datetime import datetime, timezone

    from aios_harness.recovery import (
        HMACSHA256RecordProtector,
        PreparedCallRecoveryRecord,
        PreparedCallState,
        _canonical,
    )

    class HMACSigner:
        def __init__(self, protector):
            self.protector = protector
            self.key_id = protector.key_id

        def sign(self, key_id: str, canonical_payload: bytes) -> bytes:
            assert key_id == self.key_id
            return self.protector.protect(canonical_payload)

    now = datetime.now(timezone.utc).isoformat()
    binding = {
        "task_id": "task:invalid-auth",
        "plan_id": "plan:invalid-auth",
        "plan_version": 1,
        "step_id": "step:invalid-auth",
        "actor_ref": "actor:invalid-auth",
        "scope": "tenant:invalid-auth",
        "tool_name": "crm",
        "tool_version": "v1",
        "action": "update_customer",
        "resource_ref": "customer:invalid-auth",
        "side_effect_class": "consequential",
        "arguments_digest": hashlib.sha256(b"invalid-auth-arguments").hexdigest(),
    }
    request_digest = hashlib.sha256(
        json.dumps(binding, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    record = PreparedCallRecoveryRecord(
        record_id="recovery:invalid-auth",
        run_id="run:invalid-auth",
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
        decision_ref="decision:invalid-auth",
        decision_effect="require_approval",
        decision_reason_code="approval_required",
        decision_request_digest=request_digest,
        approval_ref=None,
        policy_version="policy:invalid-auth:v1",
        state=PreparedCallState.PREPARED,
        version=1,
        created_at=now,
        updated_at=now,
    )
    protector = HMACSHA256RecordProtector(
        b"invalid-auth-migration-key-material", key_id="legacy:invalid-auth:v1",
    )
    raw_payload = _canonical(record)
    connection = _historical_empty_recovery_database(1)
    connection.execute(
        "INSERT INTO prepared_call_recovery VALUES (?, ?, ?, ?, ?, ?)",
        (
            record.record_id, record.version, record.state.value,
            raw_payload.decode("utf-8"), b"\x00" * 32, record.updated_at,
        ),
    )
    event_payload = json.dumps(
        {"state": record.state.value, "reason_code": record.reason_code},
        sort_keys=True, separators=(",", ":"),
    )
    connection.execute(
        "INSERT INTO prepared_call_recovery_events "
        "(event_id, record_id, record_version, event_type, payload_json, created_at) "
        "VALUES (73, ?, 1, 'record.created', ?, ?)",
        (record.record_id, event_payload, record.updated_at),
    )
    connection.commit()

    before_version = connection.execute("PRAGMA user_version").fetchone()[0]
    before_tables = connection.execute(
        "SELECT name, sql FROM sqlite_master WHERE type IN ('table', 'index', 'trigger') ORDER BY type, name"
    ).fetchall()
    before_records = connection.execute(
        "SELECT * FROM prepared_call_recovery ORDER BY record_id"
    ).fetchall()
    before_events = connection.execute(
        "SELECT * FROM prepared_call_recovery_events ORDER BY event_id"
    ).fetchall()
    inventory = ((protector.key_id, protector),)

    with pytest.raises(
        ValueError,
        match="legacy recovery record authentication failed: recovery:invalid-auth",
    ):
        migration.migrate_recovery_database(
            connection,
            database_id="recovery-db:invalid-auth",
            signing_key_id=protector.key_id,
            signer=HMACSigner(protector),
            verifiers=inventory,
            legacy_record_key_id=protector.key_id,
            legacy_record_verifiers=inventory,
        )

    assert connection.execute("PRAGMA user_version").fetchone()[0] == before_version == 1
    assert connection.execute(
        "SELECT name, sql FROM sqlite_master WHERE type IN ('table', 'index', 'trigger') ORDER BY type, name"
    ).fetchall() == before_tables
    assert connection.execute(
        "SELECT * FROM prepared_call_recovery ORDER BY record_id"
    ).fetchall() == before_records
    assert connection.execute(
        "SELECT * FROM prepared_call_recovery_events ORDER BY event_id"
    ).fetchall() == before_events
    assert not connection.in_transaction
    connection.close()



def test_migration_sequence_rolls_back_all_applied_schema_steps_after_mid_sequence_failure(monkeypatch):
    from aios_harness.migration import capture_recovery_migration_snapshot
    import aios_harness.recovery as recovery

    connection = _historical_empty_recovery_database(1)
    inventory = _inventory("migration:v1")
    signer = _Signer()
    prepared = migration.prepare_full_recovery_migration_sequence(
        connection,
        database_id="recovery-db:rollback",
        signing_key_id="migration:v1",
        signer=signer,
        verifiers=inventory,
        legacy_record_key_id="migration:v1",
    )
    before = capture_recovery_migration_snapshot(
        connection, database_id="recovery-db:rollback",
    )
    before_schema = connection.execute(
        "SELECT type, name, tbl_name, sql FROM sqlite_master "
        "WHERE name NOT LIKE 'sqlite_%' ORDER BY type, name"
    ).fetchall()

    original_apply_v5 = recovery._apply_recovery_schema_v5

    def apply_v5_then_fail(conn, prepared_key_ids):
        original_apply_v5(conn, prepared_key_ids)
        assert conn.execute("PRAGMA user_version").fetchone()[0] == 5
        raise RuntimeError("injected failure after schema v5 conversion")

    monkeypatch.setattr(recovery, "_apply_recovery_schema_v5", apply_v5_then_fail)

    with pytest.raises(RuntimeError, match="injected failure after schema v5 conversion"):
        migration.apply_recovery_migration_sequence(
            connection,
            prepared,
            verifiers=inventory,
            legacy_record_verifiers=inventory,
        )

    after = capture_recovery_migration_snapshot(
        connection, database_id="recovery-db:rollback",
    )
    after_schema = connection.execute(
        "SELECT type, name, tbl_name, sql FROM sqlite_master "
        "WHERE name NOT LIKE 'sqlite_%' ORDER BY type, name"
    ).fetchall()
    assert after.digest == before.digest
    assert after.canonical_payload == before.canonical_payload
    assert connection.execute("PRAGMA user_version").fetchone()[0] == 1
    assert after_schema == before_schema
    assert not connection.in_transaction
    connection.close()


def test_explicit_migration_rejects_already_v7_database_without_mutation():
    from aios_harness.migration import capture_recovery_migration_snapshot

    connection = _historical_empty_recovery_database(1)
    inventory = _inventory("migration:v1")
    signer = _Signer()
    assert migration.migrate_recovery_database(
        connection,
        database_id="recovery-db:already-v7",
        signing_key_id="migration:v1",
        signer=signer,
        verifiers=inventory,
        legacy_record_key_id="migration:v1",
        legacy_record_verifiers=inventory,
    ) == 7

    before = capture_recovery_migration_snapshot(
        connection, database_id="recovery-db:already-v7",
    )
    before_schema = connection.execute(
        "SELECT type, name, tbl_name, sql FROM sqlite_master "
        "WHERE name NOT LIKE 'sqlite_%' ORDER BY type, name"
    ).fetchall()

    with pytest.raises(
        ValueError,
        match="full migration preparation requires a source schema version from 1 through 6",
    ):
        migration.migrate_recovery_database(
            connection,
            database_id="recovery-db:already-v7",
            signing_key_id="migration:v1",
            signer=signer,
            verifiers=inventory,
            legacy_record_key_id="migration:v1",
            legacy_record_verifiers=inventory,
        )

    after = capture_recovery_migration_snapshot(
        connection, database_id="recovery-db:already-v7",
    )
    after_schema = connection.execute(
        "SELECT type, name, tbl_name, sql FROM sqlite_master "
        "WHERE name NOT LIKE 'sqlite_%' ORDER BY type, name"
    ).fetchall()
    assert after.digest == before.digest
    assert after.canonical_payload == before.canonical_payload
    assert connection.execute("PRAGMA user_version").fetchone()[0] == 7
    assert after_schema == before_schema
    assert not connection.in_transaction
    connection.close()
