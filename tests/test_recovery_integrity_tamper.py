from __future__ import annotations

from datetime import datetime, timezone
from dataclasses import replace
import hashlib
import json
import multiprocessing
import sqlite3
import time

import pytest

from aios_harness.migration import (
    apply_recovery_migration_v1_to_v2,
    apply_recovery_migration_v2_to_v3,
    apply_recovery_migration_v3_to_v4,
    apply_recovery_migration_v4_to_v5,
    apply_recovery_migration_v5_to_v6,
    apply_recovery_migration_sequence,
    prepare_full_recovery_migration_sequence,
    prepare_recovery_migration_v4_to_v5,
    prepare_recovery_migration_v5_to_v6,
    prepare_recovery_migration_v2_to_v3,
    prepare_recovery_migration_v3_to_v4,
    prepare_recovery_migration_sequence,
    verify_prepared_recovery_migration_sequence,
    verify_prepared_recovery_migration_v4_to_v5,
    verify_prepared_recovery_migration_v5_to_v6,
    prepare_recovery_migration_v3_to_v4,
    verify_prepared_recovery_migration_v3_to_v4,
    prepare_recovery_migration_v2_to_v3,
    verify_prepared_recovery_migration_v2_to_v3,
    apply_recovery_migration_v6_to_v7,
    RecoveryMigrationSnapshotConflict,
    capture_recovery_migration_snapshot,
    prepare_complete_recovery_migration_bundle_from_snapshot,
    verify_complete_recovery_migration_bundle_for_snapshot,
    prepare_recovery_migration,
    verify_prepared_recovery_migration,
    verified_recovery_migration_payloads,
)
from aios_harness.recovery import (
    HMACSHA256RecordProtector,
    PreparedCallRecoveryRecord,
    PreparedCallState,
    RecoveryIntegrityError,
    RecoveryProtectionError,
    RecoveryVersionConflict,
    RecoveryStoreError,
    StaticPreparedCallRecordKeyResolver,
    _audit_event_authenticator,
    _audit_event_digest,
    _canonical_event_chain_head,
    _event_chain_head_authenticator,
    _event_genesis_digest,
    _canonical,
    _canonical_event_envelope,
    _legacy_anchor_payload,
    _legacy_prefix_digest,
    _verify_audit_event_authenticator,
    _verify_event_chain_head_authenticator,
    _apply_recovery_schema_v3,
    _apply_recovery_schema_v4,
    _apply_recovery_schema_v5,
    _apply_recovery_schema_v6,
    _apply_recovery_schema_v7,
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



def test_recovery_protector_key_id_is_stable_opaque_and_key_specific():
    first = HMACSHA256RecordProtector(_KEY)
    same_key = HMACSHA256RecordProtector(bytes(_KEY))
    rotated = HMACSHA256RecordProtector(b"rotated-integrity-key-material-32!!")

    assert first.key_id == same_key.key_id
    assert first.key_id.startswith("hmac-sha256:")
    assert len(first.key_id) == len("hmac-sha256:") + 64
    assert first.key_id != rotated.key_id
    assert _KEY.hex() not in first.key_id


def test_recovery_protector_accepts_host_key_version_identifier():
    protector = HMACSHA256RecordProtector(
        _KEY, key_id="kms:recovery-key:version-7",
    )

    assert protector.key_id == "kms:recovery-key:version-7"


@pytest.mark.parametrize("key_id", ["", "  ", "x" * 129, 7])
def test_recovery_protector_rejects_invalid_key_id(key_id):
    with pytest.raises(RecoveryProtectionError, match="key_id"):
        HMACSHA256RecordProtector(_KEY, key_id=key_id)


def test_recovery_store_rejects_protector_without_stable_key_id(tmp_path):
    class LegacyProtector:
        def protect(self, canonical_payload):
            return b"legacy-authenticator"

        def verify(self, canonical_payload, authenticator):
            return True

    with pytest.raises(RecoveryProtectionError, match="stable key_id"):
        SQLitePreparedCallRecoveryStore(
            str(tmp_path / "missing-key-id.db"),
            protector=LegacyProtector(),
        )


def _hold_uncommitted_recovery_write(db_path, record_id, ready):
    connection = sqlite3.connect(str(db_path), timeout=10, isolation_level=None)
    try:
        connection.execute("BEGIN IMMEDIATE")
        connection.execute(
            "UPDATE prepared_call_recovery SET record_version = 2, state = 'aborted', "
            "updated_at = ? WHERE record_id = ?",
            (datetime.now(timezone.utc).isoformat(), record_id),
        )
        connection.execute(
            "INSERT INTO prepared_call_recovery_events"
            "(record_id, record_version, event_type, payload_json, created_at) "
            "VALUES (?, 2, 'record.uncommitted_test', '{}', ?)",
            (record_id, datetime.now(timezone.utc).isoformat()),
        )
        ready.set()
        while True:
            time.sleep(1)
    finally:
        connection.close()



def test_recovery_v1_database_migrates_legacy_events_as_unverified(tmp_path):
    db_path = tmp_path / "legacy-v1.db"
    legacy_record = replace(_record(), record_id="recovery:legacy")
    legacy_raw = _canonical(legacy_record).decode("utf-8")
    protector = HMACSHA256RecordProtector(_KEY)
    with sqlite3.connect(db_path) as raw:
        raw.executescript("""
            CREATE TABLE prepared_call_recovery (
                record_id TEXT PRIMARY KEY,
                record_version INTEGER NOT NULL CHECK(record_version > 0),
                state TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                authenticator BLOB NOT NULL,
                updated_at TEXT NOT NULL
            );
            CREATE TABLE prepared_call_recovery_events (
                event_id INTEGER PRIMARY KEY AUTOINCREMENT,
                record_id TEXT NOT NULL,
                record_version INTEGER NOT NULL,
                event_type TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                created_at TEXT NOT NULL,
                UNIQUE(record_id, record_version),
                FOREIGN KEY(record_id) REFERENCES prepared_call_recovery(record_id) ON DELETE RESTRICT
            );
            CREATE INDEX idx_prepared_call_recovery_events
                ON prepared_call_recovery_events(record_id, event_id);
            PRAGMA user_version = 1;
        """)
        raw.execute(
            "INSERT INTO prepared_call_recovery VALUES (?, ?, ?, ?, ?, ?)",
            (
                legacy_record.record_id, legacy_record.version, legacy_record.state.value,
                legacy_raw, protector.protect(legacy_raw.encode("utf-8")),
                legacy_record.updated_at,
            ),
        )
        raw.execute(
            "INSERT INTO prepared_call_recovery_events"
            "(record_id, record_version, event_type, payload_json, created_at) "
            "VALUES (?, 1, 'record.created', ?, ?)",
            (
                "recovery:legacy",
                json.dumps({"state": "prepared", "reason_code": legacy_record.reason_code},
                           sort_keys=True, separators=(",", ":")),
                legacy_record.updated_at,
            ),
        )

    migrated = _store(db_path)
    try:
        with sqlite3.connect(db_path) as raw:
            version = raw.execute("PRAGMA user_version").fetchone()[0]
            columns = {
                row[1] for row in raw.execute(
                    "PRAGMA table_info(prepared_call_recovery_events)"
                ).fetchall()
            }
            event = raw.execute(
                "SELECT event_id, record_id, record_version, event_type, payload_json, "
                "created_at, integrity_status, protocol_version, key_id, previous_digest, "
                "event_digest, authenticator FROM prepared_call_recovery_events"
            ).fetchone()
            anchor = raw.execute(
                "SELECT record_id, prefix_last_event_id, prefix_record_version, prefix_digest, "
                "key_id, protocol_version, anchored_at, authenticator "
                "FROM prepared_call_recovery_legacy_anchors WHERE record_id = ?",
                ("recovery:legacy",),
            ).fetchone()
        assert version == 7
        assert {
            "integrity_status", "protocol_version", "key_id",
            "previous_digest", "event_digest", "authenticator",
        }.issubset(columns)
        assert event[:6] == (
            1, "recovery:legacy", 1, "record.created",
            json.dumps(
                {"state": "prepared", "reason_code": legacy_record.reason_code},
                sort_keys=True, separators=(",", ":"),
            ),
            legacy_record.updated_at,
        )
        assert event[6:] == ("legacy_unverified", None, None, None, None, None)
        assert anchor[:3] == ("recovery:legacy", 1, 1)
        assert anchor[3] == _legacy_prefix_digest([{
            "event_id": event[0], "record_id": event[1],
            "record_version": event[2], "event_type": event[3],
            "payload_json": event[4], "created_at": event[5],
        }])
        assert anchor[4:6] == (protector.key_id, 1)
        anchor_payload = _legacy_anchor_payload(
            record_id=anchor[0], prefix_last_event_id=anchor[1],
            prefix_record_version=anchor[2], prefix_digest=anchor[3],
            key_id=anchor[4], anchored_at=anchor[6],
        )
        assert protector.verify(anchor_payload, anchor[7])
    finally:
        migrated.close()

    reopened = _store(db_path)
    try:
        with sqlite3.connect(db_path) as raw:
            assert raw.execute("PRAGMA user_version").fetchone()[0] == 7
            assert raw.execute(
                "SELECT integrity_status FROM prepared_call_recovery_events "
                "WHERE record_id = 'recovery:legacy'"
            ).fetchone()[0] == "legacy_unverified"
    finally:
        reopened.close()


def test_recovery_fresh_database_uses_v5_record_key_identity_schema(tmp_path):
    db_path = tmp_path / "fresh-v4.db"
    store = _store(db_path)
    try:
        record = _record()
        store.create(record)
        with sqlite3.connect(db_path) as raw:
            assert raw.execute("PRAGMA user_version").fetchone()[0] == 7
            status = raw.execute(
                "SELECT integrity_status, protocol_version, key_id, previous_digest, "
                "event_digest, authenticator FROM prepared_call_recovery_events "
                "WHERE record_id = ?",
                (record.record_id,),
            ).fetchone()
            record_key_id = raw.execute(
                "SELECT key_id FROM prepared_call_recovery WHERE record_id = ?",
                (record.record_id,),
            ).fetchone()[0]
        assert record_key_id == HMACSHA256RecordProtector(_KEY).key_id
        assert status[0] == "authenticated"
        assert status[1] == 1
        assert status[2] == HMACSHA256RecordProtector(_KEY).key_id
        assert status[3] == _event_genesis_digest(record.record_id)
        assert isinstance(status[4], bytes) and len(status[4]) == 32
        assert isinstance(status[5], bytes) and status[5]
        anchor = raw.execute(
            "SELECT prefix_last_event_id, prefix_record_version, prefix_digest, "
            "key_id, protocol_version, anchored_at, authenticator "
            "FROM prepared_call_recovery_legacy_anchors WHERE record_id = ?",
            (record.record_id,),
        ).fetchone()
        assert anchor is not None
        assert anchor[:2] == (1, 1)
        assert anchor[3:5] == (HMACSHA256RecordProtector(_KEY).key_id, 1)
        anchor_payload = _legacy_anchor_payload(
            record_id=record.record_id, prefix_last_event_id=anchor[0],
            prefix_record_version=anchor[1], prefix_digest=anchor[2],
            key_id=anchor[3], anchored_at=anchor[5],
        )
        assert HMACSHA256RecordProtector(_KEY).verify(anchor_payload, anchor[6])
    finally:
        store.close()



@pytest.mark.parametrize(
    ("column", "value"),
    [
        ("payload_json", "{malformed"),
        ("record_version", 2),
    ],
)
def test_recovery_v3_migration_rejects_inconsistent_legacy_prefix_atomically(
    tmp_path, column, value,
):
    db_path = tmp_path / "legacy-inconsistent.db"
    store = _store(db_path)
    record = _record()
    store.create(record)
    store.close()

    with sqlite3.connect(db_path) as raw:
        raw.execute("DROP TRIGGER prepared_call_recovery_events_no_update")
        raw.execute("DROP TABLE prepared_call_recovery_event_chain_heads")
        raw.execute("DROP TABLE prepared_call_recovery_legacy_anchors")
        raw.execute("PRAGMA user_version = 2")
        raw.execute(
            f"UPDATE prepared_call_recovery_events SET {column} = ? WHERE record_id = ?",
            (value, record.record_id),
        )

    with pytest.raises(RecoveryIntegrityError):
        _store(db_path)

    with sqlite3.connect(db_path) as raw:
        assert raw.execute("PRAGMA user_version").fetchone()[0] == 2
        tables = {
            row[0] for row in raw.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            )
        }
        assert "prepared_call_recovery_legacy_anchors" not in tables



def test_recovery_v4_migration_uses_signer_not_read_only_verifier_and_signs_before_write_lock(tmp_path):
    db_path = tmp_path / "v3-chain-head-signer-boundary.db"
    original = _store(db_path)
    record = _record()
    original.create(record)
    original.close()

    with sqlite3.connect(db_path) as raw:
        raw.execute("DROP TABLE prepared_call_recovery_event_id_allocator")
        raw.execute("DROP TABLE prepared_call_recovery_event_id_heads")
        raw.execute("DROP TABLE prepared_call_recovery_event_chain_heads")
        raw.execute("PRAGMA user_version = 3")

    old_verifier_impl = HMACSHA256RecordProtector(_KEY)

    class ReadOnlyVerifier:
        key_id = old_verifier_impl.key_id

        def verify(self, canonical_payload, authenticator):
            return old_verifier_impl.verify(canonical_payload, authenticator)

    rotated_key = b"rotated-v4-migration-key-material-32!!"
    signing_impl = HMACSHA256RecordProtector(rotated_key)
    lock_probe_results = []

    class LockProbedSigner:
        key_id = signing_impl.key_id

        def protect(self, canonical_payload):
            probe = sqlite3.connect(db_path, timeout=0.001, isolation_level=None)
            try:
                try:
                    probe.execute("BEGIN IMMEDIATE")
                    probe.execute("ROLLBACK")
                    lock_probe_results.append(True)
                except sqlite3.OperationalError:
                    lock_probe_results.append(False)
            finally:
                probe.close()
            return signing_impl.protect(canonical_payload)

        def verify(self, canonical_payload, authenticator):
            return signing_impl.verify(canonical_payload, authenticator)

    read_only_old = ReadOnlyVerifier()
    read_only_new = type(
        "ReadOnlyNewVerifier", (),
        {
            "key_id": signing_impl.key_id,
            "verify": lambda self, payload, authenticator:
                signing_impl.verify(payload, authenticator),
        },
    )()
    resolver = StaticPreparedCallRecordKeyResolver({
        old_verifier_impl.key_id: read_only_old,
        signing_impl.key_id: read_only_new,
    })

    migrated = SQLitePreparedCallRecoveryStore(
        str(db_path), protector=LockProbedSigner(), key_resolver=resolver,
    )
    try:
        assert lock_probe_results
        # The first signature is the v4 chain-head baseline and must be prepared
        # while no SQLite write transaction is held. Later migrations may still
        # have legacy transaction-local signing and are tracked separately.
        assert lock_probe_results[0] is True
        with sqlite3.connect(db_path) as raw:
            head_key_id = raw.execute(
                "SELECT key_id FROM prepared_call_recovery_event_chain_heads "
                "WHERE record_id = ?", (record.record_id,),
            ).fetchone()[0]
        assert head_key_id == signing_impl.key_id
        assert migrated.get(record.record_id) == record
    finally:
        migrated.close()


def test_recovery_v4_initializes_authenticated_chain_head_from_legacy_anchor(tmp_path):
    db_path = tmp_path / "chain-head-baseline.db"
    store = _store(db_path)
    record = _record()
    try:
        store.create(record)
        with sqlite3.connect(db_path) as raw:
            head = raw.execute(
                "SELECT last_event_id, last_record_version, chain_digest, key_id, "
                "protocol_version, authenticator FROM prepared_call_recovery_event_chain_heads "
                "WHERE record_id = ?",
                (record.record_id,),
            ).fetchone()
            anchor = raw.execute(
                "SELECT prefix_last_event_id, prefix_record_version, prefix_digest, key_id "
                "FROM prepared_call_recovery_legacy_anchors WHERE record_id = ?",
                (record.record_id,),
            ).fetchone()
            event_digest = raw.execute(
                "SELECT event_digest FROM prepared_call_recovery_events "
                "WHERE record_id = ? AND record_version = 1",
                (record.record_id,),
            ).fetchone()[0]
        assert head[:2] == anchor[:2]
        assert head[2] == event_digest.hex()
        assert head[3] == anchor[3]
        assert head[4] == 1
        canonical = _canonical_event_chain_head(
            record_id=record.record_id,
            last_event_id=head[0],
            last_record_version=head[1],
            chain_digest=head[2],
            key_id=head[3],
            protocol_version=head[4],
        )
        assert _verify_event_chain_head_authenticator(
            HMACSHA256RecordProtector(_KEY), canonical, head[5],
        )
        assert store.get(record.record_id) == record
    finally:
        store.close()


@pytest.mark.parametrize(
    "tamper",
    ["digest", "authenticator", "last_event_id", "last_record_version", "delete"],
)
def test_recovery_v4_chain_head_tampering_fails_closed(tmp_path, tamper):
    db_path = tmp_path / f"chain-head-{tamper}.db"
    store = _store(db_path)
    record = _record()
    store.create(record)
    store.close()
    with sqlite3.connect(db_path) as raw:
        if tamper == "digest":
            raw.execute(
                "UPDATE prepared_call_recovery_event_chain_heads SET chain_digest = ? "
                "WHERE record_id = ?",
                ("0" * 64, record.record_id),
            )
        elif tamper == "authenticator":
            raw.execute(
                "UPDATE prepared_call_recovery_event_chain_heads SET authenticator = ? "
                "WHERE record_id = ?",
                (b"tampered", record.record_id),
            )
        elif tamper == "last_event_id":
            raw.execute(
                "UPDATE prepared_call_recovery_event_chain_heads SET last_event_id = last_event_id + 1 "
                "WHERE record_id = ?", (record.record_id,),
            )
        elif tamper == "last_record_version":
            raw.execute(
                "UPDATE prepared_call_recovery_event_chain_heads SET last_record_version = last_record_version + 1 "
                "WHERE record_id = ?", (record.record_id,),
            )
        else:
            raw.execute(
                "DELETE FROM prepared_call_recovery_event_chain_heads WHERE record_id = ?",
                (record.record_id,),
            )
    reopened = _store(db_path)
    try:
        with pytest.raises(RecoveryIntegrityError):
            reopened.get(record.record_id)
    finally:
        reopened.close()



def test_recovery_uncommitted_wal_transaction_rolls_back_after_process_termination(tmp_path):
    db_path = tmp_path / "recovery.db"
    store = _store(db_path)
    record = _record()
    store.create(record)
    events_before = store.list_events(record.record_id)
    store.close()

    context = multiprocessing.get_context("spawn")
    ready = context.Event()
    process = context.Process(
        target=_hold_uncommitted_recovery_write,
        args=(str(db_path), record.record_id, ready),
    )
    process.start()
    try:
        assert ready.wait(10), "child process did not establish its uncommitted transaction"
        process.terminate()
        process.join(10)
        assert not process.is_alive(), "child process did not terminate"
    finally:
        if process.is_alive():
            process.kill()
            process.join(10)

    reopened = _store(db_path)
    try:
        assert reopened.get(record.record_id) == record
        assert reopened.list_events(record.record_id) == events_before
    finally:
        reopened.close()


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
        with pytest.raises(RecoveryIntegrityError, match="authentication failed"):
            reopened.list_events(record.record_id)
    finally:
        reopened.close()



@pytest.mark.parametrize("operation", ["get", "list_events", "transition"])
def test_recovery_access_rejects_legacy_prefix_tampering(tmp_path, operation):
    db_path = tmp_path / "legacy-prefix-tamper.db"
    store = _store(db_path)
    record = _record()
    store.create(record)
    store.close()

    with sqlite3.connect(db_path) as raw:
        raw.execute("DROP TRIGGER prepared_call_recovery_events_no_update")
        raw.execute(
            "UPDATE prepared_call_recovery_events SET payload_json = ? WHERE record_id = ?",
            ('{"state":"prepared","reason_code":"tampered"}', record.record_id),
        )

    reopened = _store(db_path)
    try:
        with pytest.raises(RecoveryIntegrityError, match="prefix"):
            if operation == "get":
                reopened.get(record.record_id)
            elif operation == "list_events":
                reopened.list_events(record.record_id)
            else:
                reopened.transition(
                    record.record_id, expected_version=1,
                    new_state=PreparedCallState.ABORTED,
                    reason_code="tamper-test",
                )
    finally:
        reopened.close()



@pytest.mark.parametrize(
    ("column", "tampered_value"),
    [("record_version", 2), ("state", "aborted")],
)

def test_recovery_get_rejects_database_index_tampering(tmp_path, column, tampered_value):
    db_path = tmp_path / "recovery.db"
    store = _store(db_path)
    record = _record()
    store.create(record)
    store.close()

    # Column names are selected only from this fixed test parameter set.
    with sqlite3.connect(db_path) as raw:
        raw.execute(
            f"UPDATE prepared_call_recovery SET {column} = ? WHERE record_id = ?",
            (tampered_value, record.record_id),
        )

    reopened = _store(db_path)
    try:
        with pytest.raises(RecoveryIntegrityError, match="does not match its database index"):
            reopened.get(record.record_id)
    finally:
        reopened.close()



def _event_envelope(**overrides):
    values = {
        "record_id": "recovery:event-integrity",
        "record_version": 2,
        "event_type": "record.transitioned",
        "payload": {"from_state": "prepared", "to_state": "aborted", "reason_code": "test"},
        "created_at": "2026-01-01T00:00:00+00:00",
        "previous_digest": hashlib.sha256(b"previous").hexdigest(),
        "key_id": "test-key-v1",
    }
    values.update(overrides)
    return _canonical_event_envelope(**values)


def test_audit_event_envelope_is_canonical_and_domain_separated():
    first = _event_envelope(payload={"z": 1, "a": {"y": 2, "x": 3}})
    second = _event_envelope(payload={"a": {"x": 3, "y": 2}, "z": 1})
    assert first == second
    assert first.startswith(b"AIOS-H010-D3-AUDIT-EVENT-CANONICAL-v1\\0")
    assert first != _canonical(_record())


def test_audit_event_authenticator_detects_envelope_and_digest_tampering():
    protector = HMACSHA256RecordProtector(_KEY)
    envelope = _event_envelope()
    digest = _audit_event_digest(envelope)
    authenticator = _audit_event_authenticator(protector, envelope, digest)

    assert _verify_audit_event_authenticator(protector, envelope, digest, authenticator)
    assert not _verify_audit_event_authenticator(
        protector, envelope + b" ", digest, authenticator,
    )
    changed_digest = hashlib.sha256(b"tampered").digest()
    assert not _verify_audit_event_authenticator(
        protector, envelope, changed_digest, authenticator,
    )
    assert not _verify_audit_event_authenticator(
        protector, envelope, digest, b"tampered-authenticator",
    )


@pytest.mark.parametrize(
    "overrides",
    [
        {"record_version": 0},
        {"protocol_version": 2},
        {"previous_digest": "not-a-digest"},
        {"payload": ["not", "an", "object"]},
        {"payload": {"not_finite": float("nan")}},
    ],
)
def test_audit_event_envelope_rejects_invalid_or_noncanonical_fields(overrides):
    with pytest.raises(ValueError):
        _event_envelope(**overrides)


def _event_chain_head(**overrides):
    values = {
        "record_id": "recovery:event-integrity",
        "last_event_id": 7,
        "last_record_version": 4,
        "chain_digest": hashlib.sha256(b"chain").hexdigest(),
        "key_id": "test-key-v1",
    }
    values.update(overrides)
    return _canonical_event_chain_head(**values)


def test_event_chain_head_is_canonical_and_authenticated():
    protector = HMACSHA256RecordProtector(_KEY)
    first = _event_chain_head()
    second = _event_chain_head(
        record_id="recovery:event-integrity",
        last_event_id=7,
        last_record_version=4,
        chain_digest=hashlib.sha256(b"chain").hexdigest(),
        key_id="test-key-v1",
    )
    assert first == second
    assert first.startswith(b"AIOS-H010-D3-EVENT-CHAIN-HEAD-v1\\0")
    authenticator = _event_chain_head_authenticator(protector, first)
    assert _verify_event_chain_head_authenticator(protector, first, authenticator)
    assert not _verify_event_chain_head_authenticator(protector, first + b" ", authenticator)
    assert not _verify_event_chain_head_authenticator(protector, first, b"tampered")


@pytest.mark.parametrize(
    "overrides",
    [
        {"last_event_id": 0},
        {"last_record_version": True},
        {"chain_digest": "not-a-digest"},
        {"protocol_version": 2},
    ],
)
def test_event_chain_head_rejects_invalid_fields(overrides):
    with pytest.raises(ValueError):
        _event_chain_head(**overrides)


def test_recovery_transition_persists_authenticated_event_and_advances_chain_head(tmp_path):
    db_path = tmp_path / "authenticated-transition.db"
    store = _store(db_path)
    record = _record()
    try:
        store.create(record)
        updated = store.transition(
            record.record_id,
            expected_version=1,
            new_state=PreparedCallState.ABORTED,
            reason_code="authenticated-chain-test",
        )
        assert updated.version == 2
        assert store.get(record.record_id) == updated
        events = store.list_events(record.record_id)
        assert len(events) == 2
        assert events[-1]["record_version"] == 2
        with sqlite3.connect(db_path) as raw:
            event = raw.execute(
                "SELECT integrity_status, protocol_version, key_id, previous_digest, "
                "event_digest, authenticator FROM prepared_call_recovery_events "
                "WHERE record_id = ? AND record_version = 2",
                (record.record_id,),
            ).fetchone()
            head = raw.execute(
                "SELECT last_event_id, last_record_version, chain_digest "
                "FROM prepared_call_recovery_event_chain_heads WHERE record_id = ?",
                (record.record_id,),
            ).fetchone()
        assert event[0] == "authenticated"
        assert event[1] == 1
        assert event[2] == HMACSHA256RecordProtector(_KEY).key_id
        assert event[3] is not None
        assert isinstance(event[4], bytes) and len(event[4]) == 32
        assert isinstance(event[5], bytes) and event[5]
        assert head[0] == events[-1]["event_id"]
        assert head[1] == 2
        assert head[2] == event[4].hex()
    finally:
        store.close()


@pytest.mark.parametrize("tamper", ["payload", "event_type", "created_at", "record_id", "digest", "authenticator", "previous_digest", "key_id", "delete"])
def test_recovery_authenticated_transition_event_tampering_fails_closed(tmp_path, tamper):
    db_path = tmp_path / f"authenticated-event-{tamper}.db"
    store = _store(db_path)
    record = _record()
    store.create(record)
    store.transition(
        record.record_id, expected_version=1,
        new_state=PreparedCallState.ABORTED, reason_code="tamper-setup",
    )
    store.close()

    with sqlite3.connect(db_path) as raw:
        raw.execute("DROP TRIGGER prepared_call_recovery_events_no_update")
        raw.execute("DROP TRIGGER prepared_call_recovery_events_no_delete")
        if tamper == "payload":
            raw.execute(
                "UPDATE prepared_call_recovery_events SET payload_json = ? "
                "WHERE record_id = ? AND record_version = 2",
                ('{"reason_code":"tampered"}', record.record_id),
            )
        elif tamper == "event_type":
            raw.execute(
                "UPDATE prepared_call_recovery_events SET event_type = ? "
                "WHERE record_id = ? AND record_version = 2",
                ("record.relabelled", record.record_id),
            )
        elif tamper == "created_at":
            raw.execute(
                "UPDATE prepared_call_recovery_events SET created_at = ? "
                "WHERE record_id = ? AND record_version = 2",
                ("2026-01-01T00:00:00+00:00", record.record_id),
            )
        elif tamper == "record_id":
            raw.execute(
                "UPDATE prepared_call_recovery_events SET record_id = ? "
                "WHERE record_id = ? AND record_version = 2",
                (record.record_id + ":substituted", record.record_id),
            )
        elif tamper == "digest":
            raw.execute(
                "UPDATE prepared_call_recovery_events SET event_digest = ? "
                "WHERE record_id = ? AND record_version = 2",
                (b"0" * 32, record.record_id),
            )
        elif tamper == "authenticator":
            raw.execute(
                "UPDATE prepared_call_recovery_events SET authenticator = ? "
                "WHERE record_id = ? AND record_version = 2",
                (b"tampered", record.record_id),
            )
        elif tamper == "previous_digest":
            raw.execute(
                "UPDATE prepared_call_recovery_events SET previous_digest = ? "
                "WHERE record_id = ? AND record_version = 2",
                ("0" * 64, record.record_id),
            )
        elif tamper == "key_id":
            raw.execute(
                "UPDATE prepared_call_recovery_events SET key_id = ? "
                "WHERE record_id = ? AND record_version = 2",
                ("rotated-without-authorization", record.record_id),
            )
        else:
            raw.execute(
                "DELETE FROM prepared_call_recovery_events "
                "WHERE record_id = ? AND record_version = 2",
                (record.record_id,),
            )

    reopened = _store(db_path)
    try:
        with pytest.raises(RecoveryIntegrityError):
            reopened.get(record.record_id)
        with pytest.raises(RecoveryIntegrityError):
            reopened.list_events(record.record_id)
    finally:
        reopened.close()


def test_recovery_chain_head_update_failure_rolls_back_record_and_event(tmp_path):
    db_path = tmp_path / "chain-head-write-failure.db"
    store = _store(db_path)
    record = _record()
    try:
        store.create(record)
        before_events = store.list_events(record.record_id)
        with sqlite3.connect(db_path) as raw:
            raw.execute("""
                CREATE TRIGGER reject_chain_head_update
                BEFORE UPDATE ON prepared_call_recovery_event_chain_heads
                BEGIN SELECT RAISE(ABORT, 'injected chain-head write failure'); END;
            """)
        with pytest.raises(Exception):
            store.transition(
                record.record_id, expected_version=1,
                new_state=PreparedCallState.ABORTED,
                reason_code="chain-head-write-failure",
            )
        assert store.get(record.record_id) == record
        assert store.list_events(record.record_id) == before_events
    finally:
        store.close()


def _create_two_transition_chain(store, record):
    store.create(record)
    awaiting = store.transition(
        record.record_id, expected_version=1,
        new_state=PreparedCallState.AWAITING_APPROVAL,
        reason_code="chain-order-setup", approval_ref="approval:chain-test",
    )
    return store.transition(
        record.record_id, expected_version=awaiting.version,
        new_state=PreparedCallState.APPROVED,
        reason_code="chain-order-setup-approved",
    )


@pytest.mark.parametrize("tamper", ["delete_interior", "reorder"])
def test_recovery_authenticated_chain_internal_history_tampering_fails_closed(tmp_path, tamper):
    db_path = tmp_path / f"authenticated-chain-{tamper}.db"
    store = _store(db_path)
    record = _record()
    final_record = _create_two_transition_chain(store, record)
    assert final_record.version == 3
    store.close()

    with sqlite3.connect(db_path) as raw:
        raw.execute("DROP TRIGGER prepared_call_recovery_events_no_update")
        raw.execute("DROP TRIGGER prepared_call_recovery_events_no_delete")
        rows = raw.execute(
            "SELECT event_id, record_version FROM prepared_call_recovery_events "
            "WHERE record_id = ? ORDER BY record_version",
            (record.record_id,),
        ).fetchall()
        assert len(rows) == 3
        if tamper == "delete_interior":
            raw.execute(
                "DELETE FROM prepared_call_recovery_events "
                "WHERE record_id = ? AND record_version = 2",
                (record.record_id,),
            )
        else:
            first_id, second_id = rows[1][0], rows[2][0]
            temporary_id = max(row[0] for row in rows) + 1000
            raw.execute(
                "UPDATE prepared_call_recovery_events SET event_id = ? "
                "WHERE event_id = ?", (temporary_id, first_id),
            )
            raw.execute(
                "UPDATE prepared_call_recovery_events SET event_id = ? "
                "WHERE event_id = ?", (first_id, second_id),
            )
            raw.execute(
                "UPDATE prepared_call_recovery_events SET event_id = ? "
                "WHERE event_id = ?", (second_id, temporary_id),
            )

    reopened = _store(db_path)
    try:
        with pytest.raises(RecoveryIntegrityError):
            reopened.get(record.record_id)
        with pytest.raises(RecoveryIntegrityError):
            reopened.list_events(record.record_id)
    finally:
        reopened.close()


def test_recovery_creation_event_is_authenticated_and_tampering_fails_closed(tmp_path):
    db_path = tmp_path / "authenticated-create-event.db"
    store = _store(db_path)
    record = _record()
    store.create(record)
    store.close()

    with sqlite3.connect(db_path) as raw:
        event = raw.execute(
            "SELECT integrity_status, previous_digest, event_digest, authenticator "
            "FROM prepared_call_recovery_events WHERE record_id = ? AND record_version = 1",
            (record.record_id,),
        ).fetchone()
        head = raw.execute(
            "SELECT chain_digest FROM prepared_call_recovery_event_chain_heads WHERE record_id = ?",
            (record.record_id,),
        ).fetchone()
    assert event[0] == "authenticated"
    assert event[1] == _event_genesis_digest(record.record_id)
    assert isinstance(event[2], bytes) and len(event[2]) == 32
    assert isinstance(event[3], bytes) and event[3]
    assert head[0] == event[2].hex()

    with sqlite3.connect(db_path) as raw:
        raw.execute("DROP TRIGGER prepared_call_recovery_events_no_update")
        raw.execute(
            "UPDATE prepared_call_recovery_events SET payload_json = ? "
            "WHERE record_id = ? AND record_version = 1",
            ('{"state":"aborted","reason_code":"tampered"}', record.record_id),
        )

    reopened = _store(db_path)
    try:
        with pytest.raises(RecoveryIntegrityError):
            reopened.get(record.record_id)
        with pytest.raises(RecoveryIntegrityError):
            reopened.list_events(record.record_id)
    finally:
        reopened.close()


def test_recovery_list_events_authenticates_parent_record_index(tmp_path):
    db_path = tmp_path / "authenticated-parent-index.db"
    store = _store(db_path)
    record = _record()
    store.create(record)
    store.close()

    with sqlite3.connect(db_path) as raw:
        raw.execute(
            "UPDATE prepared_call_recovery SET record_version = 99 WHERE record_id = ?",
            (record.record_id,),
        )

    reopened = _store(db_path)
    try:
        with pytest.raises(RecoveryIntegrityError):
            reopened.list_events(record.record_id)
    finally:
        reopened.close()


def test_recovery_transition_rejects_tampered_event_chain_without_writes(tmp_path):
    db_path = tmp_path / "tampered-event-transition-no-writes.db"
    store = _store(db_path)
    record = _record()
    terminal = store.transition(
        record.record_id, expected_version=1,
        new_state=PreparedCallState.ABORTED, reason_code="tamper-setup",
    ) if False else None
    store.create(record)
    store.transition(
        record.record_id, expected_version=1,
        new_state=PreparedCallState.ABORTED, reason_code="tamper-setup",
    )
    store.close()

    with sqlite3.connect(db_path) as raw:
        raw.execute("DROP TRIGGER prepared_call_recovery_events_no_update")
        raw.execute(
            "UPDATE prepared_call_recovery_events SET payload_json = ? "
            "WHERE record_id = ? AND record_version = 2",
            ('{"reason_code":"tampered"}', record.record_id),
        )
        before_record = raw.execute(
            "SELECT record_version, state, payload_json, authenticator "
            "FROM prepared_call_recovery WHERE record_id = ?",
            (record.record_id,),
        ).fetchone()
        before_events = raw.execute(
            "SELECT event_id, record_version, event_type, payload_json, event_digest, authenticator "
            "FROM prepared_call_recovery_events WHERE record_id = ? ORDER BY event_id",
            (record.record_id,),
        ).fetchall()
        before_head = raw.execute(
            "SELECT last_event_id, last_record_version, chain_digest, authenticator "
            "FROM prepared_call_recovery_event_chain_heads WHERE record_id = ?",
            (record.record_id,),
        ).fetchone()

    reopened = _store(db_path)
    try:
        with pytest.raises(RecoveryIntegrityError):
            reopened.transition(
                record.record_id, expected_version=2,
                new_state=PreparedCallState.RECONCILED,
                reason_code="must-not-write",
            )
    finally:
        reopened.close()

    with sqlite3.connect(db_path) as raw:
        assert raw.execute(
            "SELECT record_version, state, payload_json, authenticator "
            "FROM prepared_call_recovery WHERE record_id = ?",
            (record.record_id,),
        ).fetchone() == before_record
        assert raw.execute(
            "SELECT event_id, record_version, event_type, payload_json, event_digest, authenticator "
            "FROM prepared_call_recovery_events WHERE record_id = ? ORDER BY event_id",
            (record.record_id,),
        ).fetchall() == before_events
        assert raw.execute(
            "SELECT last_event_id, last_record_version, chain_digest, authenticator "
            "FROM prepared_call_recovery_event_chain_heads WHERE record_id = ?",
            (record.record_id,),
        ).fetchone() == before_head


def _race_authenticated_transition(db_path, start, results, reason_code):
    store = _store(db_path)
    try:
        if not start.wait(15):
            results.put("start-timeout")
            return
        try:
            updated = store.transition(
                "recovery:integrity",
                expected_version=1,
                new_state=PreparedCallState.ABORTED,
                reason_code=reason_code,
            )
            results.put(("committed", updated.version))
        except Exception as exc:
            results.put(("rejected", type(exc).__name__))
    finally:
        store.close()


def test_recovery_authenticated_event_chain_same_record_cross_process_race(tmp_path):
    db_path = tmp_path / "authenticated-event-chain-race.db"
    store = _store(db_path)
    record = _record()
    store.create(record)
    store.close()

    context = multiprocessing.get_context("spawn")
    start = context.Event()
    results = context.Queue()
    processes = [
        context.Process(
            target=_race_authenticated_transition,
            args=(str(db_path), start, results, f"race-{index}"),
        )
        for index in range(2)
    ]
    for process in processes:
        process.start()
    try:
        start.set()
        outcomes = [results.get(timeout=20) for _ in processes]
        for process in processes:
            process.join(20)
            assert not process.is_alive(), "transition race worker did not exit"
            assert process.exitcode == 0
    finally:
        for process in processes:
            if process.is_alive():
                process.kill()
                process.join(10)

    assert sum(1 for outcome in outcomes if outcome == ("committed", 2)) == 1
    assert sum(
        1 for outcome in outcomes
        if outcome == ("rejected", "RecoveryVersionConflict")
    ) == 1

    reopened = _store(db_path)
    try:
        final_record = reopened.get(record.record_id)
        events = reopened.list_events(record.record_id)
        assert final_record.version == 2
        assert final_record.state is PreparedCallState.ABORTED
        assert [event["record_version"] for event in events] == [1, 2]
        assert [event["event_type"] for event in events] == [
            "record.created", "record.transitioned",
        ]
    finally:
        reopened.close()


@pytest.mark.parametrize(
    ("mutation", "sql", "parameters"),
    [
        (
            "event_count",
            "UPDATE prepared_call_recovery_event_id_heads SET event_count = event_count + 1 WHERE record_id = ?",
            (),
        ),
        (
            "last_event_id",
            "UPDATE prepared_call_recovery_event_id_heads SET last_event_id = last_event_id + 1 WHERE record_id = ?",
            (),
        ),
        (
            "identity_digest",
            "UPDATE prepared_call_recovery_event_id_heads SET identity_digest = ? WHERE record_id = ?",
            ("0" * 64,),
        ),
        (
            "key_id",
            "UPDATE prepared_call_recovery_event_id_heads SET key_id = ? WHERE record_id = ?",
            ("recovery:unknown-key-version",),
        ),
        (
            "authenticator",
            "UPDATE prepared_call_recovery_event_id_heads SET authenticator = ? WHERE record_id = ?",
            (b"tampered-authenticator",),
        ),
        (
            "delete",
            "DELETE FROM prepared_call_recovery_event_id_heads WHERE record_id = ?",
            (),
        ),
    ],
)
@pytest.mark.parametrize("operation", ["get", "list_events", "transition"])
def test_recovery_event_id_identity_head_tampering_fails_closed(
    tmp_path, mutation, sql, parameters, operation,
):
    db_path = tmp_path / f"event-id-head-{mutation}-{operation}.db"
    record = _record()
    store = _store(db_path)
    store.create(record)
    store.close()

    with sqlite3.connect(db_path) as raw:
        raw.execute(sql, (*parameters, record.record_id))
        raw.commit()

    reopened = _store(db_path)
    try:
        with pytest.raises(RecoveryIntegrityError):
            if operation == "get":
                reopened.get(record.record_id)
            elif operation == "list_events":
                reopened.list_events(record.record_id)
            else:
                reopened.transition(
                    record.record_id, expected_version=1,
                    new_state=PreparedCallState.ABORTED,
                    reason_code="tampered_event_id_head",
                )
    finally:
        reopened.close()


def test_recovery_v6_migration_signs_outside_write_transaction_and_rejects_stale_snapshot(tmp_path):
    db_path = tmp_path / "v6-signing-source-cas.db"
    store = _store(db_path)
    record = _record()
    store.create(record)
    store.close()

    with sqlite3.connect(db_path) as raw:
        raw.execute("DROP TABLE prepared_call_recovery_event_id_heads")
        raw.execute("PRAGMA user_version = 5")
        raw.commit()

    delegate = HMACSHA256RecordProtector(_KEY)

    class MutatingProtector:
        key_id = delegate.key_id
        mutated = False

        def protect(self, canonical_payload):
            if not self.mutated:
                # A second writer can commit here only when migration signing
                # is not holding SQLite's IMMEDIATE write transaction.
                with sqlite3.connect(db_path, timeout=1) as raw:
                    raw.execute(
                        "DROP TRIGGER IF EXISTS prepared_call_recovery_events_no_update"
                    )
                    raw.execute(
                        "UPDATE prepared_call_recovery_events SET created_at = ? "
                        "WHERE record_id = ?",
                        ("2099-01-01T00:00:00+00:00", record.record_id),
                    )
                    raw.commit()
                self.mutated = True
            return delegate.protect(canonical_payload)

        def verify(self, canonical_payload, authenticator):
            return delegate.verify(canonical_payload, authenticator)

    mutating_protector = MutatingProtector()
    with pytest.raises(RecoveryVersionConflict, match="source changed"):
        SQLitePreparedCallRecoveryStore(
            str(db_path), protector=mutating_protector,
        )

    assert mutating_protector.mutated
    with sqlite3.connect(db_path) as raw:
        assert raw.execute("PRAGMA user_version").fetchone()[0] == 5
        assert raw.execute(
            "SELECT created_at FROM prepared_call_recovery_events WHERE record_id = ?",
            (record.record_id,),
        ).fetchone()[0] == "2099-01-01T00:00:00+00:00"
        assert raw.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' "
            "AND name = 'prepared_call_recovery_event_id_heads'"
        ).fetchone() is None


def test_recovery_v6_apply_primitive_preserves_verified_existing_head_table():
    connection = sqlite3.connect(":memory:")
    connection.row_factory = sqlite3.Row
    connection.execute(
        "CREATE TABLE prepared_call_recovery (record_id TEXT PRIMARY KEY)"
    )
    connection.execute("""
        CREATE TABLE prepared_call_recovery_event_id_heads (
            record_id TEXT PRIMARY KEY,
            event_count INTEGER NOT NULL,
            last_event_id INTEGER NOT NULL,
            identity_digest TEXT NOT NULL,
            key_id TEXT NOT NULL,
            authenticator BLOB NOT NULL
        )
    """)
    connection.execute(
        "INSERT INTO prepared_call_recovery_event_id_heads "
        "(record_id, event_count, last_event_id, identity_digest, key_id, authenticator) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        ("record:preserve", 2, 9, "digest", "key:original", b"original-signature"),
    )
    connection.commit()

    connection.execute("BEGIN IMMEDIATE")
    _apply_recovery_schema_v6(
        connection, (), preserve_existing=True,
    )
    assert connection.in_transaction
    assert connection.execute("PRAGMA user_version").fetchone()[0] == 6
    preserved = connection.execute(
        "SELECT key_id, authenticator FROM prepared_call_recovery_event_id_heads "
        "WHERE record_id = ?",
        ("record:preserve",),
    ).fetchone()
    assert preserved["key_id"] == "key:original"
    assert preserved["authenticator"] == b"original-signature"
    connection.execute("ROLLBACK")
    connection.close()


def test_recovery_v6_apply_primitive_preserves_caller_transaction_and_rolls_back():
    connection = sqlite3.connect(":memory:")
    connection.row_factory = sqlite3.Row
    connection.execute(
        "CREATE TABLE prepared_call_recovery (record_id TEXT PRIMARY KEY)"
    )
    connection.commit()

    connection.execute("BEGIN IMMEDIATE")
    _apply_recovery_schema_v6(
        connection,
        (("record:v6-primitive", 1, 7, "identity-digest", "key:history", b"sig"),),
        preserve_existing=False,
    )
    assert connection.in_transaction
    assert connection.execute("PRAGMA user_version").fetchone()[0] == 6
    assert connection.execute(
        "SELECT last_event_id, key_id FROM prepared_call_recovery_event_id_heads "
        "WHERE record_id = ?",
        ("record:v6-primitive",),
    ).fetchone()["last_event_id"] == 7

    connection.execute("ROLLBACK")
    assert connection.execute("PRAGMA user_version").fetchone()[0] == 0
    assert connection.execute(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' "
        "AND name = 'prepared_call_recovery_event_id_heads'"
    ).fetchone() is None
    connection.close()


def test_recovery_v7_apply_primitive_preserves_caller_transaction_and_rolls_back():
    connection = sqlite3.connect(":memory:")
    connection.row_factory = sqlite3.Row
    connection.commit()

    connection.execute("BEGIN IMMEDIATE")
    _apply_recovery_schema_v7(connection, 42)
    assert connection.in_transaction
    assert connection.execute("PRAGMA user_version").fetchone()[0] == 7
    assert connection.execute(
        "SELECT high_water FROM prepared_call_recovery_event_id_allocator "
        "WHERE singleton = 1"
    ).fetchone()["high_water"] == 42

    connection.execute("ROLLBACK")
    assert connection.execute("PRAGMA user_version").fetchone()[0] == 0
    assert connection.execute(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' "
        "AND name = 'prepared_call_recovery_event_id_allocator'"
    ).fetchone() is None
    connection.close()


def test_recovery_v4_apply_primitive_preserves_caller_transaction_and_rolls_back():
    connection = sqlite3.connect(":memory:")
    connection.row_factory = sqlite3.Row
    connection.execute(
        "CREATE TABLE prepared_call_recovery (record_id TEXT PRIMARY KEY)"
    )
    connection.execute(
        "INSERT INTO prepared_call_recovery (record_id) VALUES (?)",
        ("record:v4-primitive",),
    )
    connection.commit()

    connection.execute("BEGIN IMMEDIATE")
    _apply_recovery_schema_v4(
        connection,
        ((
            "record:v4-primitive", 3, 3, "chain-digest",
            "key:historical", b"signature",
        ),),
    )

    assert connection.in_transaction
    assert connection.execute("PRAGMA user_version").fetchone()[0] == 4
    head = connection.execute(
        "SELECT chain_digest, key_id FROM prepared_call_recovery_event_chain_heads "
        "WHERE record_id = ?",
        ("record:v4-primitive",),
    ).fetchone()
    assert head["chain_digest"] == "chain-digest"
    assert head["key_id"] == "key:historical"

    connection.execute("ROLLBACK")
    assert connection.execute("PRAGMA user_version").fetchone()[0] == 0
    assert connection.execute(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' "
        "AND name = 'prepared_call_recovery_event_chain_heads'"
    ).fetchone() is None
    connection.close()


def test_recovery_v3_apply_primitive_preserves_caller_transaction_and_rolls_back():
    connection = sqlite3.connect(":memory:")
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    connection.execute(
        "CREATE TABLE prepared_call_recovery (record_id TEXT PRIMARY KEY)"
    )
    connection.execute(
        "INSERT INTO prepared_call_recovery (record_id) VALUES (?)",
        ("record:v3-primitive",),
    )
    connection.commit()

    connection.execute("BEGIN IMMEDIATE")
    _apply_recovery_schema_v3(
        connection,
        ((
            "record:v3-primitive", 1, 1, "prefix-digest",
            "key:historical", "2026-12-29T00:00:00+00:00", b"signature",
        ),),
    )

    assert connection.in_transaction
    assert connection.execute("PRAGMA user_version").fetchone()[0] == 3
    assert connection.execute(
        "SELECT key_id, prefix_digest FROM prepared_call_recovery_legacy_anchors "
        "WHERE record_id = ?",
        ("record:v3-primitive",),
    ).fetchone()["key_id"] == "key:historical"

    connection.execute("ROLLBACK")
    assert connection.execute("PRAGMA user_version").fetchone()[0] == 0
    assert connection.execute(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' "
        "AND name = 'prepared_call_recovery_legacy_anchors'"
    ).fetchone() is None
    connection.close()


def test_recovery_v5_apply_primitive_preserves_caller_transaction_and_rolls_back():
    connection = sqlite3.connect(":memory:")
    connection.row_factory = sqlite3.Row
    connection.execute(
        "CREATE TABLE prepared_call_recovery (record_id TEXT PRIMARY KEY)"
    )
    connection.execute(
        "INSERT INTO prepared_call_recovery (record_id) VALUES (?)",
        ("record:primitive",),
    )
    connection.commit()

    connection.execute("BEGIN IMMEDIATE")
    _apply_recovery_schema_v5(
        connection, (("record:primitive", "key:v4-anchor"),),
    )

    assert connection.in_transaction
    assert connection.execute("PRAGMA user_version").fetchone()[0] == 5
    assert connection.execute(
        "SELECT key_id FROM prepared_call_recovery WHERE record_id = ?",
        ("record:primitive",),
    ).fetchone()["key_id"] == "key:v4-anchor"

    connection.execute("ROLLBACK")
    columns = {
        row["name"] for row in connection.execute(
            "PRAGMA table_info(prepared_call_recovery)"
        ).fetchall()
    }
    assert "key_id" not in columns
    assert connection.execute("PRAGMA user_version").fetchone()[0] == 0
    connection.close()


def test_recovery_v5_apply_primitive_preserves_matching_existing_key_identity():
    connection = sqlite3.connect(":memory:")
    connection.row_factory = sqlite3.Row
    connection.execute(
        "CREATE TABLE prepared_call_recovery (record_id TEXT PRIMARY KEY, key_id TEXT)"
    )
    connection.execute(
        "INSERT INTO prepared_call_recovery (record_id, key_id) VALUES (?, ?)",
        ("record:existing", "key:historical"),
    )
    connection.commit()

    connection.execute("BEGIN IMMEDIATE")
    _apply_recovery_schema_v5(
        connection, (("record:existing", "key:historical"),),
    )
    assert connection.in_transaction
    assert connection.execute(
        "SELECT key_id FROM prepared_call_recovery WHERE record_id = ?",
        ("record:existing",),
    ).fetchone()["key_id"] == "key:historical"
    connection.execute("ROLLBACK")
    connection.close()


def test_recovery_v5_to_v6_migration_rejects_preexisting_cross_record_event_id_swap(tmp_path):
    db_path = tmp_path / "v5-cross-record-event-id-tamper.db"
    store = _store(db_path)
    first = _record()
    second = replace(first, record_id="recovery:integrity:second")
    try:
        store.create(first)
        store.create(second)
    finally:
        store.close()

    with sqlite3.connect(db_path) as raw:
        first_id = raw.execute(
            "SELECT event_id FROM prepared_call_recovery_events WHERE record_id = ?",
            (first.record_id,),
        ).fetchone()[0]
        second_id = raw.execute(
            "SELECT event_id FROM prepared_call_recovery_events WHERE record_id = ?",
            (second.record_id,),
        ).fetchone()[0]
        # Simulate direct database-file tampering: append-only triggers are
        # application-level guards, not protection against an attacker who can
        # rewrite the SQLite schema and rows.
        raw.execute("DROP TRIGGER prepared_call_recovery_events_no_update")
        raw.execute("DROP TRIGGER prepared_call_recovery_events_no_delete")
        # Move the first row out of the way before swapping globally unique IDs.
        raw.execute(
            "UPDATE prepared_call_recovery_events SET event_id = 1000000 WHERE record_id = ?",
            (first.record_id,),
        )
        raw.execute(
            "UPDATE prepared_call_recovery_events SET event_id = ? WHERE record_id = ?",
            (first_id, second.record_id),
        )
        raw.execute(
            "UPDATE prepared_call_recovery_events SET event_id = ? WHERE record_id = ?",
            (second_id, first.record_id),
        )
        raw.execute("DROP TABLE prepared_call_recovery_event_id_heads")
        raw.execute("PRAGMA user_version = 5")
        raw.commit()

    with pytest.raises(RecoveryIntegrityError):
        _store(db_path)

    # The failed migration must roll back both its schema objects and version bump.
    with sqlite3.connect(db_path) as raw:
        assert raw.execute("PRAGMA user_version").fetchone()[0] == 5
        identity_head_table = raw.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' "
            "AND name = 'prepared_call_recovery_event_id_heads'"
        ).fetchone()
        assert identity_head_table is None


def test_recovery_event_id_reservations_are_durable_and_allow_gaps(tmp_path):
    db_path = tmp_path / "event-id-reservations.db"
    store = _store(db_path)
    try:
        abandoned = store._reserve_event_id()
        assert abandoned == 1
        assert not store._db.in_transaction
    finally:
        store.close()

    reopened = _store(db_path)
    record = _record()
    try:
        reserved = reopened._reserve_event_id()
        assert reserved == 2
        assert not reopened._db.in_transaction
        reopened.create(record)
        events = reopened.list_events(record.record_id)
        assert [event["event_id"] for event in events] == [3]
        with sqlite3.connect(db_path) as raw:
            assert raw.execute(
                "SELECT high_water FROM prepared_call_recovery_event_id_allocator "
                "WHERE singleton = 1"
            ).fetchone()[0] == 3
    finally:
        reopened.close()


def _reserve_recovery_event_id_in_process(db_path, start, results):
    store = _store(db_path)
    try:
        if not start.wait(15):
            results.put("start-timeout")
            return
        results.put(store._reserve_event_id())
    except Exception as exc:
        results.put(type(exc).__name__)
    finally:
        store.close()


def test_recovery_event_id_reservations_are_unique_across_processes(tmp_path):
    db_path = tmp_path / "event-id-reservations-process-race.db"
    store = _store(db_path)
    store.close()

    context = multiprocessing.get_context("spawn")
    start = context.Event()
    results = context.Queue()
    processes = [
        context.Process(
            target=_reserve_recovery_event_id_in_process,
            args=(str(db_path), start, results),
        )
        for _ in range(6)
    ]
    for process in processes:
        process.start()
    try:
        start.set()
        reserved = [results.get(timeout=30) for _ in processes]
        for process in processes:
            process.join(30)
            assert not process.is_alive(), "event-ID reservation worker did not exit"
            assert process.exitcode == 0
    finally:
        for process in processes:
            if process.is_alive():
                process.kill()
                process.join(10)

    assert sorted(reserved) == [1, 2, 3, 4, 5, 6]
    reopened = _store(db_path)
    try:
        assert reopened._reserve_event_id() == 7
    finally:
        reopened.close()


def test_recovery_v6_to_v7_migration_seeds_allocator_after_verified_history(tmp_path):
    db_path = tmp_path / "event-id-allocator-v6-migration.db"
    store = _store(db_path)
    record = _record()
    store.create(record)
    store.close()

    with sqlite3.connect(db_path) as raw:
        raw.execute("DROP TABLE prepared_call_recovery_event_id_allocator")
        raw.execute("PRAGMA user_version = 6")
        raw.commit()

    migrated = _store(db_path)
    try:
        with sqlite3.connect(db_path) as raw:
            assert raw.execute("PRAGMA user_version").fetchone()[0] == 7
            assert raw.execute(
                "SELECT high_water FROM prepared_call_recovery_event_id_allocator "
                "WHERE singleton = 1"
            ).fetchone()[0] == 1
        assert migrated._reserve_event_id() == 2
    finally:
        migrated.close()


def test_recovery_event_id_allocator_rollback_below_committed_history_fails_closed(tmp_path):
    db_path = tmp_path / "event-id-allocator-rollback.db"
    store = _store(db_path)
    record = _record()
    store.create(record)
    store.close()

    with sqlite3.connect(db_path) as raw:
        raw.execute(
            "UPDATE prepared_call_recovery_event_id_allocator "
            "SET high_water = 0 WHERE singleton = 1"
        )
        raw.commit()

    with pytest.raises(RecoveryIntegrityError, match="allocator state is inconsistent"):
        _store(db_path)


def test_recovery_event_id_cas_loser_consumes_reservation_without_reuse(tmp_path):
    db_path = tmp_path / "event-id-cas-loser-gap.db"
    store = _store(db_path)
    first = _record()
    second = replace(first, record_id="recovery:event-id:second")
    try:
        store.create(first)
        updated = store.transition(
            first.record_id,
            expected_version=1,
            new_state=PreparedCallState.ABORTED,
            reason_code="first_transition",
        )
        assert updated.version == 2

        with pytest.raises(RecoveryVersionConflict):
            store.transition(
                first.record_id,
                expected_version=1,
                new_state=PreparedCallState.ABORTED,
                reason_code="stale_cas_loser",
            )

        store.create(second)
        first_ids = [event["event_id"] for event in store.list_events(first.record_id)]
        second_ids = [event["event_id"] for event in store.list_events(second.record_id)]
        assert first_ids == [1, 2]
        assert second_ids == [4]
        assert store._db.execute(
            "SELECT high_water FROM prepared_call_recovery_event_id_allocator "
            "WHERE singleton = 1"
        ).fetchone()[0] == 4
    finally:
        store.close()


def test_recovery_event_id_allocator_exhaustion_fails_without_overflow(tmp_path):
    db_path = tmp_path / "event-id-allocator-exhaustion.db"
    store = _store(db_path)
    try:
        maximum = 2**63 - 1
        store._db.execute(
            "UPDATE prepared_call_recovery_event_id_allocator "
            "SET high_water = ? WHERE singleton = 1",
            (maximum,),
        )
        store._db.commit()

        with pytest.raises(RecoveryStoreError, match="allocator is exhausted"):
            store._reserve_event_id()

        assert not store._db.in_transaction
        assert store._db.execute(
            "SELECT high_water FROM prepared_call_recovery_event_id_allocator "
            "WHERE singleton = 1"
        ).fetchone()[0] == maximum
    finally:
        store.close()



def test_migration_snapshot_captures_real_v7_recovery_store_schema_and_rows(tmp_path):
    db_path = tmp_path / "real-v7-snapshot.db"
    store = _store(db_path)
    record = _record()
    try:
        store.create(record)
        with sqlite3.connect(db_path) as raw:
            snapshot = capture_recovery_migration_snapshot(
                raw, database_id="recovery-db:real-v7",
            )
            payload = json.loads(snapshot.canonical_payload)
            tables = {item["name"]: item for item in payload["tables"]}
            schema_objects = payload["schema_objects"]

        expected_tables = {
            "prepared_call_recovery",
            "prepared_call_recovery_events",
            "prepared_call_recovery_legacy_anchors",
            "prepared_call_recovery_event_chain_heads",
            "prepared_call_recovery_event_id_heads",
            "prepared_call_recovery_event_id_allocator",
        }
        assert snapshot.schema_version == 7
        assert set(tables) == expected_tables
        assert all(tables[name]["present"] for name in expected_tables)
        assert len(tables["prepared_call_recovery"]["rows"]) == 1
        assert len(tables["prepared_call_recovery_events"]["rows"]) == 1
        assert len(tables["prepared_call_recovery_legacy_anchors"]["rows"]) == 1
        assert len(tables["prepared_call_recovery_event_chain_heads"]["rows"]) == 1
        assert len(tables["prepared_call_recovery_event_id_heads"]["rows"]) == 1
        assert tables["prepared_call_recovery_event_id_allocator"]["rows"] == [[1, 1]]
        assert any(
            item[0] == "trigger"
            and item[1] == "prepared_call_recovery_events_no_update"
            for item in schema_objects
        )
        assert any(
            item[0] == "index"
            and item[1] == "idx_prepared_call_recovery_events"
            for item in schema_objects
        )
    finally:
        store.close()



def test_complete_migration_inventory_is_derived_from_real_v7_store(tmp_path):
    db_path = tmp_path / "real-v7-complete-migration.db"
    store = _store(db_path)
    record = _record()
    protector = HMACSHA256RecordProtector(_KEY)
    class Signer:
        key_id = protector.key_id

        def sign(self, key_id, canonical_payload):
            assert key_id == self.key_id
            return protector.protect(canonical_payload)

    try:
        store.create(record)
        with sqlite3.connect(db_path) as raw:
            snapshot = capture_recovery_migration_snapshot(
                raw, database_id="recovery-db:real-v7-complete",
            )
        bundle = prepare_complete_recovery_migration_bundle_from_snapshot(
            snapshot, target_schema_version=7,
            key_id=Signer.key_id, signer=Signer(),
        )
        assert len(bundle.artifacts) == 14
        assert any(item.purpose == "snapshot:migration:plan" for item in bundle.artifacts)
        verify_complete_recovery_migration_bundle_for_snapshot(
            bundle, snapshot, protector,
        )
    finally:
        store.close()

def test_prepared_recovery_migration_binds_plan_snapshot_and_complete_bundle(tmp_path):
    db_path = tmp_path / "prepared-migration-workflow.db"
    store = _store(db_path)
    protector = HMACSHA256RecordProtector(_KEY)

    class Signer:
        def sign(self, key_id, canonical_payload):
            assert key_id == protector.key_id
            assert not store._db.in_transaction
            return protector.protect(canonical_payload)

    try:
        store.create(_record())
        with sqlite3.connect(db_path) as raw:
            snapshot = capture_recovery_migration_snapshot(
                raw, database_id="recovery-db:prepared-workflow",
            )

        prepared = prepare_recovery_migration(
            snapshot,
            target_schema_version=7,
            key_id=protector.key_id,
            signer=Signer(),
        )
        assert prepared.snapshot == snapshot
        assert prepared.plan.migration_id == prepared.bundle.migration_id
        # A v7 -> v7 bundle is a zero-step attestation, not a schema migration.
        assert prepared.plan.steps == ()
        assert prepared.plan.source_schema_version == snapshot.schema_version
        assert prepared.plan.target_schema_version == 7
        assert any(
            item.purpose == "snapshot:migration:plan"
            for item in prepared.bundle.artifacts
        )
        verify_prepared_recovery_migration(prepared, protector)
    finally:
        store.close()


def test_verified_recovery_migration_payloads_returns_exact_signed_inventory(tmp_path):
    db_path = tmp_path / "verified-migration-payloads.db"
    store = _store(db_path)
    protector = HMACSHA256RecordProtector(_KEY)

    class Signer:
        def sign(self, key_id, canonical_payload):
            assert key_id == protector.key_id
            assert not store._db.in_transaction
            return protector.protect(canonical_payload)

    try:
        store.create(_record())
        with sqlite3.connect(db_path) as raw:
            snapshot = capture_recovery_migration_snapshot(
                raw, database_id="recovery-db:verified-payloads",
            )
        prepared = prepare_recovery_migration(
            snapshot, target_schema_version=7,
            key_id=protector.key_id, signer=Signer(),
        )
        payloads = verified_recovery_migration_payloads(prepared, protector)

        assert payloads == tuple(sorted(payloads, key=lambda item: (item[0], item[1])))
        assert len(payloads) == len(prepared.bundle.artifacts)
        identities = {(record_id, purpose) for record_id, purpose, _ in payloads}
        assert len(identities) == len(payloads)
        assert (snapshot.database_id, "snapshot:migration:plan") in identities
        assert all(isinstance(payload, bytes) and payload for _, _, payload in payloads)
    finally:
        store.close()


def test_prepared_recovery_migration_rejects_bundle_for_another_snapshot():
    connection = sqlite3.connect(":memory:")
    connection.execute("PRAGMA user_version = 1")
    snapshot = capture_recovery_migration_snapshot(
        connection, database_id="recovery-db:prepared-mismatch",
    )
    connection.close()

    protector = HMACSHA256RecordProtector(_KEY)

    class Signer:
        def sign(self, key_id, canonical_payload):
            return protector.protect(canonical_payload)

    prepared = prepare_recovery_migration(
        snapshot,
        target_schema_version=1,
        key_id=protector.key_id,
        signer=Signer(),
    )
    altered_snapshot = replace(
        snapshot,
        canonical_payload=snapshot.canonical_payload + b" ",
        digest=hashlib.sha256(snapshot.canonical_payload + b" ").digest(),
    )
    with pytest.raises(ValueError, match="does not match its snapshot"):
        replace(prepared, snapshot=altered_snapshot)



def _schema_v6_migration_fixture(path, *, include_events=True):
    connection = sqlite3.connect(path)
    connection.execute("PRAGMA user_version = 6")
    connection.execute(
        "CREATE TABLE prepared_call_recovery (record_id TEXT PRIMARY KEY)"
    )
    connection.execute(
        "CREATE TABLE prepared_call_recovery_events ("
        "event_id INTEGER PRIMARY KEY AUTOINCREMENT, record_id TEXT NOT NULL)"
    )
    connection.execute(
        "CREATE TABLE prepared_call_recovery_legacy_anchors (record_id TEXT PRIMARY KEY)"
    )
    connection.execute(
        "CREATE TABLE prepared_call_recovery_event_chain_heads (record_id TEXT PRIMARY KEY)"
    )
    connection.execute(
        "CREATE TABLE prepared_call_recovery_event_id_heads (record_id TEXT PRIMARY KEY)"
    )
    if include_events:
        connection.executemany(
            "INSERT INTO prepared_call_recovery_events (event_id, record_id) VALUES (?, ?)",
            [(4, "record:one"), (11, "record:two")],
        )
    connection.commit()
    return connection


def _prepare_v6_to_v7_fixture(connection, protector, database_id):
    with sqlite3.connect(connection.execute("PRAGMA database_list").fetchone()[2]) as raw:
        snapshot = capture_recovery_migration_snapshot(raw, database_id=database_id)

    class Signer:
        def sign(self, key_id, canonical_payload):
            assert key_id == protector.key_id
            return protector.protect(canonical_payload)

    return prepare_recovery_migration(
        snapshot,
        target_schema_version=7,
        key_id=protector.key_id,
        signer=Signer(),
    )


def test_atomic_v6_to_v7_migration_seeds_allocator_from_authenticated_snapshot(tmp_path):
    db_path = tmp_path / "atomic-v6-v7.db"
    connection = _schema_v6_migration_fixture(db_path)
    protector = HMACSHA256RecordProtector(_KEY)
    try:
        prepared = _prepare_v6_to_v7_fixture(
            connection, protector, "recovery-db:atomic-v6-v7",
        )
        assert apply_recovery_migration_v6_to_v7(
            connection, prepared, protector,
        ) == 11
        assert connection.execute("PRAGMA user_version").fetchone()[0] == 7
        assert connection.execute(
            "SELECT high_water FROM prepared_call_recovery_event_id_allocator"
        ).fetchone()[0] == 11
        assert not connection.in_transaction
    finally:
        connection.close()


def test_atomic_v6_to_v7_rejects_snapshot_conflict_without_partial_ddl(tmp_path):
    db_path = tmp_path / "atomic-v6-v7-conflict.db"
    connection = _schema_v6_migration_fixture(db_path)
    protector = HMACSHA256RecordProtector(_KEY)
    try:
        prepared = _prepare_v6_to_v7_fixture(
            connection, protector, "recovery-db:atomic-v6-v7-conflict",
        )
        connection.execute(
            "INSERT INTO prepared_call_recovery_events (record_id) VALUES (?)",
            ("record:late",),
        )
        connection.commit()
        with pytest.raises(RecoveryMigrationSnapshotConflict):
            apply_recovery_migration_v6_to_v7(connection, prepared, protector)
        assert connection.execute("PRAGMA user_version").fetchone()[0] == 6
        assert connection.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' "
            "AND name='prepared_call_recovery_event_id_allocator'"
        ).fetchone() is None
        assert not connection.in_transaction
    finally:
        connection.close()


def test_atomic_v6_to_v7_rolls_back_ddl_and_version_on_injected_apply_failure(
    tmp_path, monkeypatch,
):
    import aios_harness.recovery as recovery_module

    db_path = tmp_path / "atomic-v6-v7-rollback.db"
    connection = _schema_v6_migration_fixture(db_path)
    protector = HMACSHA256RecordProtector(_KEY)
    original_apply = recovery_module._apply_recovery_schema_v7

    def fail_after_apply(conn, high_water):
        original_apply(conn, high_water)
        raise RuntimeError("injected v7 apply failure")

    try:
        prepared = _prepare_v6_to_v7_fixture(
            connection, protector, "recovery-db:atomic-v6-v7-rollback",
        )
        monkeypatch.setattr(recovery_module, "_apply_recovery_schema_v7", fail_after_apply)
        with pytest.raises(RuntimeError, match="injected v7 apply failure"):
            apply_recovery_migration_v6_to_v7(connection, prepared, protector)
        assert connection.execute("PRAGMA user_version").fetchone()[0] == 6
        assert connection.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' "
            "AND name='prepared_call_recovery_event_id_allocator'"
        ).fetchone() is None
        assert not connection.in_transaction
    finally:
        connection.close()


def test_atomic_v6_to_v7_supports_empty_event_history_with_zero_high_water(tmp_path):
    db_path = tmp_path / "atomic-v6-v7-empty.db"
    connection = _schema_v6_migration_fixture(db_path, include_events=False)
    protector = HMACSHA256RecordProtector(_KEY)
    try:
        prepared = _prepare_v6_to_v7_fixture(
            connection, protector, "recovery-db:atomic-v6-v7-empty",
        )
        assert apply_recovery_migration_v6_to_v7(
            connection, prepared, protector,
        ) == 0
        assert connection.execute(
            "SELECT high_water FROM prepared_call_recovery_event_id_allocator"
        ).fetchone()[0] == 0
        assert connection.execute("PRAGMA user_version").fetchone()[0] == 7
    finally:
        connection.close()


def test_atomic_v6_to_v7_verification_failure_rolls_back_without_schema_change(tmp_path):
    db_path = tmp_path / "atomic-v6-v7-invalid-signature.db"
    connection = _schema_v6_migration_fixture(db_path)
    protector = HMACSHA256RecordProtector(_KEY)
    try:
        prepared = _prepare_v6_to_v7_fixture(
            connection, protector, "recovery-db:atomic-v6-v7-invalid-signature",
        )

        class RejectingVerifier:
            key_id = protector.key_id

            def verify(self, canonical_payload, authenticator):
                return False

        with pytest.raises(ValueError, match="manifest verification failed"):
            apply_recovery_migration_v6_to_v7(
                connection, prepared, RejectingVerifier(),
            )
        assert connection.execute("PRAGMA user_version").fetchone()[0] == 6
        assert connection.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' "
            "AND name='prepared_call_recovery_event_id_allocator'"
        ).fetchone() is None
        assert not connection.in_transaction
    finally:
        connection.close()


def test_atomic_v6_to_v7_preserves_deleted_event_autoincrement_high_water(tmp_path):
    db_path = tmp_path / "atomic-v6-v7-deleted-event-high-water.db"
    connection = _schema_v6_migration_fixture(db_path)
    connection.execute(
        "DELETE FROM prepared_call_recovery_events WHERE event_id = 11"
    )
    connection.commit()
    protector = HMACSHA256RecordProtector(_KEY)
    try:
        prepared = _prepare_v6_to_v7_fixture(
            connection, protector, "recovery-db:atomic-v6-v7-deleted-event-high-water",
        )
        assert apply_recovery_migration_v6_to_v7(
            connection, prepared, protector,
        ) == 11
        assert connection.execute("PRAGMA user_version").fetchone()[0] == 7
        assert connection.execute(
            "SELECT high_water FROM prepared_call_recovery_event_id_allocator"
        ).fetchone()[0] == 11
    finally:
        connection.close()


def test_recovery_v6_to_v7_migration_rejects_autoincrement_sequence_ahead_of_history(tmp_path):
    db_path = tmp_path / "event-id-allocator-sequence-tamper.db"
    store = _store(db_path)
    store.create(_record())
    store.close()

    with sqlite3.connect(db_path) as raw:
        raw.execute("DROP TABLE prepared_call_recovery_event_id_allocator")
        raw.execute("PRAGMA user_version = 6")
        raw.execute(
            "UPDATE sqlite_sequence SET seq = seq + 1 "
            "WHERE name = 'prepared_call_recovery_events'"
        )
        raw.commit()

    with pytest.raises(
        RecoveryIntegrityError,
        match="AUTOINCREMENT sequence does not match visible history",
    ):
        _store(db_path)

    with sqlite3.connect(db_path) as raw:
        assert raw.execute("PRAGMA user_version").fetchone()[0] == 6
        assert raw.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' "
            "AND name='prepared_call_recovery_event_id_allocator'"
        ).fetchone() is None


def _schema_v1_migration_fixture(path):
    connection = sqlite3.connect(path)
    connection.execute("PRAGMA user_version = 1")
    connection.execute(
        "CREATE TABLE prepared_call_recovery (record_id TEXT PRIMARY KEY)"
    )
    connection.execute(
        "CREATE TABLE prepared_call_recovery_events ("
        "event_id INTEGER PRIMARY KEY AUTOINCREMENT, "
        "record_id TEXT NOT NULL, record_version INTEGER NOT NULL, "
        "event_type TEXT NOT NULL, payload_json TEXT NOT NULL, created_at TEXT NOT NULL)"
    )
    connection.commit()
    return connection


def _prepare_v1_to_v2_fixture(connection, protector, database_id):
    database_path = connection.execute("PRAGMA database_list").fetchone()[2]
    with sqlite3.connect(database_path) as raw:
        snapshot = capture_recovery_migration_snapshot(raw, database_id=database_id)

    class Signer:
        def sign(self, key_id, canonical_payload):
            assert key_id == protector.key_id
            return protector.protect(canonical_payload)

    return prepare_recovery_migration(
        snapshot, target_schema_version=2,
        key_id=protector.key_id, signer=Signer(),
    )


def test_atomic_v1_to_v2_migration_adds_legacy_unverified_metadata(tmp_path):
    connection = _schema_v1_migration_fixture(tmp_path / "atomic-v1-v2.db")
    connection.execute(
        "INSERT INTO prepared_call_recovery_events "
        "(event_id, record_id, record_version, event_type, payload_json, created_at) "
        "VALUES (7, 'legacy-record', 1, 'record.created', '{}', "
        "'2026-12-28T00:00:00+00:00')"
    )
    connection.commit()
    protector = HMACSHA256RecordProtector(_KEY)
    try:
        prepared = _prepare_v1_to_v2_fixture(
            connection, protector, "recovery-db:atomic-v1-v2",
        )
        apply_recovery_migration_v1_to_v2(connection, prepared, protector)
        columns = {
            row[1] for row in connection.execute(
                "PRAGMA table_info(prepared_call_recovery_events)"
            ).fetchall()
        }
        assert {
            "integrity_status", "protocol_version", "key_id",
            "previous_digest", "event_digest", "authenticator",
        }.issubset(columns)
        assert connection.execute("PRAGMA user_version").fetchone()[0] == 2
        legacy = connection.execute(
            "SELECT integrity_status, protocol_version, key_id, previous_digest, "
            "event_digest, authenticator FROM prepared_call_recovery_events "
            "WHERE event_id = 7"
        ).fetchone()
        assert tuple(legacy) == ("legacy_unverified", None, None, None, None, None)
        assert not connection.in_transaction
    finally:
        connection.close()


def test_atomic_v1_to_v2_rejects_snapshot_conflict_without_partial_ddl(tmp_path):
    connection = _schema_v1_migration_fixture(tmp_path / "atomic-v1-v2-conflict.db")
    protector = HMACSHA256RecordProtector(_KEY)
    try:
        prepared = _prepare_v1_to_v2_fixture(
            connection, protector, "recovery-db:atomic-v1-v2-conflict",
        )
        connection.execute(
            "INSERT INTO prepared_call_recovery (record_id) VALUES ('late-write')"
        )
        connection.commit()
        with pytest.raises(RecoveryMigrationSnapshotConflict):
            apply_recovery_migration_v1_to_v2(connection, prepared, protector)
        columns = {
            row[1] for row in connection.execute(
                "PRAGMA table_info(prepared_call_recovery_events)"
            ).fetchall()
        }
        assert "integrity_status" not in columns
        assert connection.execute("PRAGMA user_version").fetchone()[0] == 1
    finally:
        connection.close()


def test_atomic_v1_to_v2_rolls_back_ddl_and_version_on_injected_failure(tmp_path, monkeypatch):
    connection = _schema_v1_migration_fixture(tmp_path / "atomic-v1-v2-failure.db")
    protector = HMACSHA256RecordProtector(_KEY)
    try:
        prepared = _prepare_v1_to_v2_fixture(
            connection, protector, "recovery-db:atomic-v1-v2-failure",
        )
        from aios_harness.recovery import _apply_recovery_schema_v2 as original

        def fail_after_apply(target):
            original(target)
            raise RuntimeError("injected v2 apply failure")

        monkeypatch.setattr(
            "aios_harness.recovery._apply_recovery_schema_v2", fail_after_apply,
        )
        with pytest.raises(RuntimeError, match="injected v2 apply failure"):
            apply_recovery_migration_v1_to_v2(connection, prepared, protector)
        columns = {
            row[1] for row in connection.execute(
                "PRAGMA table_info(prepared_call_recovery_events)"
            ).fetchall()
        }
        assert "integrity_status" not in columns
        assert connection.execute("PRAGMA user_version").fetchone()[0] == 1
        assert not connection.in_transaction
    finally:
        connection.close()


def _schema_v2_migration_fixture(path, protector):
    connection = sqlite3.connect(path)
    connection.execute("PRAGMA user_version = 2")
    connection.execute(
        "CREATE TABLE prepared_call_recovery ("
        "record_id TEXT PRIMARY KEY, record_version INTEGER NOT NULL, state TEXT NOT NULL, "
        "payload_json TEXT NOT NULL, authenticator BLOB NOT NULL, updated_at TEXT NOT NULL)"
    )
    connection.execute(
        "CREATE TABLE prepared_call_recovery_events ("
        "event_id INTEGER PRIMARY KEY AUTOINCREMENT, record_id TEXT NOT NULL, "
        "record_version INTEGER NOT NULL, event_type TEXT NOT NULL, payload_json TEXT NOT NULL, "
        "created_at TEXT NOT NULL, integrity_status TEXT NOT NULL DEFAULT 'legacy_unverified', "
        "protocol_version INTEGER, key_id TEXT, previous_digest TEXT, event_digest BLOB, "
        "authenticator BLOB)"
    )
    record = _record()
    raw = _canonical(record)
    connection.execute(
        "INSERT INTO prepared_call_recovery "
        "(record_id, record_version, state, payload_json, authenticator, updated_at) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        (record.record_id, record.version, record.state.value, raw.decode("utf-8"),
         protector.protect(raw), record.updated_at),
    )
    event_payload = json.dumps(
        {"reason_code": record.reason_code, "state": record.state.value},
        ensure_ascii=False, sort_keys=True, separators=(",", ":"),
    )
    connection.execute(
        "INSERT INTO prepared_call_recovery_events "
        "(event_id, record_id, record_version, event_type, payload_json, created_at) "
        "VALUES (9, ?, 1, 'record.created', ?, ?)",
        (record.record_id, event_payload, record.updated_at),
    )
    connection.commit()
    return connection


def _prepare_v2_to_v3_fixture(connection, protector, database_id):
    database_path = connection.execute("PRAGMA database_list").fetchone()[2]
    with sqlite3.connect(database_path) as raw:
        snapshot = capture_recovery_migration_snapshot(raw, database_id=database_id)

    class Signer:
        def sign(self, key_id, canonical_payload):
            assert key_id == protector.key_id
            return protector.protect(canonical_payload)

    return prepare_recovery_migration_v2_to_v3(
        snapshot,
        legacy_record_verifier=protector,
        legacy_record_key_id=protector.key_id,
        signing_key_id=protector.key_id,
        signer=Signer(),
    )


def test_atomic_v2_to_v3_migration_installs_complete_authenticated_anchor_set(tmp_path):
    protector = HMACSHA256RecordProtector(_KEY)
    connection = _schema_v2_migration_fixture(tmp_path / "atomic-v2-v3.db", protector)
    try:
        prepared = _prepare_v2_to_v3_fixture(
            connection, protector, "recovery-db:atomic-v2-v3",
        )
        verify_prepared_recovery_migration_v2_to_v3(
            prepared, legacy_record_verifier=protector, verifier=protector,
        )
        apply_recovery_migration_v2_to_v3(
            connection, prepared,
            legacy_record_verifier=protector, verifier=protector,
        )
        anchor = connection.execute(
            "SELECT prefix_last_event_id, prefix_record_version, prefix_digest, key_id, "
            "protocol_version, authenticator FROM prepared_call_recovery_legacy_anchors "
            "WHERE record_id = ?",
            (_record().record_id,),
        ).fetchone()
        assert anchor[0] == 9
        assert anchor[1] == 1
        assert len(anchor[2]) == 64
        assert anchor[3] == protector.key_id
        assert anchor[4] == 1
        assert isinstance(anchor[5], bytes) and anchor[5]
        assert connection.execute("PRAGMA user_version").fetchone()[0] == 3
        assert not connection.in_transaction
    finally:
        connection.close()


def test_v2_to_v3_preparation_rejects_invalid_legacy_record_authenticator(tmp_path):
    protector = HMACSHA256RecordProtector(_KEY)
    connection = _schema_v2_migration_fixture(tmp_path / "atomic-v2-v3-bad-record.db", protector)
    try:
        connection.execute(
            "UPDATE prepared_call_recovery SET authenticator = ?",
            (b"invalid-authenticator",),
        )
        connection.commit()
        database_path = connection.execute("PRAGMA database_list").fetchone()[2]
        with sqlite3.connect(database_path) as raw:
            snapshot = capture_recovery_migration_snapshot(
                raw, database_id="recovery-db:atomic-v2-v3-bad-record",
            )

        class Signer:
            def sign(self, key_id, canonical_payload):
                return protector.protect(canonical_payload)

        with pytest.raises(ValueError, match="record authentication failed"):
            prepare_recovery_migration_v2_to_v3(
                snapshot,
                legacy_record_verifier=protector,
                legacy_record_key_id=protector.key_id,
                signing_key_id=protector.key_id,
                signer=Signer(),
            )
    finally:
        connection.close()


def test_atomic_v2_to_v3_rejects_snapshot_conflict_without_partial_ddl(tmp_path):
    protector = HMACSHA256RecordProtector(_KEY)
    connection = _schema_v2_migration_fixture(tmp_path / "atomic-v2-v3-conflict.db", protector)
    try:
        prepared = _prepare_v2_to_v3_fixture(
            connection, protector, "recovery-db:atomic-v2-v3-conflict",
        )
        connection.execute(
            "UPDATE prepared_call_recovery_events SET event_type = 'tampered'"
        )
        connection.commit()
        with pytest.raises(RecoveryMigrationSnapshotConflict):
            apply_recovery_migration_v2_to_v3(
                connection, prepared,
                legacy_record_verifier=protector, verifier=protector,
            )
        assert connection.execute("PRAGMA user_version").fetchone()[0] == 2
        assert connection.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' "
            "AND name='prepared_call_recovery_legacy_anchors'"
        ).fetchone() is None
    finally:
        connection.close()


def test_atomic_v2_to_v3_rolls_back_anchor_ddl_and_rows_on_injected_failure(tmp_path, monkeypatch):
    protector = HMACSHA256RecordProtector(_KEY)
    connection = _schema_v2_migration_fixture(tmp_path / "atomic-v2-v3-failure.db", protector)
    try:
        prepared = _prepare_v2_to_v3_fixture(
            connection, protector, "recovery-db:atomic-v2-v3-failure",
        )
        from aios_harness.recovery import _apply_recovery_schema_v3 as original

        def fail_after_apply(target, prepared_anchors):
            original(target, prepared_anchors)
            raise RuntimeError("injected v3 apply failure")

        monkeypatch.setattr(
            "aios_harness.recovery._apply_recovery_schema_v3", fail_after_apply,
        )
        with pytest.raises(RuntimeError, match="injected v3 apply failure"):
            apply_recovery_migration_v2_to_v3(
                connection, prepared,
                legacy_record_verifier=protector, verifier=protector,
            )
        assert connection.execute("PRAGMA user_version").fetchone()[0] == 2
        assert connection.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' "
            "AND name='prepared_call_recovery_legacy_anchors'"
        ).fetchone() is None
        assert not connection.in_transaction
    finally:
        connection.close()


def test_v2_to_v3_verification_rejects_typed_anchor_inventory_tampering(tmp_path):
    protector = HMACSHA256RecordProtector(_KEY)
    connection = _schema_v2_migration_fixture(tmp_path / "atomic-v2-v3-anchor-tamper.db", protector)
    try:
        prepared = _prepare_v2_to_v3_fixture(
            connection, protector, "recovery-db:atomic-v2-v3-anchor-tamper",
        )
        altered_anchor = replace(
            prepared.anchors[0],
            prefix_digest="0" * 64,
        )
        altered = replace(prepared, anchors=(altered_anchor,))
        with pytest.raises(ValueError, match="does not match snapshot-derived history"):
            verify_prepared_recovery_migration_v2_to_v3(
                altered, legacy_record_verifier=protector, verifier=protector,
            )
    finally:
        connection.close()


def _prepare_v3_to_v4_fixture(connection, protector, database_id):
    v2_prepared = _prepare_v2_to_v3_fixture(
        connection, protector, f"{database_id}:v2-v3",
    )
    apply_recovery_migration_v2_to_v3(
        connection, v2_prepared,
        legacy_record_verifier=protector, verifier=protector,
    )
    database_path = connection.execute("PRAGMA database_list").fetchone()[2]
    with sqlite3.connect(database_path) as raw:
        snapshot = capture_recovery_migration_snapshot(raw, database_id=database_id)

    class Signer:
        def sign(self, key_id, canonical_payload):
            assert key_id == protector.key_id
            return protector.protect(canonical_payload)

    return prepare_recovery_migration_v3_to_v4(
        snapshot,
        anchor_verifiers=((protector.key_id, protector),),
        signing_key_id=protector.key_id,
        signer=Signer(),
    )


def test_atomic_v3_to_v4_migration_installs_signed_chain_head_inventory(tmp_path):
    protector = HMACSHA256RecordProtector(_KEY)
    connection = _schema_v2_migration_fixture(tmp_path / "atomic-v3-v4.db", protector)
    try:
        prepared = _prepare_v3_to_v4_fixture(
            connection, protector, "recovery-db:atomic-v3-v4",
        )
        verify_prepared_recovery_migration_v3_to_v4(prepared, verifier=protector)
        apply_recovery_migration_v3_to_v4(connection, prepared, verifier=protector)
        head = connection.execute(
            "SELECT last_event_id, last_record_version, chain_digest, key_id, "
            "protocol_version, authenticator FROM prepared_call_recovery_event_chain_heads "
            "WHERE record_id = ?",
            (_record().record_id,),
        ).fetchone()
        assert head[0] == 9
        assert head[1] == 1
        assert len(head[2]) == 64
        assert head[3] == protector.key_id
        assert head[4] == 1
        assert isinstance(head[5], bytes) and head[5]
        assert connection.execute("PRAGMA user_version").fetchone()[0] == 4
        assert not connection.in_transaction
    finally:
        connection.close()


def test_v3_to_v4_preparation_rejects_invalid_legacy_anchor_authenticator(tmp_path):
    protector = HMACSHA256RecordProtector(_KEY)
    connection = _schema_v2_migration_fixture(tmp_path / "atomic-v3-v4-bad-anchor.db", protector)
    try:
        v2_prepared = _prepare_v2_to_v3_fixture(
            connection, protector, "recovery-db:atomic-v3-v4-bad-anchor-v2",
        )
        apply_recovery_migration_v2_to_v3(
            connection, v2_prepared,
            legacy_record_verifier=protector, verifier=protector,
        )
        connection.execute(
            "UPDATE prepared_call_recovery_legacy_anchors SET authenticator = ?",
            (b"tampered-anchor",),
        )
        connection.commit()
        database_path = connection.execute("PRAGMA database_list").fetchone()[2]
        with sqlite3.connect(database_path) as raw:
            snapshot = capture_recovery_migration_snapshot(
                raw, database_id="recovery-db:atomic-v3-v4-bad-anchor",
            )

        class Signer:
            def sign(self, key_id, canonical_payload):
                return protector.protect(canonical_payload)

        with pytest.raises(ValueError, match="legacy anchor authentication failed"):
            prepare_recovery_migration_v3_to_v4(
                snapshot,
                anchor_verifiers=((protector.key_id, protector),),
                signing_key_id=protector.key_id,
                signer=Signer(),
            )
    finally:
        connection.close()


def test_atomic_v3_to_v4_rolls_back_chain_head_ddl_on_apply_failure(tmp_path, monkeypatch):
    protector = HMACSHA256RecordProtector(_KEY)
    connection = _schema_v2_migration_fixture(tmp_path / "atomic-v3-v4-failure.db", protector)
    try:
        prepared = _prepare_v3_to_v4_fixture(
            connection, protector, "recovery-db:atomic-v3-v4-failure",
        )
        from aios_harness.recovery import _apply_recovery_schema_v4 as original

        def fail_after_apply(target, heads):
            original(target, heads)
            raise RuntimeError("injected v4 apply failure")

        monkeypatch.setattr(
            "aios_harness.recovery._apply_recovery_schema_v4", fail_after_apply,
        )
        with pytest.raises(RuntimeError, match="injected v4 apply failure"):
            apply_recovery_migration_v3_to_v4(connection, prepared, verifier=protector)
        assert connection.execute("PRAGMA user_version").fetchone()[0] == 3
        assert connection.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' "
            "AND name='prepared_call_recovery_event_chain_heads'"
        ).fetchone() is None
        assert not connection.in_transaction
    finally:
        connection.close()


def test_v3_to_v4_verification_rejects_tampered_chain_head_authenticator(tmp_path):
    protector = HMACSHA256RecordProtector(_KEY)
    connection = _schema_v2_migration_fixture(tmp_path / "atomic-v3-v4-head-tamper.db", protector)
    try:
        prepared = _prepare_v3_to_v4_fixture(
            connection, protector, "recovery-db:atomic-v3-v4-head-tamper",
        )
        altered_head = replace(
            prepared.heads[0],
            authenticator=b"tampered-chain-head-authenticator",
        )
        altered = replace(prepared, heads=(altered_head,))
        with pytest.raises(ValueError, match="chain-head signature verification failed"):
            verify_prepared_recovery_migration_v3_to_v4(altered, verifier=protector)
    finally:
        connection.close()


def test_v3_to_v4_preparation_rejects_record_version_ahead_of_legacy_anchor(tmp_path):
    protector = HMACSHA256RecordProtector(_KEY)
    connection = _schema_v2_migration_fixture(tmp_path / "atomic-v3-v4-post-anchor.db", protector)
    try:
        v2_prepared = _prepare_v2_to_v3_fixture(
            connection, protector, "recovery-db:atomic-v3-v4-post-anchor-v2",
        )
        apply_recovery_migration_v2_to_v3(
            connection, v2_prepared,
            legacy_record_verifier=protector, verifier=protector,
        )
        connection.execute(
            "UPDATE prepared_call_recovery SET record_version = record_version + 1"
        )
        connection.commit()
        database_path = connection.execute("PRAGMA database_list").fetchone()[2]
        with sqlite3.connect(database_path) as raw:
            snapshot = capture_recovery_migration_snapshot(
                raw, database_id="recovery-db:atomic-v3-v4-post-anchor",
            )

        class Signer:
            def sign(self, key_id, canonical_payload):
                return protector.protect(canonical_payload)

        with pytest.raises(ValueError, match="record index version does not match legacy anchor"):
            prepare_recovery_migration_v3_to_v4(
                snapshot,
                anchor_verifiers=((protector.key_id, protector),),
                signing_key_id=protector.key_id,
                signer=Signer(),
            )
    finally:
        connection.close()


def _prepare_v4_to_v5_fixture(connection, protector, database_id):
    v3_prepared = _prepare_v3_to_v4_fixture(
        connection, protector, f"{database_id}:v3-v4",
    )
    apply_recovery_migration_v3_to_v4(
        connection, v3_prepared, verifier=protector,
    )
    database_path = connection.execute("PRAGMA database_list").fetchone()[2]
    with sqlite3.connect(database_path) as raw:
        snapshot = capture_recovery_migration_snapshot(raw, database_id=database_id)

    class Signer:
        def sign(self, key_id, canonical_payload):
            assert key_id == protector.key_id
            return protector.protect(canonical_payload)

    return prepare_recovery_migration_v4_to_v5(
        snapshot,
        verifiers=((protector.key_id, protector),),
        signing_key_id=protector.key_id,
        signer=Signer(),
    )


def test_atomic_v4_to_v5_migration_persists_verified_record_key_ids(tmp_path):
    protector = HMACSHA256RecordProtector(_KEY)
    connection = _schema_v2_migration_fixture(tmp_path / "atomic-v4-v5.db", protector)
    try:
        prepared = _prepare_v4_to_v5_fixture(
            connection, protector, "recovery-db:atomic-v4-v5",
        )
        verify_prepared_recovery_migration_v4_to_v5(prepared, verifier=protector)
        apply_recovery_migration_v4_to_v5(connection, prepared, verifier=protector)
        row = connection.execute(
            "SELECT key_id FROM prepared_call_recovery WHERE record_id = ?",
            (_record().record_id,),
        ).fetchone()
        assert row[0] == protector.key_id
        assert connection.execute("PRAGMA user_version").fetchone()[0] == 5
        assert not connection.in_transaction
    finally:
        connection.close()


def test_v4_to_v5_rejects_missing_exact_historical_verifier(tmp_path):
    protector = HMACSHA256RecordProtector(_KEY)
    connection = _schema_v2_migration_fixture(tmp_path / "atomic-v4-v5-no-key.db", protector)
    try:
        v3_prepared = _prepare_v3_to_v4_fixture(
            connection, protector, "recovery-db:atomic-v4-v5-no-key-v3",
        )
        apply_recovery_migration_v3_to_v4(connection, v3_prepared, verifier=protector)
        database_path = connection.execute("PRAGMA database_list").fetchone()[2]
        with sqlite3.connect(database_path) as raw:
            snapshot = capture_recovery_migration_snapshot(
                raw, database_id="recovery-db:atomic-v4-v5-no-key",
            )

        class Signer:
            def sign(self, key_id, canonical_payload):
                return protector.protect(canonical_payload)

        with pytest.raises(ValueError, match="legacy anchor verifier unavailable"):
            prepare_recovery_migration_v4_to_v5(
                snapshot, verifiers=(), signing_key_id=protector.key_id, signer=Signer(),
            )
    finally:
        connection.close()


def test_v4_to_v5_rejects_tampered_parent_record_authenticator(tmp_path):
    protector = HMACSHA256RecordProtector(_KEY)
    connection = _schema_v2_migration_fixture(tmp_path / "atomic-v4-v5-record-tamper.db", protector)
    try:
        v3_prepared = _prepare_v3_to_v4_fixture(
            connection, protector, "recovery-db:atomic-v4-v5-record-tamper-v3",
        )
        apply_recovery_migration_v3_to_v4(connection, v3_prepared, verifier=protector)
        connection.execute(
            "UPDATE prepared_call_recovery SET authenticator = ?",
            (b"tampered-record-authenticator",),
        )
        connection.commit()
        database_path = connection.execute("PRAGMA database_list").fetchone()[2]
        with sqlite3.connect(database_path) as raw:
            snapshot = capture_recovery_migration_snapshot(
                raw, database_id="recovery-db:atomic-v4-v5-record-tamper",
            )

        class Signer:
            def sign(self, key_id, canonical_payload):
                return protector.protect(canonical_payload)

        with pytest.raises(ValueError, match="recovery record authentication failed"):
            prepare_recovery_migration_v4_to_v5(
                snapshot,
                verifiers=((protector.key_id, protector),),
                signing_key_id=protector.key_id,
                signer=Signer(),
            )
    finally:
        connection.close()


def test_atomic_v4_to_v5_snapshot_conflict_leaves_schema_unchanged(tmp_path):
    protector = HMACSHA256RecordProtector(_KEY)
    connection = _schema_v2_migration_fixture(tmp_path / "atomic-v4-v5-conflict.db", protector)
    try:
        prepared = _prepare_v4_to_v5_fixture(
            connection, protector, "recovery-db:atomic-v4-v5-conflict",
        )
        connection.execute(
            "UPDATE prepared_call_recovery SET state = state || '-changed' WHERE record_id = ?",
            (_record().record_id,),
        )
        connection.commit()
        with pytest.raises(RecoveryMigrationSnapshotConflict):
            apply_recovery_migration_v4_to_v5(connection, prepared, verifier=protector)
        columns = {
            row[1] for row in connection.execute(
                "PRAGMA table_info(prepared_call_recovery)"
            ).fetchall()
        }
        assert "key_id" not in columns
        assert connection.execute("PRAGMA user_version").fetchone()[0] == 4
        assert not connection.in_transaction
    finally:
        connection.close()


def _prepare_v5_to_v6_fixture(connection, protector, database_id):
    v4_prepared = _prepare_v4_to_v5_fixture(
        connection, protector, f"{database_id}:v4-v5",
    )
    apply_recovery_migration_v4_to_v5(
        connection, v4_prepared, verifier=protector,
    )
    database_path = connection.execute("PRAGMA database_list").fetchone()[2]
    with sqlite3.connect(database_path) as raw:
        snapshot = capture_recovery_migration_snapshot(raw, database_id=database_id)

    class Signer:
        def sign(self, key_id, canonical_payload):
            assert key_id == protector.key_id
            return protector.protect(canonical_payload)

    return prepare_recovery_migration_v5_to_v6(
        snapshot,
        verifiers=((protector.key_id, protector),),
        signing_key_id=protector.key_id,
        signer=Signer(),
    )


def test_atomic_v5_to_v6_migration_installs_complete_event_identity_heads(tmp_path):
    protector = HMACSHA256RecordProtector(_KEY)
    connection = _schema_v2_migration_fixture(tmp_path / "atomic-v5-v6.db", protector)
    try:
        prepared = _prepare_v5_to_v6_fixture(
            connection, protector, "recovery-db:atomic-v5-v6",
        )
        verify_prepared_recovery_migration_v5_to_v6(prepared, verifier=protector)
        apply_recovery_migration_v5_to_v6(connection, prepared, verifier=protector)
        row = connection.execute(
            "SELECT event_count, last_event_id, identity_digest, key_id, authenticator "
            "FROM prepared_call_recovery_event_id_heads WHERE record_id = ?",
            (_record().record_id,),
        ).fetchone()
        assert row is not None
        assert row[0] > 0
        assert row[1] > 0
        assert len(row[2]) == 64
        assert row[3] == protector.key_id
        assert row[4]
        assert connection.execute("PRAGMA user_version").fetchone()[0] == 6
        assert not connection.in_transaction
    finally:
        connection.close()


def test_v5_to_v6_rejects_missing_exact_historical_verifier(tmp_path):
    protector = HMACSHA256RecordProtector(_KEY)
    connection = _schema_v2_migration_fixture(tmp_path / "atomic-v5-v6-no-key.db", protector)
    try:
        v4_prepared = _prepare_v4_to_v5_fixture(
            connection, protector, "recovery-db:atomic-v5-v6-no-key:v4-v5",
        )
        apply_recovery_migration_v4_to_v5(connection, v4_prepared, verifier=protector)
        database_path = connection.execute("PRAGMA database_list").fetchone()[2]
        with sqlite3.connect(database_path) as raw:
            snapshot = capture_recovery_migration_snapshot(
                raw, database_id="recovery-db:atomic-v5-v6-no-key",
            )

        class Signer:
            def sign(self, key_id, canonical_payload):
                return protector.protect(canonical_payload)

        with pytest.raises(ValueError, match="legacy anchor verifier unavailable"):
            prepare_recovery_migration_v5_to_v6(
                snapshot, verifiers=(), signing_key_id=protector.key_id, signer=Signer(),
            )
    finally:
        connection.close()


def test_v5_to_v6_rejects_tampered_legacy_event_identity(tmp_path):
    protector = HMACSHA256RecordProtector(_KEY)
    connection = _schema_v2_migration_fixture(tmp_path / "atomic-v5-v6-event-tamper.db", protector)
    try:
        v4_prepared = _prepare_v4_to_v5_fixture(
            connection, protector, "recovery-db:atomic-v5-v6-event-tamper:v4-v5",
        )
        apply_recovery_migration_v4_to_v5(connection, v4_prepared, verifier=protector)
        connection.execute(
            "UPDATE prepared_call_recovery_events SET event_type = event_type || '-tampered' "
            "WHERE record_id = ?",
            (_record().record_id,),
        )
        connection.commit()
        database_path = connection.execute("PRAGMA database_list").fetchone()[2]
        with sqlite3.connect(database_path) as raw:
            snapshot = capture_recovery_migration_snapshot(
                raw, database_id="recovery-db:atomic-v5-v6-event-tamper",
            )

        class Signer:
            def sign(self, key_id, canonical_payload):
                return protector.protect(canonical_payload)

        with pytest.raises(ValueError, match="legacy event prefix does not match anchor"):
            prepare_recovery_migration_v5_to_v6(
                snapshot,
                verifiers=((protector.key_id, protector),),
                signing_key_id=protector.key_id,
                signer=Signer(),
            )
    finally:
        connection.close()


def test_atomic_v5_to_v6_snapshot_conflict_leaves_schema_unchanged(tmp_path):
    protector = HMACSHA256RecordProtector(_KEY)
    connection = _schema_v2_migration_fixture(tmp_path / "atomic-v5-v6-conflict.db", protector)
    try:
        prepared = _prepare_v5_to_v6_fixture(
            connection, protector, "recovery-db:atomic-v5-v6-conflict",
        )
        connection.execute(
            "UPDATE prepared_call_recovery_events SET created_at = created_at || '-changed' "
            "WHERE record_id = ?",
            (_record().record_id,),
        )
        connection.commit()
        with pytest.raises(RecoveryMigrationSnapshotConflict):
            apply_recovery_migration_v5_to_v6(connection, prepared, verifier=protector)
        table = connection.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' "
            "AND name='prepared_call_recovery_event_id_heads'"
        ).fetchone()
        assert table is None
        assert connection.execute("PRAGMA user_version").fetchone()[0] == 5
        assert not connection.in_transaction
    finally:
        connection.close()


def test_atomic_v5_to_v6_rolls_back_ddl_and_version_on_injected_apply_failure(
    tmp_path, monkeypatch,
):
    import aios_harness.recovery as recovery_module

    protector = HMACSHA256RecordProtector(_KEY)
    connection = _schema_v2_migration_fixture(
        tmp_path / "atomic-v5-v6-rollback.db", protector,
    )
    original_apply = recovery_module._apply_recovery_schema_v6

    def fail_after_apply(conn, prepared_heads, *, preserve_existing):
        original_apply(conn, prepared_heads, preserve_existing=preserve_existing)
        raise RuntimeError("injected v6 apply failure")

    try:
        prepared = _prepare_v5_to_v6_fixture(
            connection, protector, "recovery-db:atomic-v5-v6-rollback",
        )
        monkeypatch.setattr(
            recovery_module, "_apply_recovery_schema_v6", fail_after_apply,
        )
        with pytest.raises(RuntimeError, match="injected v6 apply failure"):
            apply_recovery_migration_v5_to_v6(
                connection, prepared, verifier=protector,
            )
        assert connection.execute("PRAGMA user_version").fetchone()[0] == 5
        assert connection.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' "
            "AND name='prepared_call_recovery_event_id_heads'"
        ).fetchone() is None
        assert not connection.in_transaction
    finally:
        connection.close()


def test_v5_to_v6_rejects_missing_or_extra_event_identity_heads(tmp_path):
    protector = HMACSHA256RecordProtector(_KEY)
    connection = _schema_v2_migration_fixture(
        tmp_path / "atomic-v5-v6-inventory.db", protector,
    )
    try:
        prepared = _prepare_v5_to_v6_fixture(
            connection, protector, "recovery-db:atomic-v5-v6-inventory",
        )
        with pytest.raises(ValueError, match="inventory is incomplete"):
            verify_prepared_recovery_migration_v5_to_v6(
                replace(prepared, heads=()), verifier=protector,
            )
        extra = replace(
            prepared.heads[0],
            record_id=prepared.heads[0].record_id + ":extra",
        )
        with pytest.raises(ValueError, match="inventory is incomplete"):
            verify_prepared_recovery_migration_v5_to_v6(
                replace(prepared, heads=prepared.heads + (extra,)),
                verifier=protector,
            )
    finally:
        connection.close()


def test_v5_to_v6_rejects_altered_event_identity_head_digest(tmp_path):
    protector = HMACSHA256RecordProtector(_KEY)
    connection = _schema_v2_migration_fixture(
        tmp_path / "atomic-v5-v6-head-tamper.db", protector,
    )
    try:
        prepared = _prepare_v5_to_v6_fixture(
            connection, protector, "recovery-db:atomic-v5-v6-head-tamper",
        )
        altered_head = replace(
            prepared.heads[0],
            identity_digest="0" * 64,
        )
        with pytest.raises(ValueError, match="does not match verified snapshot history"):
            verify_prepared_recovery_migration_v5_to_v6(
                replace(prepared, heads=(altered_head,)),
                verifier=protector,
            )
    finally:
        connection.close()


def _prepare_v2_to_v4_sequence(connection, protector, database_id):
    source_path = connection.execute("PRAGMA database_list").fetchone()[2]
    with sqlite3.connect(source_path) as raw:
        snapshot_v2 = capture_recovery_migration_snapshot(
            raw, database_id=database_id,
        )

    class Signer:
        def sign(self, key_id, canonical_payload):
            assert key_id == protector.key_id
            return protector.protect(canonical_payload)

    prepared_v2_v3 = prepare_recovery_migration_v2_to_v3(
        snapshot_v2,
        legacy_record_verifier=protector,
        legacy_record_key_id=protector.key_id,
        signing_key_id=protector.key_id,
        signer=Signer(),
    )
    shadow = sqlite3.connect(":memory:")
    try:
        connection.backup(shadow)
        anchors = tuple(
            (item.record_id, item.prefix_last_event_id, item.prefix_record_version,
             item.prefix_digest, item.key_id, item.anchored_at, item.authenticator)
            for item in prepared_v2_v3.anchors
        )
        shadow.execute("BEGIN IMMEDIATE")
        _apply_recovery_schema_v3(shadow, anchors)
        shadow.execute("COMMIT")
        snapshot_v3 = capture_recovery_migration_snapshot(
            shadow, database_id=database_id,
        )
    finally:
        shadow.close()
    prepared_v3_v4 = prepare_recovery_migration_v3_to_v4(
        snapshot_v3,
        anchor_verifiers=((protector.key_id, protector),),
        signing_key_id=protector.key_id,
        signer=Signer(),
    )
    sequence = prepare_recovery_migration_sequence(
        (prepared_v2_v3, prepared_v3_v4),
        sequence_key_id=protector.key_id,
        signer=Signer(),
    )
    return sequence


def test_atomic_migration_sequence_applies_v2_to_v4_in_one_transaction(tmp_path):
    protector = HMACSHA256RecordProtector(_KEY)
    connection = _schema_v2_migration_fixture(
        tmp_path / "atomic-sequence-v2-v4.db", protector,
    )
    try:
        sequence = _prepare_v2_to_v4_sequence(
            connection, protector, "recovery-db:atomic-sequence-v2-v4",
        )
        target = apply_recovery_migration_sequence(
            connection, sequence,
            verifiers=((protector.key_id, protector),),
            legacy_record_verifiers=((protector.key_id, protector),),
        )
        assert target == 4
        assert connection.execute("PRAGMA user_version").fetchone()[0] == 4
        assert connection.execute(
            "SELECT 1 FROM prepared_call_recovery_legacy_anchors WHERE record_id = ?",
            (_record().record_id,),
        ).fetchone() is not None
        assert connection.execute(
            "SELECT 1 FROM prepared_call_recovery_event_chain_heads WHERE record_id = ?",
            (_record().record_id,),
        ).fetchone() is not None
        assert not connection.in_transaction
    finally:
        connection.close()


def test_atomic_migration_sequence_rolls_back_all_steps_on_late_failure(
    tmp_path, monkeypatch,
):
    import aios_harness.recovery as recovery_module

    protector = HMACSHA256RecordProtector(_KEY)
    connection = _schema_v2_migration_fixture(
        tmp_path / "atomic-sequence-v2-v4-rollback.db", protector,
    )
    original_apply = recovery_module._apply_recovery_schema_v4

    def fail_after_apply(conn, prepared_heads):
        original_apply(conn, prepared_heads)
        raise RuntimeError("injected sequence v4 failure")

    try:
        sequence = _prepare_v2_to_v4_sequence(
            connection, protector, "recovery-db:atomic-sequence-v2-v4-rollback",
        )
        monkeypatch.setattr(
            recovery_module, "_apply_recovery_schema_v4", fail_after_apply,
        )
        with pytest.raises(RuntimeError, match="injected sequence v4 failure"):
            apply_recovery_migration_sequence(
                connection, sequence,
                verifiers=((protector.key_id, protector),),
                legacy_record_verifiers=((protector.key_id, protector),),
            )
        assert connection.execute("PRAGMA user_version").fetchone()[0] == 2
        assert connection.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' "
            "AND name='prepared_call_recovery_legacy_anchors'"
        ).fetchone() is None
        assert connection.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' "
            "AND name='prepared_call_recovery_event_chain_heads'"
        ).fetchone() is None
        assert not connection.in_transaction
    finally:
        connection.close()


def test_prepared_migration_sequence_rejects_manifest_tampering(tmp_path):
    protector = HMACSHA256RecordProtector(_KEY)
    connection = _schema_v2_migration_fixture(
        tmp_path / "atomic-sequence-manifest-tamper.db", protector,
    )
    try:
        sequence = _prepare_v2_to_v4_sequence(
            connection, protector, "recovery-db:atomic-sequence-manifest-tamper",
        )
        altered = replace(
            sequence,
            manifest_payload=sequence.manifest_payload + b"-tampered",
        )
        with pytest.raises(ValueError, match="sequence manifest authentication failed"):
            verify_prepared_recovery_migration_sequence(
                altered,
                verifiers=((protector.key_id, protector),),
                legacy_record_verifiers=((protector.key_id, protector),),
            )
    finally:
        connection.close()


def test_prepared_migration_sequence_rejects_reordered_steps(tmp_path):
    protector = HMACSHA256RecordProtector(_KEY)
    connection = _schema_v2_migration_fixture(
        tmp_path / "atomic-sequence-reorder.db", protector,
    )
    try:
        sequence = _prepare_v2_to_v4_sequence(
            connection, protector, "recovery-db:atomic-sequence-reorder",
        )
        with pytest.raises(ValueError, match="schema chain is discontinuous"):
            replace(sequence, steps=tuple(reversed(sequence.steps)))
    finally:
        connection.close()


def test_prepared_migration_sequence_binds_each_stage_artifact(tmp_path):
    protector = HMACSHA256RecordProtector(_KEY)
    connection = _schema_v2_migration_fixture(
        tmp_path / "atomic-sequence-stage-tamper.db", protector,
    )
    try:
        sequence = _prepare_v2_to_v4_sequence(
            connection, protector, "recovery-db:atomic-sequence-stage-tamper",
        )
        altered_stage = replace(
            sequence.steps[0],
            manifest_authenticator=sequence.steps[0].manifest_authenticator + b"-tampered",
        )
        altered = replace(sequence, steps=(altered_stage, *sequence.steps[1:]))
        with pytest.raises(ValueError, match="sequence manifest authentication failed"):
            verify_prepared_recovery_migration_sequence(
                altered,
                verifiers=((protector.key_id, protector),),
                legacy_record_verifiers=((protector.key_id, protector),),
            )
    finally:
        connection.close()


def test_atomic_migration_sequence_applies_v5_to_v7_with_typed_and_generic_stages(
    tmp_path,
):
    import aios_harness.recovery as recovery_module

    protector = HMACSHA256RecordProtector(_KEY)
    connection = _schema_v2_migration_fixture(
        tmp_path / "atomic-sequence-v5-v7.db", protector,
    )
    try:
        prepared_v5_v6 = _prepare_v5_to_v6_fixture(
            connection, protector, "recovery-db:atomic-sequence-v5-v7",
        )
        shadow = sqlite3.connect(":memory:")
        try:
            connection.backup(shadow)
            shadow_heads = tuple(
                (
                    item.record_id, item.event_count, item.last_event_id,
                    item.identity_digest, item.key_id, item.authenticator,
                )
                for item in prepared_v5_v6.heads
            )
            shadow.execute("BEGIN IMMEDIATE")
            recovery_module._apply_recovery_schema_v6(
                shadow, shadow_heads, preserve_existing=False,
            )
            shadow.execute("COMMIT")
            snapshot_v6 = capture_recovery_migration_snapshot(
                shadow, database_id="recovery-db:atomic-sequence-v5-v7",
            )
        finally:
            shadow.close()

        class Signer:
            def sign(self, key_id, canonical_payload):
                assert key_id == protector.key_id
                return protector.protect(canonical_payload)

        prepared_v6_v7 = prepare_recovery_migration(
            snapshot_v6,
            target_schema_version=7,
            key_id=protector.key_id,
            signer=Signer(),
        )
        sequence = prepare_recovery_migration_sequence(
            (prepared_v5_v6, prepared_v6_v7),
            sequence_key_id=protector.key_id,
            signer=Signer(),
        )
        target = apply_recovery_migration_sequence(
            connection, sequence,
            verifiers=((protector.key_id, protector),),
        )
        assert target == 7
        assert connection.execute("PRAGMA user_version").fetchone()[0] == 7
        allocator = connection.execute(
            "SELECT high_water FROM prepared_call_recovery_event_id_allocator "
            "WHERE singleton = 1"
        ).fetchone()
        assert allocator is not None and allocator[0] > 0
        assert not connection.in_transaction
    finally:
        connection.close()


def test_full_prepared_migration_sequence_v2_to_v7_is_atomic_and_non_mutating(
    tmp_path,
):
    protector = HMACSHA256RecordProtector(_KEY)
    database_id = "recovery-db:full-sequence-v2-v7"
    connection = _schema_v2_migration_fixture(
        tmp_path / "full-sequence-v2-v7.db", protector,
    )

    class Signer:
        def sign(self, key_id, canonical_payload):
            assert key_id == protector.key_id
            assert not connection.in_transaction
            return protector.protect(canonical_payload)

    try:
        prepared = prepare_full_recovery_migration_sequence(
            connection,
            database_id=database_id,
            signing_key_id=protector.key_id,
            signer=Signer(),
            verifiers=((protector.key_id, protector),),
        )
        # Preparation advances only its private shadow copy.
        assert connection.execute("PRAGMA user_version").fetchone()[0] == 2
        assert not connection.in_transaction

        target = apply_recovery_migration_sequence(
            connection, prepared,
            verifiers=((protector.key_id, protector),),
            legacy_record_verifiers=((protector.key_id, protector),),
        )
        assert target == 7
        assert connection.execute("PRAGMA user_version").fetchone()[0] == 7
        for table in (
            "prepared_call_recovery_legacy_anchors",
            "prepared_call_recovery_event_chain_heads",
            "prepared_call_recovery_event_id_heads",
            "prepared_call_recovery_event_id_allocator",
        ):
            assert connection.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",
                (table,),
            ).fetchone() is not None
        assert connection.execute(
            "SELECT key_id FROM prepared_call_recovery WHERE record_id = ?",
            (_record().record_id,),
        ).fetchone()[0] == protector.key_id
        assert not connection.in_transaction
    finally:
        connection.close()


def test_full_prepared_migration_sequence_v1_to_v7_handles_empty_legacy_store(
    tmp_path,
):
    protector = HMACSHA256RecordProtector(_KEY)
    connection = _schema_v1_migration_fixture(
        tmp_path / "full-sequence-v1-v7.db",
    )
    connection.execute("DROP TABLE prepared_call_recovery")
    connection.execute(
        "CREATE TABLE prepared_call_recovery ("
        "record_id TEXT PRIMARY KEY, record_version INTEGER NOT NULL, "
        "state TEXT NOT NULL, payload_json TEXT NOT NULL, authenticator BLOB NOT NULL)"
    )
    connection.commit()

    class Signer:
        def sign(self, key_id, canonical_payload):
            assert key_id == protector.key_id
            assert not connection.in_transaction
            return protector.protect(canonical_payload)

    try:
        prepared = prepare_full_recovery_migration_sequence(
            connection,
            database_id="recovery-db:full-sequence-v1-v7",
            signing_key_id=protector.key_id,
            signer=Signer(),
            verifiers=((protector.key_id, protector),),
        )
        assert connection.execute("PRAGMA user_version").fetchone()[0] == 1
        target = apply_recovery_migration_sequence(
            connection, prepared,
            verifiers=((protector.key_id, protector),),
            legacy_record_verifiers=((protector.key_id, protector),),
        )
        assert target == 7
        assert connection.execute("PRAGMA user_version").fetchone()[0] == 7
        assert not connection.in_transaction
    finally:
        connection.close()


def test_migration_sequence_uses_caller_resolved_historical_verifiers(tmp_path):
    protector = HMACSHA256RecordProtector(_KEY)
    connection = _schema_v2_migration_fixture(
        tmp_path / "sequence-external-verifiers.db", protector,
    )

    class Signer:
        def sign(self, key_id, canonical_payload):
            return protector.protect(canonical_payload)

    class RejectingVerifier:
        key_id = protector.key_id

        def verify(self, canonical_payload, authenticator):
            return False

    try:
        sequence = prepare_full_recovery_migration_sequence(
            connection,
            database_id="recovery-db:sequence-external-verifiers",
            signing_key_id=protector.key_id,
            signer=Signer(),
            verifiers=((protector.key_id, protector),),
        )
        typed_v3_v4 = replace(
            sequence.steps[1],
            legacy_anchor_verifiers=((protector.key_id, RejectingVerifier()),),
        )
        typed_v4_v5 = replace(
            sequence.steps[2],
            verifiers=((protector.key_id, RejectingVerifier()),),
        )
        typed_v5_v6 = replace(
            sequence.steps[3],
            verifiers=((protector.key_id, RejectingVerifier()),),
        )
        altered_sequence = replace(
            sequence,
            steps=(
                sequence.steps[0], typed_v3_v4, typed_v4_v5,
                typed_v5_v6, *sequence.steps[4:],
            ),
        )
        # The sequence's caller-resolved key inventory is authoritative;
        # embedded verifier objects are not trusted at apply time.
        verify_prepared_recovery_migration_sequence(
            altered_sequence,
            verifiers=((protector.key_id, protector),),
            legacy_record_verifiers=((protector.key_id, protector),),
        )
    finally:
        connection.close()


def test_full_prepared_migration_sequence_v2_to_v7_rolls_back_all_prior_steps(
    tmp_path, monkeypatch,
):
    import aios_harness.recovery as recovery_module

    protector = HMACSHA256RecordProtector(_KEY)
    connection = _schema_v2_migration_fixture(
        tmp_path / "full-sequence-v2-v7-rollback.db", protector,
    )

    class Signer:
        def sign(self, key_id, canonical_payload):
            assert not connection.in_transaction
            return protector.protect(canonical_payload)

    original_apply = recovery_module._apply_recovery_schema_v7

    def fail_after_v7(conn, high_water):
        original_apply(conn, high_water)
        raise RuntimeError("injected final migration step failure")

    try:
        prepared = prepare_full_recovery_migration_sequence(
            connection,
            database_id="recovery-db:full-sequence-v2-v7-rollback",
            signing_key_id=protector.key_id,
            signer=Signer(),
            verifiers=((protector.key_id, protector),),
        )
        monkeypatch.setattr(
            recovery_module, "_apply_recovery_schema_v7", fail_after_v7,
        )
        with pytest.raises(RuntimeError, match="injected final migration step failure"):
            apply_recovery_migration_sequence(
                connection, prepared,
                verifiers=((protector.key_id, protector),),
                legacy_record_verifiers=((protector.key_id, protector),),
            )
        assert connection.execute("PRAGMA user_version").fetchone()[0] == 2
        for table in (
            "prepared_call_recovery_legacy_anchors",
            "prepared_call_recovery_event_chain_heads",
            "prepared_call_recovery_event_id_heads",
            "prepared_call_recovery_event_id_allocator",
        ):
            assert connection.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",
                (table,),
            ).fetchone() is None
        columns = {
            row[1] for row in connection.execute(
                "PRAGMA table_info(prepared_call_recovery)"
            ).fetchall()
        }
        assert "key_id" not in columns
        assert not connection.in_transaction
    finally:
        connection.close()


def test_full_migration_preparation_rejects_empty_explicit_legacy_key_id(tmp_path):
    protector = HMACSHA256RecordProtector(_KEY)
    connection = _schema_v2_migration_fixture(
        tmp_path / "full-sequence-empty-legacy-key.db", protector,
    )

    class Signer:
        def sign(self, key_id, canonical_payload):
            return protector.protect(canonical_payload)

    try:
        with pytest.raises(ValueError, match="legacy_record_key_id must be non-empty"):
            prepare_full_recovery_migration_sequence(
                connection,
                database_id="recovery-db:full-sequence-empty-legacy-key",
                signing_key_id=protector.key_id,
                legacy_record_key_id="",
                signer=Signer(),
                verifiers=((protector.key_id, protector),),
            )
        assert connection.execute("PRAGMA user_version").fetchone()[0] == 2
        assert not connection.in_transaction
    finally:
        connection.close()


def test_full_prepared_migration_sequence_v1_to_v7_preserves_legacy_unverified_history(
    tmp_path,
):
    protector = HMACSHA256RecordProtector(_KEY)
    connection = _schema_v1_migration_fixture(
        tmp_path / "full-sequence-v1-v7-populated.db",
    )
    connection.execute("DROP TABLE prepared_call_recovery")
    connection.execute(
        "CREATE TABLE prepared_call_recovery ("
        "record_id TEXT PRIMARY KEY, record_version INTEGER NOT NULL, "
        "state TEXT NOT NULL, payload_json TEXT NOT NULL, authenticator BLOB NOT NULL)"
    )
    record = _record()
    raw = _canonical(record).decode("utf-8")
    connection.execute(
        "INSERT INTO prepared_call_recovery "
        "(record_id, record_version, state, payload_json, authenticator) "
        "VALUES (?, ?, ?, ?, ?)",
        (
            record.record_id, record.version, record.state.value,
            raw, protector.protect(raw.encode("utf-8")),
        ),
    )
    legacy_event_payload = json.dumps({
        "reason_code": record.reason_code,
        "state": record.state.value,
    }, sort_keys=True, separators=(",", ":"))
    connection.execute(
        "INSERT INTO prepared_call_recovery_events "
        "(event_id, record_id, record_version, event_type, payload_json, created_at) "
        "VALUES (7, ?, 1, 'record.created', ?, ?)",
        (record.record_id, legacy_event_payload, record.updated_at),
    )
    connection.commit()

    class Signer:
        def sign(self, key_id, canonical_payload):
            assert key_id == protector.key_id
            assert not connection.in_transaction
            return protector.protect(canonical_payload)

    try:
        prepared = prepare_full_recovery_migration_sequence(
            connection,
            database_id="recovery-db:full-sequence-v1-v7-populated",
            signing_key_id=protector.key_id,
            signer=Signer(),
            verifiers=((protector.key_id, protector),),
        )
        target = apply_recovery_migration_sequence(
            connection, prepared,
            verifiers=((protector.key_id, protector),),
            legacy_record_verifiers=((protector.key_id, protector),),
        )
        assert target == 7
        assert connection.execute("PRAGMA user_version").fetchone()[0] == 7
        legacy_event = connection.execute(
            "SELECT integrity_status, event_id FROM prepared_call_recovery_events "
            "WHERE record_id = ?",
            (record.record_id,),
        ).fetchone()
        assert tuple(legacy_event) == ("legacy_unverified", 7)
        assert connection.execute(
            "SELECT prefix_last_event_id FROM prepared_call_recovery_legacy_anchors "
            "WHERE record_id = ?",
            (record.record_id,),
        ).fetchone()[0] == 7
        assert connection.execute(
            "SELECT last_event_id FROM prepared_call_recovery_event_chain_heads "
            "WHERE record_id = ?",
            (record.record_id,),
        ).fetchone()[0] == 7
        assert connection.execute(
            "SELECT last_event_id FROM prepared_call_recovery_event_id_heads "
            "WHERE record_id = ?",
            (record.record_id,),
        ).fetchone()[0] == 7
        assert not connection.in_transaction
    finally:
        connection.close()


@pytest.mark.parametrize(
    "target",
    [
        PreparedCallState.APPROVED,
        PreparedCallState.EXECUTION_CLAIMED,
        PreparedCallState.SUCCEEDED,
        PreparedCallState.FAILED,
        PreparedCallState.UNKNOWN,
        PreparedCallState.RECONCILED,
        PreparedCallState.REJECTED,
        PreparedCallState.EXPIRED,
        PreparedCallState.REVOKED,
    ],
)
def test_recovery_prepared_state_rejects_skipped_or_terminal_transitions_without_writes(tmp_path, target):
    store = _store(tmp_path / f"prepared-invalid-{target.value}.db")
    record = _record()
    try:
        store.create(record)
        before_events = store.list_events(record.record_id)
        with pytest.raises(Exception) as error:
            store.transition(
                record.record_id,
                expected_version=1,
                new_state=target,
                reason_code="invalid-transition-test",
            )
        from aios_harness.recovery import RecoveryTransitionError
        assert isinstance(error.value, RecoveryTransitionError)
        current = store.get(record.record_id)
        assert current.state is PreparedCallState.PREPARED
        assert current.version == 1
        assert store.list_events(record.record_id) == before_events
    finally:
        store.close()


@pytest.mark.parametrize(
    "target",
    [
        PreparedCallState.PREPARED,
        PreparedCallState.AWAITING_APPROVAL,
        PreparedCallState.APPROVED,
        PreparedCallState.EXECUTION_CLAIMED,
        PreparedCallState.SUCCEEDED,
        PreparedCallState.FAILED,
        PreparedCallState.UNKNOWN,
        PreparedCallState.RECONCILED,
        PreparedCallState.REJECTED,
        PreparedCallState.EXPIRED,
        PreparedCallState.REVOKED,
    ],
)
def test_recovery_aborted_terminal_state_rejects_all_outgoing_transitions_without_writes(tmp_path, target):
    store = _store(tmp_path / f"aborted-terminal-{target.value}.db")
    record = _record()
    try:
        store.create(record)
        terminal = store.transition(
            record.record_id,
            expected_version=1,
            new_state=PreparedCallState.ABORTED,
            reason_code="terminal-transition-test",
        )
        before_events = store.list_events(record.record_id)
        with pytest.raises(Exception) as error:
            store.transition(
                record.record_id,
                expected_version=terminal.version,
                new_state=target,
                reason_code="invalid-terminal-transition-test",
            )
        from aios_harness.recovery import RecoveryTransitionError
        assert isinstance(error.value, RecoveryTransitionError)
        current = store.get(record.record_id)
        assert current.state is PreparedCallState.ABORTED
        assert current.version == terminal.version
        assert store.list_events(record.record_id) == before_events
    finally:
        store.close()
