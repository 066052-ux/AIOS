from __future__ import annotations

from dataclasses import FrozenInstanceError, replace
import hashlib

import json
import sqlite3

import pytest

from aios_harness.recovery import HMACSHA256RecordProtector
from aios_harness.migration import (
    prepare_recovery_migration_bundle,
    verify_prepared_recovery_migration_bundle,
    capture_recovery_migration_snapshot,
    prepare_recovery_migration_bundle_from_snapshot,
    assert_recovery_migration_snapshot_unchanged,
    RecoveryMigrationSnapshotConflict,
    verify_prepared_recovery_migration_bundle_for_snapshot,
    prepare_complete_recovery_migration_bundle_from_snapshot,
    verify_complete_recovery_migration_bundle_for_snapshot,
    build_recovery_migration_plan,
    RecoveryMigrationPlan,
)


class _HMACSignerAdapter:
    def __init__(self, protector):
        self.protector = protector
        self.key_id = protector.key_id

    def sign(self, key_id: str, canonical_payload: bytes) -> bytes:
        assert key_id == self.key_id
        return self.protector.protect(canonical_payload)


def test_migration_bundle_signs_each_artifact_with_database_schema_and_snapshot_binding():
    protector = HMACSHA256RecordProtector(b"migration-key-material-32-bytes!!", key_id="kms:migration:v1")
    signer = _HMACSignerAdapter(protector)
    verifier = HMACSHA256RecordProtector(b"migration-key-material-32-bytes!!", key_id="kms:migration:v1")
    snapshot = bytes.fromhex("11" * 32)
    bundle = prepare_recovery_migration_bundle(
        database_id="recovery-db:production-a",
        source_schema_version=1,
        target_schema_version=7,
        snapshot_digest=snapshot,
        key_id=signer.key_id,
        signer=signer,
        payloads=(
            ("record:a", "legacy_anchor", b"anchor-payload-a"),
            ("record:a", "event_chain_head", b"chain-head-payload-a"),
            ("record:b", "legacy_anchor", b"anchor-payload-b"),
        ),
    )

    assert bundle.database_id == "recovery-db:production-a"
    assert bundle.source_schema_version == 1
    assert bundle.target_schema_version == 7
    assert bundle.snapshot_digest == snapshot
    assert len(bundle.migration_id) == 64
    assert tuple((item.record_id, item.purpose) for item in bundle.artifacts) == (
        ("record:a", "legacy_anchor"),
        ("record:a", "event_chain_head"),
        ("record:b", "legacy_anchor"),
    )
    assert all(verifier.verify(item.canonical_payload, item.authenticator) for item in bundle.artifacts)
    assert all(snapshot.hex().encode() in item.canonical_payload for item in bundle.artifacts)
    with pytest.raises(FrozenInstanceError):
        bundle.target_schema_version = 8


def test_migration_bundle_changes_identity_when_database_or_snapshot_changes():
    signer = _HMACSignerAdapter(HMACSHA256RecordProtector(
        b"migration-key-material-32-bytes!!", key_id="kms:migration:v1",
    ))

    def prepare(database_id: str, snapshot: bytes):
        return prepare_recovery_migration_bundle(
            database_id=database_id, source_schema_version=1, target_schema_version=7,
            snapshot_digest=snapshot, key_id=signer.key_id, signer=signer,
            payloads=(("record:a", "legacy_anchor", b"anchor"),),
        )

    first = prepare("database-a", b"A" * 32)
    same = prepare("database-a", b"A" * 32)
    other_database = prepare("database-b", b"A" * 32)
    other_snapshot = prepare("database-a", b"B" * 32)

    assert first.migration_id == same.migration_id
    assert first.migration_id != other_database.migration_id
    assert first.migration_id != other_snapshot.migration_id
    assert first.artifacts[0].canonical_payload == same.artifacts[0].canonical_payload


def test_migration_bundle_signing_failure_returns_no_partial_bundle():
    class FailingSigner:
        key_id = "kms:migration:v1"

        def __init__(self):
            self.calls = 0

        def sign(self, key_id: str, canonical_payload: bytes) -> bytes:
            self.calls += 1
            if self.calls == 2:
                raise RuntimeError("KMS unavailable")
            return b"signature"

    signer = FailingSigner()
    with pytest.raises(RuntimeError, match="KMS unavailable"):
        prepare_recovery_migration_bundle(
            database_id="recovery-db:test", source_schema_version=1, target_schema_version=7,
            snapshot_digest=b"S" * 32, key_id=signer.key_id, signer=signer,
            payloads=(
                ("record:a", "legacy_anchor", b"anchor-a"),
                ("record:b", "legacy_anchor", b"anchor-b"),
            ),
        )
    assert signer.calls == 2


def test_migration_bundle_verification_requires_exact_local_key_identity():
    signer = _HMACSignerAdapter(HMACSHA256RecordProtector(
        b"migration-key-material-32-bytes!!", key_id="kms:migration:v1",
    ))
    bundle = prepare_recovery_migration_bundle(
        database_id="recovery-db:test", source_schema_version=1, target_schema_version=7,
        snapshot_digest=b"S" * 32, key_id=signer.key_id, signer=signer,
        payloads=(("record:a", "legacy_anchor", b"anchor"),),
    )
    wrong = HMACSHA256RecordProtector(b"different-migration-key-material!", key_id="kms:migration:v2")
    with pytest.raises(ValueError, match="key identity"):
        verify_prepared_recovery_migration_bundle(bundle, wrong)
    verify_prepared_recovery_migration_bundle(bundle, signer.protector)


@pytest.mark.parametrize(
    "kwargs",
    [
        {"database_id": "", "source_schema_version": 1, "target_schema_version": 7, "snapshot_digest": b"S" * 32, "key_id": "kms:v1", "payloads": (("r", "p", b"x"),)},
        {"database_id": "db", "source_schema_version": 7, "target_schema_version": 7, "snapshot_digest": b"S" * 32, "key_id": "kms:v1", "payloads": (("r", "p", b"x"),)},
        {"database_id": "db", "source_schema_version": 1, "target_schema_version": 7, "snapshot_digest": b"short", "key_id": "kms:v1", "payloads": (("r", "p", b"x"),)},
        {"database_id": "db", "source_schema_version": 1, "target_schema_version": 7, "snapshot_digest": b"S" * 32, "key_id": "kms:v1", "payloads": (("r", "p", b"x"), ("r", "p", b"y"))},
    ],
)
def test_migration_bundle_rejects_invalid_or_duplicate_inputs(kwargs):
    class Signer:
        def sign(self, key_id: str, canonical_payload: bytes) -> bytes:
            return b"signature"

    with pytest.raises(ValueError):
        prepare_recovery_migration_bundle(signer=Signer(), **kwargs)


def test_migration_bundle_verification_rejects_tampered_artifact_payload():
    signer = _HMACSignerAdapter(HMACSHA256RecordProtector(
        b"migration-key-material-32-bytes!!", key_id="kms:migration:v1",
    ))
    bundle = prepare_recovery_migration_bundle(
        database_id="recovery-db:test", source_schema_version=1, target_schema_version=7,
        snapshot_digest=b"S" * 32, key_id=signer.key_id, signer=signer,
        payloads=(("record:a", "legacy_anchor", b"anchor"),),
    )
    artifact = bundle.artifacts[0]
    domain = b"AIOS-H010-D3-MIGRATION-ARTIFACT-v1\\0"
    envelope = json.loads(artifact.canonical_payload[len(domain):].decode("utf-8"))
    envelope["payload_hex"] = b"tampered".hex()
    tampered_payload = domain + json.dumps(
        envelope, ensure_ascii=False, sort_keys=True,
        separators=(",", ":"), allow_nan=False,
    ).encode("utf-8")
    tampered = replace(artifact, canonical_payload=tampered_payload)
    bad_bundle = replace(bundle, artifacts=(tampered,))

    with pytest.raises(ValueError, match="inventory"):
        verify_prepared_recovery_migration_bundle(bad_bundle, signer.protector)


def test_migration_bundle_verification_rejects_detached_artifact_identity():
    signer = _HMACSignerAdapter(HMACSHA256RecordProtector(
        b"migration-key-material-32-bytes!!", key_id="kms:migration:v1",
    ))
    bundle = prepare_recovery_migration_bundle(
        database_id="recovery-db:test", source_schema_version=1, target_schema_version=7,
        snapshot_digest=b"S" * 32, key_id=signer.key_id, signer=signer,
        payloads=(("record:a", "legacy_anchor", b"anchor"),),
    )
    detached = replace(bundle.artifacts[0], record_id="record:other")
    with pytest.raises(ValueError, match="inventory"):
        verify_prepared_recovery_migration_bundle(
            replace(bundle, artifacts=(detached,)), signer.protector,
        )

    with pytest.raises(ValueError, match="migration_id does not match"):
        replace(bundle, snapshot_digest=b"T" * 32)



def test_migration_bundle_verification_rejects_removed_artifact_from_signed_inventory():
    signer = _HMACSignerAdapter(HMACSHA256RecordProtector(
        b"migration-key-material-32-bytes!!", key_id="kms:migration:v1",
    ))
    bundle = prepare_recovery_migration_bundle(
        database_id="recovery-db:test", source_schema_version=1, target_schema_version=7,
        snapshot_digest=b"S" * 32, key_id=signer.key_id, signer=signer,
        payloads=(
            ("record:a", "legacy_anchor", b"anchor-a"),
            ("record:b", "legacy_anchor", b"anchor-b"),
        ),
    )
    truncated = replace(bundle, artifacts=bundle.artifacts[:1])
    with pytest.raises(ValueError, match="inventory"):
        verify_prepared_recovery_migration_bundle(truncated, signer.protector)


def test_migration_bundle_verification_rejects_manifest_authenticator_tampering():
    signer = _HMACSignerAdapter(HMACSHA256RecordProtector(
        b"migration-key-material-32-bytes!!", key_id="kms:migration:v1",
    ))
    bundle = prepare_recovery_migration_bundle(
        database_id="recovery-db:test", source_schema_version=1, target_schema_version=7,
        snapshot_digest=b"S" * 32, key_id=signer.key_id, signer=signer,
        payloads=(("record:a", "legacy_anchor", b"anchor"),),
    )
    tampered = replace(bundle, manifest_authenticator=b"X" * len(bundle.manifest_authenticator))
    with pytest.raises(ValueError, match="manifest verification failed"):
        verify_prepared_recovery_migration_bundle(tampered, signer.protector)



def _snapshot_connection():
    connection = sqlite3.connect(":memory:")
    connection.execute("PRAGMA user_version = 6")
    connection.execute(
        "CREATE TABLE prepared_call_recovery (record_id TEXT PRIMARY KEY, payload BLOB NOT NULL)"
    )
    connection.execute(
        "CREATE TABLE prepared_call_recovery_events (event_id INTEGER PRIMARY KEY AUTOINCREMENT, record_id TEXT NOT NULL, payload BLOB NOT NULL)"
    )
    connection.execute(
        "CREATE TABLE prepared_call_recovery_legacy_anchors (record_id TEXT PRIMARY KEY, digest TEXT NOT NULL)"
    )
    connection.execute(
        "CREATE TABLE prepared_call_recovery_event_chain_heads (record_id TEXT PRIMARY KEY, digest TEXT NOT NULL)"
    )
    connection.execute(
        "CREATE TABLE prepared_call_recovery_event_id_heads (record_id TEXT PRIMARY KEY, digest TEXT NOT NULL)"
    )
    connection.execute(
        "CREATE TABLE prepared_call_recovery_event_id_allocator (singleton INTEGER PRIMARY KEY, high_water INTEGER NOT NULL)"
    )
    connection.execute("INSERT INTO prepared_call_recovery VALUES ('r1', ?)", (b"record",))
    connection.execute("INSERT INTO prepared_call_recovery_events(record_id, payload) VALUES ('r1', ?)", (b"event",))
    connection.execute("INSERT INTO prepared_call_recovery_legacy_anchors VALUES ('r1', 'legacy')")
    connection.execute("INSERT INTO prepared_call_recovery_event_chain_heads VALUES ('r1', 'chain')")
    connection.execute("INSERT INTO prepared_call_recovery_event_id_heads VALUES ('r1', 'identity')")
    connection.execute("INSERT INTO prepared_call_recovery_event_id_allocator VALUES (1, 1)")
    connection.commit()
    return connection



def _v6_migration_connection():
    """Build a genuine v6 fixture without the v7 allocator table."""
    connection = _snapshot_connection()
    connection.execute("DROP TABLE prepared_call_recovery_event_id_allocator")
    connection.commit()
    return connection

def test_recovery_migration_snapshot_is_deterministic_and_read_only():
    connection = _snapshot_connection()
    before = connection.total_changes
    first = capture_recovery_migration_snapshot(connection, database_id="db:test")
    second = capture_recovery_migration_snapshot(connection, database_id="db:test")

    assert first == second
    assert first.digest == __import__("hashlib").sha256(first.canonical_payload).digest()
    assert first.schema_version == 6
    assert connection.total_changes == before
    assert not connection.in_transaction


def test_recovery_migration_snapshot_changes_when_any_recovery_state_changes():
    connection = _snapshot_connection()
    initial = capture_recovery_migration_snapshot(connection, database_id="db:test")

    connection.execute("UPDATE prepared_call_recovery SET payload = ?", (b"changed",))
    connection.commit()
    changed_record = capture_recovery_migration_snapshot(connection, database_id="db:test")
    assert changed_record.digest != initial.digest

    connection.execute("UPDATE prepared_call_recovery_event_id_allocator SET high_water = 2")
    connection.commit()
    changed_allocator = capture_recovery_migration_snapshot(connection, database_id="db:test")
    assert changed_allocator.digest != changed_record.digest

    connection.execute("PRAGMA user_version = 7")
    changed_schema = capture_recovery_migration_snapshot(connection, database_id="db:test")
    assert changed_schema.digest != changed_allocator.digest


def test_recovery_migration_snapshot_preserves_callers_existing_transaction():
    connection = _snapshot_connection()
    connection.execute("BEGIN")
    connection.execute("UPDATE prepared_call_recovery SET payload = ?", (b"uncommitted",))

    snapshot = capture_recovery_migration_snapshot(connection, database_id="db:test")

    assert connection.in_transaction
    assert b"756e636f6d6d6974746564" in snapshot.canonical_payload
    connection.rollback()


def test_recovery_migration_snapshot_binds_database_identity_and_schema_objects():
    connection = _snapshot_connection()
    first = capture_recovery_migration_snapshot(connection, database_id="db:a")
    other_database = capture_recovery_migration_snapshot(connection, database_id="db:b")
    assert first.digest != other_database.digest

    connection.execute("CREATE INDEX idx_snapshot_test ON prepared_call_recovery(record_id)")
    changed_schema = capture_recovery_migration_snapshot(connection, database_id="db:a")
    assert first.digest != changed_schema.digest



def test_migration_bundle_can_only_take_source_identity_from_captured_snapshot():
    connection = _snapshot_connection()
    snapshot = capture_recovery_migration_snapshot(connection, database_id="db:snapshot-bound")
    signer = _HMACSignerAdapter(HMACSHA256RecordProtector(
        b"migration-key-material-32-bytes!!", key_id="kms:migration:v1",
    ))

    bundle = prepare_recovery_migration_bundle_from_snapshot(
        snapshot,
        target_schema_version=7,
        key_id=signer.key_id,
        signer=signer,
        payloads=(("r1", "legacy_anchor", b"prepared-anchor"),),
    )

    assert bundle.database_id == snapshot.database_id
    assert bundle.source_schema_version == snapshot.schema_version
    assert bundle.snapshot_digest == snapshot.digest
    verify_prepared_recovery_migration_bundle(bundle, signer.protector)



def test_snapshot_revalidation_requires_transaction_and_accepts_unchanged_database():
    connection = _snapshot_connection()
    snapshot = capture_recovery_migration_snapshot(connection, database_id="db:cas")

    with pytest.raises(RuntimeError, match="active caller-owned"):
        assert_recovery_migration_snapshot_unchanged(connection, snapshot)

    connection.execute("BEGIN IMMEDIATE")
    assert_recovery_migration_snapshot_unchanged(connection, snapshot)
    assert connection.in_transaction
    connection.rollback()


def test_snapshot_revalidation_detects_changes_before_final_commit():
    connection = _snapshot_connection()
    snapshot = capture_recovery_migration_snapshot(connection, database_id="db:cas")

    connection.execute("UPDATE prepared_call_recovery SET payload = ?", (b"concurrent-change",))
    connection.commit()
    connection.execute("BEGIN IMMEDIATE")

    with pytest.raises(RecoveryMigrationSnapshotConflict, match="changed after"):
        assert_recovery_migration_snapshot_unchanged(connection, snapshot)

    assert connection.in_transaction
    connection.rollback()



def test_recovery_migration_snapshot_is_independent_of_row_insertion_order():
    first = _snapshot_connection()
    second = _snapshot_connection()
    first.executemany(
        "INSERT INTO prepared_call_recovery(record_id, payload) VALUES (?, ?)",
        [("r2", b"two"), ("r3", b"three")],
    )
    second.executemany(
        "INSERT INTO prepared_call_recovery(record_id, payload) VALUES (?, ?)",
        [("r3", b"three"), ("r2", b"two")],
    )
    first.commit()
    second.commit()

    first_snapshot = capture_recovery_migration_snapshot(first, database_id="db:ordered")
    second_snapshot = capture_recovery_migration_snapshot(second, database_id="db:ordered")

    assert first_snapshot.digest == second_snapshot.digest


def test_recovery_migration_snapshot_uses_one_consistent_wal_read_snapshot(tmp_path):
    source = _snapshot_connection()
    database_path = tmp_path / "migration-snapshot.sqlite"
    seed = sqlite3.connect(database_path)
    source.backup(seed)
    seed.execute("PRAGMA journal_mode = WAL")
    seed.close()
    source.close()

    reader = sqlite3.connect(database_path)
    writer = sqlite3.connect(database_path)
    try:
        reader.execute("BEGIN")
        reader.execute("SELECT payload FROM prepared_call_recovery WHERE record_id = 'r1'").fetchone()
        writer.execute(
            "UPDATE prepared_call_recovery SET payload = ? WHERE record_id = 'r1'",
            (b"committed-by-writer",),
        )
        writer.commit()

        during_read = capture_recovery_migration_snapshot(reader, database_id="db:wal")
        after_read = capture_recovery_migration_snapshot(writer, database_id="db:wal")

        assert reader.in_transaction
        assert b"7265636f7264" in during_read.canonical_payload
        assert b"636f6d6d69747465642d62792d777269746572" not in during_read.canonical_payload
        assert during_read.digest != after_read.digest
    finally:
        reader.rollback()
        reader.close()
        writer.close()



def test_snapshot_bound_bundle_verification_rejects_other_database_state():
    connection = _snapshot_connection()
    snapshot = capture_recovery_migration_snapshot(connection, database_id="db:verify")
    signer = _HMACSignerAdapter(HMACSHA256RecordProtector(
        b"migration-key-material-32-bytes!!", key_id="kms:migration:v1",
    ))
    bundle = prepare_recovery_migration_bundle_from_snapshot(
        snapshot,
        target_schema_version=7,
        key_id=signer.key_id,
        signer=signer,
        payloads=(("r1", "legacy_anchor", b"prepared-anchor"),),
    )

    verify_prepared_recovery_migration_bundle_for_snapshot(
        bundle, snapshot, signer.protector,
    )
    connection.execute(
        "UPDATE prepared_call_recovery SET payload = ? WHERE record_id = 'r1'",
        (b"new-state",),
    )
    connection.commit()
    changed = capture_recovery_migration_snapshot(connection, database_id="db:verify")
    assert changed.digest != snapshot.digest
    with pytest.raises(RecoveryMigrationSnapshotConflict, match="not bound"):
        verify_prepared_recovery_migration_bundle_for_snapshot(
            bundle, changed, signer.protector,
        )



def test_complete_migration_bundle_derives_every_table_schema_and_row():
    connection = _snapshot_connection()
    snapshot = capture_recovery_migration_snapshot(connection, database_id="db:complete")
    signer = _HMACSignerAdapter(HMACSHA256RecordProtector(
        b"migration-key-material-32-bytes!!", key_id="kms:migration:v1",
    ))

    bundle = prepare_complete_recovery_migration_bundle_from_snapshot(
        snapshot, target_schema_version=7, key_id=signer.key_id, signer=signer,
    )

    # Metadata, six table schemas, six rows, and the authenticated migration plan.
    assert len(bundle.artifacts) == 14
    purposes = [artifact.purpose for artifact in bundle.artifacts]
    assert "snapshot:database:metadata" in purposes
    assert sum(purpose.endswith(":schema") for purpose in purposes) == 6
    assert sum(":row:" in purpose for purpose in purposes) == 6
    assert "snapshot:migration:plan" in purposes
    verify_complete_recovery_migration_bundle_for_snapshot(
        bundle, snapshot, signer.protector,
    )


def test_complete_migration_bundle_rejects_validly_signed_but_incomplete_inventory():
    connection = _snapshot_connection()
    snapshot = capture_recovery_migration_snapshot(connection, database_id="db:complete")
    signer = _HMACSignerAdapter(HMACSHA256RecordProtector(
        b"migration-key-material-32-bytes!!", key_id="kms:migration:v1",
    ))
    incomplete = prepare_recovery_migration_bundle_from_snapshot(
        snapshot,
        target_schema_version=7,
        key_id=signer.key_id,
        signer=signer,
        payloads=(("r1", "snapshot:table:prepared_call_recovery:row:[]", b"omitted-rest"),),
    )

    # The bundle is cryptographically valid, but it does not represent the snapshot inventory.
    verify_prepared_recovery_migration_bundle_for_snapshot(
        incomplete, snapshot, signer.protector,
    )
    with pytest.raises(ValueError, match="incomplete or differs"):
        verify_complete_recovery_migration_bundle_for_snapshot(
            incomplete, snapshot, signer.protector,
        )



def test_complete_migration_bundle_rejects_snapshot_missing_allowlisted_table():
    connection = _snapshot_connection()
    snapshot = capture_recovery_migration_snapshot(connection, database_id="db:allowlist")
    envelope = json.loads(snapshot.canonical_payload)
    envelope["tables"] = [
        table for table in envelope["tables"]
        if table["name"] != "prepared_call_recovery_events"
    ]
    canonical = json.dumps(
        envelope, ensure_ascii=False, sort_keys=True, separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")
    forged_snapshot = replace(
        snapshot, canonical_payload=canonical,
        digest=hashlib.sha256(canonical).digest(),
    )
    signer = _HMACSignerAdapter(HMACSHA256RecordProtector(
        b"migration-key-material-32-bytes!!", key_id="kms:migration:v1",
    ))

    with pytest.raises(ValueError, match="table inventory"):
        prepare_complete_recovery_migration_bundle_from_snapshot(
            forged_snapshot, target_schema_version=7,
            key_id=signer.key_id, signer=signer,
        )



@pytest.mark.parametrize(
    ("mutate", "message"),
    [
        (
            lambda envelope: envelope["tables"][0].update(columns=[["record_id"]]),
            "malformed column metadata",
        ),
        (
            lambda envelope: envelope.update(
                event_autoincrement_sequence=[["unexpected_table", 4]],
            ),
            "event sequence inventory is malformed",
        ),
        (
            lambda envelope: envelope.update(schema_objects=[["table", "x"]]),
            "schema-object inventory is malformed",
        ),
    ],
)
def test_complete_inventory_rejects_malformed_snapshot_metadata(mutate, message):
    connection = _snapshot_connection()
    snapshot = capture_recovery_migration_snapshot(connection, database_id="db:malformed")
    envelope = json.loads(snapshot.canonical_payload)
    mutate(envelope)
    canonical = json.dumps(
        envelope, ensure_ascii=False, sort_keys=True, separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")
    forged_snapshot = replace(
        snapshot, canonical_payload=canonical,
        digest=hashlib.sha256(canonical).digest(),
    )
    signer = _HMACSignerAdapter(HMACSHA256RecordProtector(
        b"migration-key-material-32-bytes!!", key_id="kms:migration:v1",
    ))

    with pytest.raises(ValueError, match=message):
        prepare_complete_recovery_migration_bundle_from_snapshot(
            forged_snapshot, target_schema_version=7,
            key_id=signer.key_id, signer=signer,
        )



@pytest.mark.parametrize(
    ("source", "target", "expected_steps"),
    [
        (1, 7, [
            "schema-v2-event-integrity-metadata",
            "schema-v3-legacy-prefix-anchors",
            "schema-v4-authenticated-event-chain",
            "schema-v5-key-identity-and-resolution",
            "schema-v6-event-identity-head",
            "schema-v7-monotonic-event-id-allocator",
        ]),
        (4, 6, [
            "schema-v5-key-identity-and-resolution",
            "schema-v6-event-identity-head",
        ]),
        (6, 7, ["schema-v7-monotonic-event-id-allocator"]),
    ],
)
def test_migration_plan_is_deterministic_and_contains_each_adjacent_transition(
    source, target, expected_steps,
):
    connection = _snapshot_connection()
    connection.execute(f"PRAGMA user_version = {source}")
    connection.commit()
    snapshot = capture_recovery_migration_snapshot(
        connection, database_id=f"db:plan:{source}",
    )

    plan = build_recovery_migration_plan(
        snapshot, target_schema_version=target,
    )
    repeated = build_recovery_migration_plan(
        snapshot, target_schema_version=target,
    )

    assert plan == repeated
    assert plan.migration_id
    assert [step.step_id for step in plan.steps] == expected_steps
    assert plan.steps[0].source_schema_version == source
    assert plan.steps[-1].target_schema_version == target
    assert plan.snapshot_digest == snapshot.digest


def test_migration_plan_rejects_unsupported_or_non_forward_targets():
    connection = _snapshot_connection()
    snapshot = capture_recovery_migration_snapshot(connection, database_id="db:plan:invalid")

    with pytest.raises(ValueError, match="target schema version"):
        build_recovery_migration_plan(snapshot, target_schema_version=5)
    with pytest.raises(ValueError, match="target schema version"):
        build_recovery_migration_plan(snapshot, target_schema_version=8)

    connection.execute("PRAGMA user_version = 0")
    connection.commit()
    version_zero = capture_recovery_migration_snapshot(
        connection, database_id="db:plan:v0",
    )
    with pytest.raises(ValueError, match="source schema version"):
        build_recovery_migration_plan(version_zero, target_schema_version=7)


def test_migration_plan_rejects_non_contiguous_steps():
    connection = _snapshot_connection()
    snapshot = capture_recovery_migration_snapshot(connection, database_id="db:plan:tamper")
    plan = build_recovery_migration_plan(snapshot, target_schema_version=7)
    with pytest.raises(ValueError, match="every adjacent"):
        RecoveryMigrationPlan(
            database_id=plan.database_id,
            snapshot_digest=plan.snapshot_digest,
            source_schema_version=plan.source_schema_version,
            target_schema_version=plan.target_schema_version,
            migration_id=plan.migration_id,
            steps=plan.steps[1:],
        )



def test_migration_plan_rejects_signed_semantics_that_differ_from_canonical_contract():
    connection = _snapshot_connection()
    snapshot = capture_recovery_migration_snapshot(connection, database_id="db:plan:semantics")
    plan = build_recovery_migration_plan(snapshot, target_schema_version=7)
    first = replace(
        plan.steps[0],
        step_id="arbitrary-migration-operation",
    )
    with pytest.raises(ValueError, match="canonical transition contract"):
        RecoveryMigrationPlan(
            database_id=plan.database_id,
            snapshot_digest=plan.snapshot_digest,
            source_schema_version=plan.source_schema_version,
            target_schema_version=plan.target_schema_version,
            migration_id=plan.migration_id,
            steps=(first, *plan.steps[1:]),
        )


def test_complete_migration_bundle_authenticates_canonical_plan_payload():
    connection = _snapshot_connection()
    snapshot = capture_recovery_migration_snapshot(connection, database_id="db:plan:signed")
    signer = _HMACSignerAdapter(HMACSHA256RecordProtector(
        b"migration-key-material-32-bytes!!", key_id="kms:migration:v1",
    ))
    bundle = prepare_complete_recovery_migration_bundle_from_snapshot(
        snapshot, target_schema_version=7, key_id=signer.key_id, signer=signer,
    )
    plan_artifact = next(
        item for item in bundle.artifacts
        if item.purpose == "snapshot:migration:plan"
    )
    envelope_start = plan_artifact.canonical_payload.index(b"{")
    envelope = json.loads(plan_artifact.canonical_payload[envelope_start:])
    assert b"schema-v7-monotonic-event-id-allocator" in bytes.fromhex(
        envelope["payload_hex"]
    )
    verify_complete_recovery_migration_bundle_for_snapshot(
        bundle, snapshot, signer.protector,
    )



def test_schema_v7_snapshot_supports_zero_step_attestation_plan():
    connection = _snapshot_connection()
    connection.execute("PRAGMA user_version = 7")
    connection.commit()
    snapshot = capture_recovery_migration_snapshot(
        connection, database_id="db:plan:v7-attestation",
    )

    plan = build_recovery_migration_plan(snapshot, target_schema_version=7)

    assert plan.source_schema_version == 7
    assert plan.target_schema_version == 7
    assert plan.steps == ()
    assert plan.snapshot_digest == snapshot.digest

def test_explicit_migration_entrypoint_applies_real_v6_database_to_v7_atomically():
    from aios_harness.migration import migrate_recovery_database

    connection = _v6_migration_connection()
    protector = HMACSHA256RecordProtector(
        b"migration-key-material-32-bytes!!", key_id="kms:migration:v1",
    )
    signer = _HMACSignerAdapter(protector)
    inventory = ((protector.key_id, protector),)

    before_record = connection.execute(
        "SELECT record_id, payload FROM prepared_call_recovery"
    ).fetchall()
    before_events = connection.execute(
        "SELECT event_id, record_id, payload FROM prepared_call_recovery_events"
    ).fetchall()

    result = migrate_recovery_database(
        connection,
        database_id="db:real-v6-entrypoint",
        signing_key_id=protector.key_id,
        signer=signer,
        verifiers=inventory,
        legacy_record_key_id=protector.key_id,
        legacy_record_verifiers=inventory,
    )

    assert result == 7
    assert connection.execute("PRAGMA user_version").fetchone()[0] == 7
    assert connection.execute(
        "SELECT record_id, payload FROM prepared_call_recovery"
    ).fetchall() == before_record
    assert connection.execute(
        "SELECT event_id, record_id, payload FROM prepared_call_recovery_events"
    ).fetchall() == before_events
    allocator = connection.execute(
        "SELECT singleton, high_water FROM prepared_call_recovery_event_id_allocator"
    ).fetchall()
    assert allocator == [(1, 1)]
    assert not connection.in_transaction
    connection.close()

def test_explicit_v6_migration_entrypoint_rolls_back_schema_primitive_failure(monkeypatch):
    import aios_harness.recovery as recovery
    from aios_harness.migration import migrate_recovery_database

    connection = _v6_migration_connection()
    protector = HMACSHA256RecordProtector(
        b"migration-key-material-32-bytes!!", key_id="kms:migration:v1",
    )
    signer = _HMACSignerAdapter(protector)
    inventory = ((protector.key_id, protector),)
    before_records = connection.execute(
        "SELECT * FROM prepared_call_recovery ORDER BY record_id"
    ).fetchall()
    before_events = connection.execute(
        "SELECT * FROM prepared_call_recovery_events ORDER BY event_id"
    ).fetchall()
    before_sequence = connection.execute(
        "SELECT name, seq FROM sqlite_sequence ORDER BY name, rowid"
    ).fetchall()
    before_schema_objects = connection.execute(
        "SELECT type, name, tbl_name, sql FROM sqlite_master "
        "WHERE name NOT LIKE 'sqlite_%' ORDER BY type, name"
    ).fetchall()
    original_apply = recovery._apply_recovery_schema_v7

    def apply_then_fail(conn, high_water):
        original_apply(conn, high_water)
        raise RuntimeError("injected v7 primitive failure")

    monkeypatch.setattr(recovery, "_apply_recovery_schema_v7", apply_then_fail)

    with pytest.raises(RuntimeError, match="injected v7 primitive failure"):
        migrate_recovery_database(
            connection,
            database_id="db:real-v6-rollback",
            signing_key_id=protector.key_id,
            signer=signer,
            verifiers=inventory,
            legacy_record_key_id=protector.key_id,
            legacy_record_verifiers=inventory,
        )

    assert connection.execute("PRAGMA user_version").fetchone()[0] == 6
    assert connection.execute(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' "
        "AND name = 'prepared_call_recovery_event_id_allocator'"
    ).fetchone() is None
    assert connection.execute(
        "SELECT * FROM prepared_call_recovery ORDER BY record_id"
    ).fetchall() == before_records
    assert connection.execute(
        "SELECT * FROM prepared_call_recovery_events ORDER BY event_id"
    ).fetchall() == before_events
    assert connection.execute(
        "SELECT name, seq FROM sqlite_sequence ORDER BY name, rowid"
    ).fetchall() == before_sequence
    assert connection.execute(
        "SELECT type, name, tbl_name, sql FROM sqlite_master "
        "WHERE name NOT LIKE 'sqlite_%' ORDER BY type, name"
    ).fetchall() == before_schema_objects
    assert not connection.in_transaction
    connection.close()



def test_explicit_migration_rejects_source_change_between_prepare_and_atomic_apply():
    from aios_harness.migration import migrate_recovery_database

    connection = _v6_migration_connection()
    protector = HMACSHA256RecordProtector(
        b"migration-key-material-32-bytes!!", key_id="kms:migration:v1",
    )

    class MutatingSigner:
        key_id = protector.key_id

        def __init__(self):
            self.mutated = False

        def sign(self, key_id: str, canonical_payload: bytes) -> bytes:
            assert key_id == self.key_id
            if not self.mutated:
                self.mutated = True
                connection.execute(
                    "UPDATE prepared_call_recovery SET payload = ? WHERE record_id = 'r1'",
                    (b"concurrent-writer",),
                )
                connection.commit()
            return protector.protect(canonical_payload)

    signer = MutatingSigner()
    inventory = ((protector.key_id, protector),)

    with pytest.raises(RecoveryMigrationSnapshotConflict):
        migrate_recovery_database(
            connection,
            database_id="db:prepare-apply-source-race",
            signing_key_id=protector.key_id,
            signer=signer,
            verifiers=inventory,
            legacy_record_key_id=protector.key_id,
            legacy_record_verifiers=inventory,
        )

    assert signer.mutated
    assert connection.execute("PRAGMA user_version").fetchone()[0] == 6
    assert connection.execute(
        "SELECT payload FROM prepared_call_recovery WHERE record_id = 'r1'"
    ).fetchone() == (b"concurrent-writer",)
    assert connection.execute(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' "
        "AND name = 'prepared_call_recovery_event_id_allocator'"
    ).fetchone() is None
    assert not connection.in_transaction
    connection.close()
