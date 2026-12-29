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
