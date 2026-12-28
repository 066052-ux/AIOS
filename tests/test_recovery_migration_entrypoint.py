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
    verifier_inventory = _inventory("migration:v1", "legacy:v1")
    legacy_inventory = _inventory("legacy:v1")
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
        legacy_record_key_id="legacy:v1",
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
