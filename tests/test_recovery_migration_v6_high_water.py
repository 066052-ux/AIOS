from __future__ import annotations

import sqlite3

from aios_harness.migration import migrate_recovery_database
from aios_harness.recovery import HMACSHA256RecordProtector


class _HMACSignerAdapter:
    def __init__(self, protector):
        self.protector = protector
        self.key_id = protector.key_id

    def sign(self, key_id: str, canonical_payload: bytes) -> bytes:
        assert key_id == self.key_id
        return self.protector.protect(canonical_payload)


def _v6_database_with_sparse_event_ids() -> sqlite3.Connection:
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
    connection.executemany(
        "INSERT INTO prepared_call_recovery(record_id, payload) VALUES (?, ?)",
        [("r1", b"record-1"), ("r2", b"record-2"), ("r3", b"record-3")],
    )
    connection.executemany(
        "INSERT INTO prepared_call_recovery_legacy_anchors(record_id, digest) VALUES (?, ?)",
        [("r1", "anchor-1"), ("r2", "anchor-2"), ("r3", "anchor-3")],
    )
    connection.executemany(
        "INSERT INTO prepared_call_recovery_event_chain_heads(record_id, digest) VALUES (?, ?)",
        [("r1", "chain-1"), ("r2", "chain-2"), ("r3", "chain-3")],
    )
    connection.executemany(
        "INSERT INTO prepared_call_recovery_event_id_heads(record_id, digest) VALUES (?, ?)",
        [("r1", "identity-1"), ("r2", "identity-2"), ("r3", "identity-3")],
    )
    # Deliberately insert out of order and leave gaps in the historical IDs.
    connection.executemany(
        "INSERT INTO prepared_call_recovery_events(event_id, record_id, payload) VALUES (?, ?, ?)",
        [(13, "r3", b"event-13"), (3, "r1", b"event-3"), (7, "r2", b"event-7")],
    )
    connection.commit()
    return connection


def test_v6_to_v7_migration_preserves_multiple_records_sparse_event_ids_and_allocator_high_water():
    connection = _v6_database_with_sparse_event_ids()
    protector = HMACSHA256RecordProtector(
        b"migration-key-material-32-bytes!!", key_id="kms:migration:v1",
    )
    signer = _HMACSignerAdapter(protector)
    inventory = ((protector.key_id, protector),)

    before_records = connection.execute(
        "SELECT record_id, payload FROM prepared_call_recovery ORDER BY record_id"
    ).fetchall()
    before_events = connection.execute(
        "SELECT event_id, record_id, payload FROM prepared_call_recovery_events ORDER BY event_id"
    ).fetchall()
    assert [row[0] for row in before_events] == [3, 7, 13]

    result = migrate_recovery_database(
        connection,
        database_id="db:v6-sparse-event-high-water",
        signing_key_id=protector.key_id,
        signer=signer,
        verifiers=inventory,
        legacy_record_key_id=protector.key_id,
        legacy_record_verifiers=inventory,
    )

    assert result == 7
    assert connection.execute("PRAGMA user_version").fetchone()[0] == 7
    assert connection.execute(
        "SELECT record_id, payload FROM prepared_call_recovery ORDER BY record_id"
    ).fetchall() == before_records
    assert connection.execute(
        "SELECT event_id, record_id, payload FROM prepared_call_recovery_events ORDER BY event_id"
    ).fetchall() == before_events
    assert connection.execute(
        "SELECT singleton, high_water FROM prepared_call_recovery_event_id_allocator"
    ).fetchall() == [(1, 13)]

    assert not connection.in_transaction
    cursor = connection.execute(
        "INSERT INTO prepared_call_recovery_events(record_id, payload) VALUES (?, ?)",
        ("r3", b"event-after-migration"),
    )
    assert cursor.lastrowid == 14
    connection.commit()
    connection.close()


def test_v6_to_v7_migration_preserves_deleted_event_id_reservations():
    connection = _v6_database_with_sparse_event_ids()
    connection.execute(
        "DELETE FROM prepared_call_recovery_events WHERE event_id = 13"
    )
    connection.commit()

    assert connection.execute(
        "SELECT MAX(event_id) FROM prepared_call_recovery_events"
    ).fetchone() == (7,)
    assert connection.execute(
        "SELECT seq FROM sqlite_sequence WHERE name = 'prepared_call_recovery_events'"
    ).fetchone() == (13,)

    protector = HMACSHA256RecordProtector(
        b"migration-key-material-32-bytes!!", key_id="kms:migration:v1",
    )
    signer = _HMACSignerAdapter(protector)
    inventory = ((protector.key_id, protector),)

    migrate_recovery_database(
        connection,
        database_id="db:v6-deleted-event-high-water",
        signing_key_id=protector.key_id,
        signer=signer,
        verifiers=inventory,
        legacy_record_key_id=protector.key_id,
        legacy_record_verifiers=inventory,
    )

    assert connection.execute(
        "SELECT singleton, high_water FROM prepared_call_recovery_event_id_allocator"
    ).fetchall() == [(1, 13)]
    assert not connection.in_transaction
    cursor = connection.execute(
        "INSERT INTO prepared_call_recovery_events(record_id, payload) VALUES (?, ?)",
        ("r3", b"event-after-deletion-and-migration"),
    )
    assert cursor.lastrowid == 14
    connection.commit()
    connection.close()


def test_v6_to_v7_migration_rejects_duplicate_autoincrement_sequence_rows_without_mutation():
    connection = _v6_database_with_sparse_event_ids()
    connection.execute(
        "INSERT INTO sqlite_sequence(name, seq) VALUES (?, ?)",
        ("prepared_call_recovery_events", 14),
    )
    connection.commit()

    before_records = connection.execute(
        "SELECT record_id, payload FROM prepared_call_recovery ORDER BY record_id"
    ).fetchall()
    before_events = connection.execute(
        "SELECT event_id, record_id, payload FROM prepared_call_recovery_events ORDER BY event_id"
    ).fetchall()
    before_sequence = connection.execute(
        "SELECT name, seq FROM sqlite_sequence WHERE name = 'prepared_call_recovery_events' ORDER BY rowid"
    ).fetchall()

    protector = HMACSHA256RecordProtector(
        b"migration-key-material-32-bytes!!", key_id="kms:migration:v1",
    )
    signer = _HMACSignerAdapter(protector)
    inventory = ((protector.key_id, protector),)

    import pytest

    with pytest.raises(ValueError, match="snapshot event sequence inventory is malformed"):
        migrate_recovery_database(
            connection,
            database_id="db:v6-duplicate-event-sequence",
            signing_key_id=protector.key_id,
            signer=signer,
            verifiers=inventory,
            legacy_record_key_id=protector.key_id,
            legacy_record_verifiers=inventory,
        )

    assert connection.execute("PRAGMA user_version").fetchone() == (6,)
    assert connection.execute(
        "SELECT record_id, payload FROM prepared_call_recovery ORDER BY record_id"
    ).fetchall() == before_records
    assert connection.execute(
        "SELECT event_id, record_id, payload FROM prepared_call_recovery_events ORDER BY event_id"
    ).fetchall() == before_events
    assert connection.execute(
        "SELECT name, seq FROM sqlite_sequence WHERE name = 'prepared_call_recovery_events' ORDER BY rowid"
    ).fetchall() == before_sequence
    assert not connection.execute(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'prepared_call_recovery_event_id_allocator'"
    ).fetchone()
    assert not connection.in_transaction
    connection.close()


def test_v6_to_v7_migration_rejects_negative_autoincrement_sequence_without_mutation():
    connection = _v6_database_with_sparse_event_ids()
    connection.execute(
        "UPDATE sqlite_sequence SET seq = -1 WHERE name = 'prepared_call_recovery_events'"
    )
    connection.commit()

    protector = HMACSHA256RecordProtector(
        b"migration-key-material-32-bytes!!", key_id="kms:migration:v1",
    )
    signer = _HMACSignerAdapter(protector)
    inventory = ((protector.key_id, protector),)

    import pytest

    with pytest.raises(ValueError, match="snapshot event sequence inventory is malformed"):
        migrate_recovery_database(
            connection,
            database_id="db:v6-negative-event-sequence",
            signing_key_id=protector.key_id,
            signer=signer,
            verifiers=inventory,
            legacy_record_key_id=protector.key_id,
            legacy_record_verifiers=inventory,
        )

    assert connection.execute("PRAGMA user_version").fetchone() == (6,)
    assert connection.execute(
        "SELECT event_id FROM prepared_call_recovery_events ORDER BY event_id"
    ).fetchall() == [(3,), (7,), (13,)]
    assert connection.execute(
        "SELECT seq FROM sqlite_sequence WHERE name = 'prepared_call_recovery_events'"
    ).fetchall() == [(-1,)]
    assert not connection.execute(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'prepared_call_recovery_event_id_allocator'"
    ).fetchone()
    assert not connection.in_transaction
    connection.close()


def test_v6_to_v7_migration_recovers_high_water_when_sequence_row_is_missing():
    connection = _v6_database_with_sparse_event_ids()
    connection.execute(
        "DELETE FROM sqlite_sequence WHERE name = 'prepared_call_recovery_events'"
    )
    connection.commit()

    protector = HMACSHA256RecordProtector(
        b"migration-key-material-32-bytes!!", key_id="kms:migration:v1",
    )
    signer = _HMACSignerAdapter(protector)
    inventory = ((protector.key_id, protector),)

    migrate_recovery_database(
        connection,
        database_id="db:v6-missing-event-sequence",
        signing_key_id=protector.key_id,
        signer=signer,
        verifiers=inventory,
        legacy_record_key_id=protector.key_id,
        legacy_record_verifiers=inventory,
    )

    assert connection.execute(
        "SELECT singleton, high_water FROM prepared_call_recovery_event_id_allocator"
    ).fetchall() == [(1, 13)]
    cursor = connection.execute(
        "INSERT INTO prepared_call_recovery_events(record_id, payload) VALUES (?, ?)",
        ("r3", b"event-after-missing-sequence"),
    )
    assert cursor.lastrowid == 14
    connection.commit()
    connection.close()


def test_v6_to_v7_migration_preserves_sequence_high_water_when_all_events_are_deleted():
    connection = _v6_database_with_sparse_event_ids()
    connection.execute("DELETE FROM prepared_call_recovery_events")
    connection.commit()

    assert connection.execute(
        "SELECT COUNT(*) FROM prepared_call_recovery_events"
    ).fetchone() == (0,)
    assert connection.execute(
        "SELECT seq FROM sqlite_sequence WHERE name = 'prepared_call_recovery_events'"
    ).fetchone() == (13,)

    protector = HMACSHA256RecordProtector(
        b"migration-key-material-32-bytes!!", key_id="kms:migration:v1",
    )
    signer = _HMACSignerAdapter(protector)
    inventory = ((protector.key_id, protector),)

    migrate_recovery_database(
        connection,
        database_id="db:v6-all-events-deleted",
        signing_key_id=protector.key_id,
        signer=signer,
        verifiers=inventory,
        legacy_record_key_id=protector.key_id,
        legacy_record_verifiers=inventory,
    )

    assert connection.execute(
        "SELECT singleton, high_water FROM prepared_call_recovery_event_id_allocator"
    ).fetchall() == [(1, 13)]
    cursor = connection.execute(
        "INSERT INTO prepared_call_recovery_events(record_id, payload) VALUES (?, ?)",
        ("r3", b"event-after-all-deleted"),
    )
    assert cursor.lastrowid == 14
    connection.commit()
    connection.close()


def test_v6_to_v7_migration_uses_visible_maximum_when_sequence_is_behind():
    connection = _v6_database_with_sparse_event_ids()
    connection.execute(
        "UPDATE sqlite_sequence SET seq = 5 WHERE name = 'prepared_call_recovery_events'"
    )
    connection.commit()

    protector = HMACSHA256RecordProtector(
        b"migration-key-material-32-bytes!!", key_id="kms:migration:v1",
    )
    signer = _HMACSignerAdapter(protector)
    inventory = ((protector.key_id, protector),)

    migrate_recovery_database(
        connection,
        database_id="db:v6-sequence-behind-visible-ids",
        signing_key_id=protector.key_id,
        signer=signer,
        verifiers=inventory,
        legacy_record_key_id=protector.key_id,
        legacy_record_verifiers=inventory,
    )

    assert connection.execute(
        "SELECT singleton, high_water FROM prepared_call_recovery_event_id_allocator"
    ).fetchall() == [(1, 13)]
    cursor = connection.execute(
        "INSERT INTO prepared_call_recovery_events(record_id, payload) VALUES (?, ?)",
        ("r3", b"event-after-behind-sequence"),
    )
    assert cursor.lastrowid == 14
    connection.commit()
    connection.close()
