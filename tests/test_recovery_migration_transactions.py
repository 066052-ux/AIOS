import sqlite3

from aios_harness.recovery import (\n    _apply_recovery_schema_v2,\n    _create_recovery_base_schema,\n)


def _v1_connection() -> sqlite3.Connection:
    connection = sqlite3.connect(":memory:")
    connection.execute("PRAGMA user_version = 1")
    connection.execute(
        """
        CREATE TABLE prepared_call_recovery_events (
            event_id INTEGER PRIMARY KEY,
            record_id TEXT NOT NULL,
            record_version INTEGER NOT NULL,
            event_type TEXT NOT NULL,
            payload_json TEXT NOT NULL,
            created_at TEXT NOT NULL
        )
        """
    )
    return connection


def test_v1_v2_primitive_preserves_caller_transaction_and_rolls_back():
    connection = _v1_connection()
    connection.execute("BEGIN IMMEDIATE")

    _apply_recovery_schema_v2(connection)

    assert connection.in_transaction
    assert connection.execute("PRAGMA user_version").fetchone()[0] == 2
    columns = {
        row[1]
        for row in connection.execute(
            "PRAGMA table_info(prepared_call_recovery_events)"
        ).fetchall()
    }
    assert {
        "integrity_status",
        "protocol_version",
        "key_id",
        "previous_digest",
        "event_digest",
        "authenticator",
    }.issubset(columns)

    connection.execute("ROLLBACK")

    assert not connection.in_transaction
    assert connection.execute("PRAGMA user_version").fetchone()[0] == 1
    rolled_back_columns = {
        row[1]
        for row in connection.execute(
            "PRAGMA table_info(prepared_call_recovery_events)"
        ).fetchall()
    }
    assert "integrity_status" not in rolled_back_columns


def test_v1_v2_primitive_is_idempotent_inside_caller_transaction():
    connection = _v1_connection()
    connection.execute("BEGIN IMMEDIATE")

    _apply_recovery_schema_v2(connection)
    _apply_recovery_schema_v2(connection)

    assert connection.in_transaction
    assert connection.execute("PRAGMA user_version").fetchone()[0] == 2
    connection.execute("COMMIT")
    assert connection.execute("PRAGMA user_version").fetchone()[0] == 2



def test_base_schema_primitive_preserves_caller_transaction_and_rolls_back():
    connection = sqlite3.connect(":memory:")
    connection.execute("BEGIN IMMEDIATE")

    _create_recovery_base_schema(connection)

    assert connection.in_transaction
    tables = {
        row[0]
        for row in connection.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table'"
        ).fetchall()
    }
    assert {
        "prepared_call_recovery",
        "prepared_call_recovery_events",
    }.issubset(tables)
    triggers = {
        row[0]
        for row in connection.execute(
            "SELECT name FROM sqlite_master WHERE type = 'trigger'"
        ).fetchall()
    }
    assert {
        "prepared_call_recovery_events_no_update",
        "prepared_call_recovery_events_no_delete",
    }.issubset(triggers)

    connection.execute("ROLLBACK")

    assert not connection.in_transaction
    assert connection.execute(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' "
        "AND name = 'prepared_call_recovery'"
    ).fetchone() is None
