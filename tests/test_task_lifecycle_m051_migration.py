import sqlite3

import pytest

from kee.task_lifecycle import TaskLifecycleStore


def test_m051_schema_migration_preserves_legacy_event_rows_byte_for_byte(tmp_path):
    path = tmp_path / "legacy.db"
    with sqlite3.connect(path) as db:
        db.executescript("""
            CREATE TABLE kee_tasks (
                task_id TEXT PRIMARY KEY,
                task_json TEXT NOT NULL,
                task_sha256 TEXT NOT NULL,
                state TEXT NOT NULL,
                version INTEGER NOT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            CREATE TABLE kee_task_events (
                event_id INTEGER PRIMARY KEY AUTOINCREMENT,
                task_id TEXT NOT NULL REFERENCES kee_tasks(task_id),
                from_state TEXT,
                to_state TEXT NOT NULL,
                event_type TEXT NOT NULL,
                actor TEXT NOT NULL,
                occurred_at TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                event_sha256 TEXT NOT NULL UNIQUE
            );
            INSERT INTO kee_tasks VALUES (
                'legacy-1',
                '{"task_id":"legacy-1","status":"proposed","execution":"not_executed"}',
                'legacy-task-digest',
                'proposed', 1, 't0', 't0'
            );
            INSERT INTO kee_task_events VALUES (
                7, 'legacy-1', NULL, 'proposed', 'submitted',
                'legacy-user', 't0', '{"task_sha256":"legacy-task-digest"}',
                'legacy-event-digest'
            );
        """)
        before = tuple(db.execute(
            "SELECT event_id, task_id, from_state, to_state, event_type, actor, occurred_at, payload_json, event_sha256 "
            "FROM kee_task_events"
        ).fetchone())

    TaskLifecycleStore(path)
    TaskLifecycleStore(path)  # Migration is idempotent.

    with sqlite3.connect(path) as db:
        after = tuple(db.execute(
            "SELECT event_id, task_id, from_state, to_state, event_type, actor, occurred_at, payload_json, event_sha256 "
            "FROM kee_task_events"
        ).fetchone())
        columns = {row[1]: row for row in db.execute("PRAGMA table_info(kee_task_events)")}
        ledger = db.execute("SELECT version, name, checksum FROM kee_schema_migrations").fetchall()
        legacy_version = db.execute(
            "SELECT digest_version, task_sequence, previous_event_sha256 "
            "FROM kee_task_events WHERE event_id=7"
        ).fetchone()
        legacy_task = db.execute(
            "SELECT task_digest_version, legacy_task_sha256, task_sha256 "
            "FROM kee_tasks WHERE task_id='legacy-1'"
        ).fetchone()

    assert after == before
    assert columns["digest_version"] is not None
    assert columns["task_sequence"] is not None
    assert columns["previous_event_sha256"] is not None
    assert [tuple(row) for row in ledger] == [
        (1, "m051_event_digest_version_and_linkage_columns",
         "sha256:kee-m051-v1-additive-event-columns-2026-12-25"),
        (2, "m051_task_fingerprint_version_and_legacy_digest",
         "sha256:kee-m051-v2-task-fingerprint-version-2026-12-25"),
    ]
    assert tuple(legacy_version) == (1, None, None)
    assert tuple(legacy_task) == (1, "legacy-task-digest", "legacy-task-digest")


def test_m051_schema_migration_rejects_modified_migration_ledger(tmp_path):
    path = tmp_path / "ledger.db"
    TaskLifecycleStore(path)
    with sqlite3.connect(path) as db:
        db.execute(
            "UPDATE kee_schema_migrations SET checksum='tampered' WHERE version=1"
        )
    with pytest.raises(RuntimeError, match="checksum mismatch"):
        TaskLifecycleStore(path)
