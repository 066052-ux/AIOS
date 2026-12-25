import sqlite3
import pytest

from kee.task_lifecycle import TaskLifecycleStore


def task(task_id="t1"):
    return {"task_id": task_id, "action": "research", "status": "proposed",
            "execution": "not_executed", "reason": "test"}


def test_submit_persist_and_idempotent_duplicate(tmp_path):
    path = tmp_path / "tasks.db"
    store = TaskLifecycleStore(path)
    created = store.submit_task(task(), actor="user", occurred_at="2026-12-25T00:00:00Z")
    duplicate = store.submit_task(task(), actor="user", occurred_at="2026-12-25T00:00:01Z")
    assert created["status"] == "created"
    assert duplicate["status"] == "already_exists"
    reopened = TaskLifecycleStore(path)
    assert reopened.get_task("t1")["state"] == "proposed"
    assert reopened.verify_event_chain("t1")["status"] == "chain_valid"


def test_task_id_cannot_be_reused_with_changed_payload(tmp_path):
    store = TaskLifecycleStore(tmp_path / "tasks.db")
    store.submit_task(task(), actor="user", occurred_at="now")
    changed = task()
    changed["reason"] = "changed"
    with pytest.raises(ValueError, match="different fingerprint"):
        store.submit_task(changed, actor="user", occurred_at="later")


def test_state_machine_and_compare_and_set_version(tmp_path):
    store = TaskLifecycleStore(tmp_path / "tasks.db")
    store.submit_task(task(), actor="user", occurred_at="t0")
    approved = store.transition_task("t1", expected_state="proposed", new_state="approved",
                                     actor="reviewer", occurred_at="t1", expected_version=1)
    assert approved["version"] == 2
    with pytest.raises(ValueError, match="stale task version"):
        store.transition_task("t1", expected_state="approved", new_state="running",
                              actor="host", occurred_at="t2", expected_version=1)
    with pytest.raises(ValueError, match="invalid task transition"):
        store.transition_task("t1", expected_state="approved", new_state="completed",
                              actor="host", occurred_at="t2")


def test_running_task_recovery_marks_interrupted_without_execution(tmp_path):
    store = TaskLifecycleStore(tmp_path / "tasks.db")
    store.submit_task(task(), actor="user", occurred_at="t0")
    store.transition_task("t1", expected_state="proposed", new_state="approved",
                          actor="reviewer", occurred_at="t1")
    store.transition_task("t1", expected_state="approved", new_state="running",
                          actor="host", occurred_at="t2")
    result = store.recover_interrupted(actor="recovery", occurred_at="t3")
    assert result["interrupted_count"] == 1
    assert result["execution_resumed"] is False
    assert store.get_task("t1")["state"] == "interrupted"
    assert store.verify_event_chain("t1")["status"] == "chain_valid"


def test_transition_requires_current_expected_state(tmp_path):
    store = TaskLifecycleStore(tmp_path / "tasks.db")
    store.submit_task(task(), actor="user", occurred_at="t0")
    with pytest.raises(ValueError, match="stale task state"):
        store.transition_task("t1", expected_state="approved", new_state="running",
                              actor="host", occurred_at="t1")


def test_unknown_task_raises_key_error(tmp_path):
    store = TaskLifecycleStore(tmp_path / "tasks.db")
    with pytest.raises(KeyError):
        store.transition_task("missing", expected_state="proposed", new_state="approved",
                              actor="reviewer", occurred_at="now")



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

    assert after == before
    assert columns["digest_version"] is not None
    assert columns["task_sequence"] is not None
    assert columns["previous_event_sha256"] is not None
    assert [tuple(row) for row in ledger] == [
        (1, "m051_event_digest_version_and_linkage_columns",
         "sha256:kee-m051-v1-additive-event-columns-2026-12-25")
    ]
    assert tuple(legacy_version) == (1, None, None)


def test_m051_schema_migration_rejects_modified_migration_ledger(tmp_path):
    path = tmp_path / "ledger.db"
    TaskLifecycleStore(path)
    with sqlite3.connect(path) as db:
        db.execute(
            "UPDATE kee_schema_migrations SET checksum='tampered' WHERE version=1"
        )
    with pytest.raises(RuntimeError, match="checksum mismatch"):
        TaskLifecycleStore(path)
