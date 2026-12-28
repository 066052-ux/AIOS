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



def test_task_lifecycle_schema_migration_is_recorded(tmp_path):
    path = tmp_path / "tasks.db"
    store = TaskLifecycleStore(path)
    store.submit_task(task(), actor="user", occurred_at="t0")
    reopened = TaskLifecycleStore(path)
    assert reopened.get_task("t1")["state"] == "proposed"
    import sqlite3
    with sqlite3.connect(path) as db:
        versions = db.execute(
            "SELECT version FROM kee_task_schema_migrations ORDER BY version"
        ).fetchall()
    assert versions == [(1,)]
