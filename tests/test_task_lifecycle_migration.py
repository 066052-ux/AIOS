import json
import sqlite3

import pytest

from kee.task_lifecycle import TaskLifecycleStore, _canonical, _digest


def legacy_task(task_id="legacy-1"):
    return {"task_id": task_id, "action": "research", "status": "proposed",
            "execution": "not_executed", "reason": "legacy fixture"}


def seed_legacy(store, task_id="legacy-1"):
    task = legacy_task(task_id)
    task_json = _canonical(task)
    fingerprint = _digest(task)
    payload = {"task_sha256": fingerprint}
    event = {
        "task_id": task_id, "from_state": None, "to_state": "proposed",
        "event_type": "submitted", "actor": "legacy-user",
        "occurred_at": "2026-12-24T00:00:00Z", "payload": payload,
    }
    payload_json = _canonical(payload)
    event_digest = _digest(event)
    with sqlite3.connect(store.database) as db:
        db.execute(
            """INSERT INTO kee_tasks
            (task_id, task_json, task_sha256, state, version, created_at, updated_at,
             task_digest_version, legacy_task_sha256)
            VALUES (?, ?, ?, 'proposed', 1, ?, ?, 1, ?)""",
            (task_id, task_json, fingerprint, "t0", "t0", fingerprint),
        )
        db.execute(
            """INSERT INTO kee_task_events
            (task_id, from_state, to_state, event_type, actor, occurred_at,
             payload_json, event_sha256, digest_version, task_sequence, previous_event_sha256)
            VALUES (?, NULL, 'proposed', 'submitted', 'legacy-user', ?, ?, ?, 1, NULL, NULL)""",
            (task_id, "2026-12-24T00:00:00Z", payload_json, event_digest),
        )
    return payload_json, event_digest


def raw_legacy_row(store, task_id="legacy-1"):
    with sqlite3.connect(store.database) as db:
        return db.execute(
            """SELECT payload_json, event_sha256, digest_version, task_sequence,
                      previous_event_sha256
               FROM kee_task_events WHERE task_id=? ORDER BY event_id LIMIT 1""",
            (task_id,),
        ).fetchone()


def test_legacy_migration_preserves_v1_rows_and_is_idempotent(tmp_path):
    store = TaskLifecycleStore(tmp_path / "legacy.db")
    original = seed_legacy(store)
    before = raw_legacy_row(store)

    result = store.migrate_legacy_task_to_v2(
        "legacy-1", actor="migration", occurred_at="2026-12-25T00:00:00Z"
    )
    assert result["status"] == "migrated"
    assert raw_legacy_row(store) == before
    assert before[0] == original[0]
    assert store.verify_event_chain("legacy-1")["status"] == "migrated_chain_valid"

    repeated = store.migrate_legacy_task_to_v2(
        "legacy-1", actor="migration", occurred_at="2026-12-25T00:01:00Z"
    )
    assert repeated["status"] == "already_migrated"
    assert raw_legacy_row(store) == before


def test_transition_after_migration_continues_v2_sequence(tmp_path):
    store = TaskLifecycleStore(tmp_path / "legacy.db")
    seed_legacy(store)
    store.migrate_legacy_task_to_v2(
        "legacy-1", actor="migration", occurred_at="2026-12-25T00:00:00Z"
    )
    result = store.transition_task(
        "legacy-1", expected_state="proposed", new_state="approved",
        actor="reviewer", occurred_at="2026-12-25T00:02:00Z", expected_version=1,
    )
    assert result["version"] == 2
    verified = store.verify_event_chain("legacy-1")
    assert verified["status"] == "migrated_chain_valid"
    assert verified["v2_event_count"] == 2


def test_legacy_payload_tampering_after_migration_is_detected(tmp_path):
    store = TaskLifecycleStore(tmp_path / "legacy.db")
    seed_legacy(store)
    store.migrate_legacy_task_to_v2(
        "legacy-1", actor="migration", occurred_at="2026-12-25T00:00:00Z"
    )
    with sqlite3.connect(store.database) as db:
        db.execute(
            "UPDATE kee_task_events SET payload_json=? WHERE task_id=? AND digest_version=1",
            ('{ "task_sha256": "changed" }', "legacy-1"),
        )
    assert store.verify_event_chain("legacy-1")["status"] == "integrity_failure"


def test_invalid_legacy_history_is_refused_without_partial_migration(tmp_path):
    store = TaskLifecycleStore(tmp_path / "legacy.db")
    seed_legacy(store)
    with sqlite3.connect(store.database) as db:
        db.execute(
            "UPDATE kee_task_events SET event_sha256=? WHERE task_id=?",
            ("f" * 64, "legacy-1"),
        )
    with pytest.raises(ValueError, match="legacy event digest"):
        store.migrate_legacy_task_to_v2(
            "legacy-1", actor="migration", occurred_at="2026-12-25T00:00:00Z"
        )
    with sqlite3.connect(store.database) as db:
        row = db.execute(
            "SELECT task_digest_version FROM kee_tasks WHERE task_id='legacy-1'"
        ).fetchone()
        count = db.execute(
            "SELECT COUNT(*) FROM kee_task_events WHERE task_id='legacy-1' AND digest_version=2"
        ).fetchone()[0]
    assert row == (1,)
    assert count == 0


def test_migration_rolls_back_task_update_when_boundary_insert_fails(tmp_path, monkeypatch):
    store = TaskLifecycleStore(tmp_path / "legacy.db")
    seed_legacy(store)

    def fail_boundary(*args, **kwargs):
        raise RuntimeError("injected boundary insert failure")

    monkeypatch.setattr(TaskLifecycleStore, "_append_v2_event", staticmethod(fail_boundary))
    with pytest.raises(RuntimeError, match="injected boundary"):
        store.migrate_legacy_task_to_v2(
            "legacy-1", actor="migration", occurred_at="2026-12-25T00:00:00Z"
        )
    with sqlite3.connect(store.database) as db:
        row = db.execute(
            "SELECT task_digest_version, task_sha256 FROM kee_tasks WHERE task_id='legacy-1'"
        ).fetchone()
        count = db.execute(
            "SELECT COUNT(*) FROM kee_task_events WHERE task_id='legacy-1' AND digest_version=2"
        ).fetchone()[0]
    assert row[0] == 1
    assert row[1] == _digest(legacy_task())
    assert count == 0

def test_malformed_persisted_legacy_payload_fails_closed(tmp_path):
    store = TaskLifecycleStore(tmp_path / "legacy.db")
    seed_legacy(store)
    store.migrate_legacy_task_to_v2(
        "legacy-1", actor="migration", occurred_at="2026-12-25T00:00:00Z"
    )
    with sqlite3.connect(store.database) as db:
        db.execute(
            "UPDATE kee_task_events SET payload_json=? WHERE task_id=? AND digest_version=1",
            ("{malformed", "legacy-1"),
        )
    assert store.verify_event_chain("legacy-1")["status"] == "integrity_failure"

def test_non_object_persisted_legacy_payload_fails_closed(tmp_path):
    store = TaskLifecycleStore(tmp_path / "legacy.db")
    seed_legacy(store)
    store.migrate_legacy_task_to_v2(
        "legacy-1", actor="migration", occurred_at="2026-12-25T00:00:00Z"
    )
    with sqlite3.connect(store.database) as db:
        db.execute(
            "UPDATE kee_task_events SET payload_json=? WHERE task_id=? AND digest_version=1",
            ("[]", "legacy-1"),
        )
    result = store.verify_event_chain("legacy-1")
    assert result["status"] == "integrity_failure"

@pytest.mark.parametrize("history_kind", ["new_v2", "migrated_v2"])
def test_non_object_v2_event_payload_fails_closed(tmp_path, history_kind):
    store = TaskLifecycleStore(tmp_path / f"{history_kind}.db")
    if history_kind == "new_v2":
        task = {
            "task_id": "new-v2-1",
            "action": "research",
            "status": "proposed",
            "execution": "not_executed",
        }
        task_id = task["task_id"]
        store.submit_task(task, actor="submitter", occurred_at="2026-12-25T00:00:00Z")
    else:
        task_id = "legacy-1"
        seed_legacy(store, task_id)
        store.migrate_legacy_task_to_v2(
            task_id, actor="migration", occurred_at="2026-12-25T00:00:00Z"
        )

    with sqlite3.connect(store.database) as db:
        db.execute(
            "UPDATE kee_task_events SET payload_json=? "
            "WHERE task_id=? AND digest_version=2",
            ("[]", task_id),
        )
    result = store.verify_event_chain(task_id)
    assert result["status"] == "integrity_failure"
