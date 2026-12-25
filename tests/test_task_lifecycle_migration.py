import json
import sqlite3
from concurrent.futures import ThreadPoolExecutor

import pytest

from kee.task_lifecycle import TaskLifecycleStore, _canonical, _digest
from kee.task_integrity import task_event_v2_sha256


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

def test_migration_accepts_multi_event_m038_history(tmp_path):
    store = TaskLifecycleStore(tmp_path / "multi-event.db")
    seed_legacy(store)
    store.transition_task(
        "legacy-1", expected_state="proposed", new_state="approved",
        actor="reviewer", occurred_at="t1", expected_version=1,
    )
    store.transition_task(
        "legacy-1", expected_state="approved", new_state="running",
        actor="operator", occurred_at="t2", expected_version=2,
    )
    store.transition_task(
        "legacy-1", expected_state="running", new_state="completed",
        actor="worker", occurred_at="t3", expected_version=3,
    )

    migrated = store.migrate_legacy_task_to_v2(
        "legacy-1", actor="migration", occurred_at="t4"
    )
    verified = store.verify_event_chain("legacy-1")
    assert migrated["legacy_event_count"] == 4
    assert verified["status"] == "migrated_chain_valid"
    assert verified["legacy_event_count"] == 4
    assert verified["v2_event_count"] == 1


def test_two_concurrent_migrations_create_one_boundary(tmp_path):
    store = TaskLifecycleStore(tmp_path / "concurrent-migration.db")
    seed_legacy(store)

    def migrate():
        return store.migrate_legacy_task_to_v2(
            "legacy-1", actor="migration", occurred_at="concurrent"
        )["status"]

    with ThreadPoolExecutor(max_workers=2) as pool:
        statuses = sorted(pool.map(lambda _: migrate(), range(2)))

    assert statuses == ["already_migrated", "migrated"]
    verified = store.verify_event_chain("legacy-1")
    assert verified["status"] == "migrated_chain_valid"
    assert verified["v2_event_count"] == 1


def test_concurrent_migration_and_transition_are_serialized(tmp_path):
    store = TaskLifecycleStore(tmp_path / "migration-transition-race.db")
    seed_legacy(store)

    def migrate():
        return store.migrate_legacy_task_to_v2(
            "legacy-1", actor="migration", occurred_at="concurrent"
        )

    def transition():
        return store.transition_task(
            "legacy-1", expected_state="proposed", new_state="approved",
            actor="reviewer", occurred_at="concurrent", expected_version=1,
        )

    with ThreadPoolExecutor(max_workers=2) as pool:
        migration_future = pool.submit(migrate)
        transition_future = pool.submit(transition)
        migration_future.result()
        transition_future.result()

    item = store.get_task("legacy-1")
    verified = store.verify_event_chain("legacy-1")
    assert item["state"] == "approved"
    assert item["version"] == 2
    assert verified["status"] == "migrated_chain_valid"
    assert verified["legacy_event_count"] + verified["v2_event_count"] == 3


def test_actual_m038_schema_upgrades_and_migrates_without_rewriting_history(tmp_path):
    database = tmp_path / "actual-m038.db"
    task = legacy_task()
    task_json = _canonical(task)
    task_fingerprint = _digest(task)
    payload = {"task_sha256": task_fingerprint}
    payload_json = _canonical(payload)
    event = {
        "task_id": "legacy-1", "from_state": None, "to_state": "proposed",
        "event_type": "submitted", "actor": "legacy-user",
        "occurred_at": "2026-12-24T00:00:00Z", "payload": payload,
    }
    event_fingerprint = _digest(event)

    with sqlite3.connect(database) as db:
        db.execute("""CREATE TABLE kee_tasks (
            task_id TEXT PRIMARY KEY, task_json TEXT NOT NULL,
            task_sha256 TEXT NOT NULL, state TEXT NOT NULL,
            version INTEGER NOT NULL, created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL)""")
        db.execute("""CREATE TABLE kee_task_events (
            event_id INTEGER PRIMARY KEY AUTOINCREMENT,
            task_id TEXT NOT NULL REFERENCES kee_tasks(task_id),
            from_state TEXT, to_state TEXT NOT NULL, event_type TEXT NOT NULL,
            actor TEXT NOT NULL, occurred_at TEXT NOT NULL,
            payload_json TEXT NOT NULL, event_sha256 TEXT NOT NULL UNIQUE)""")
        db.execute(
            "INSERT INTO kee_tasks VALUES (?, ?, ?, 'proposed', 1, ?, ?)",
            ("legacy-1", task_json, task_fingerprint, "t0", "t0"),
        )
        db.execute(
            """INSERT INTO kee_task_events
            (task_id, from_state, to_state, event_type, actor, occurred_at,
             payload_json, event_sha256)
            VALUES (?, NULL, 'proposed', 'submitted', ?, ?, ?, ?)""",
            ("legacy-1", "legacy-user", "2026-12-24T00:00:00Z",
             payload_json, event_fingerprint),
        )

    store = TaskLifecycleStore(database)
    assert store.verify_event_chain("legacy-1")["status"] == "legacy_verified"
    original = raw_legacy_row(store)
    migrated = store.migrate_legacy_task_to_v2(
        "legacy-1", actor="migration", occurred_at="t1"
    )
    assert migrated["status"] == "migrated"
    assert raw_legacy_row(store) == original
    assert store.verify_event_chain("legacy-1")["status"] == "migrated_chain_valid"


def _migrated_store(tmp_path, *, transitions=()):
    store = TaskLifecycleStore(tmp_path / "adversarial.db")
    seed_legacy(store)
    for index, (old, new) in enumerate(transitions, start=1):
        store.transition_task(
            "legacy-1", expected_state=old, new_state=new,
            actor=f"actor-{index}", occurred_at=f"t{index}", expected_version=index,
        )
    store.migrate_legacy_task_to_v2(
        "legacy-1", actor="migration", occurred_at="migration-time"
    )
    return store


@pytest.mark.parametrize("tamper", ["state", "version"])
def test_migrated_task_row_state_and_version_tampering_fails_closed(tmp_path, tamper):
    store = _migrated_store(tmp_path, transitions=(("proposed", "approved"),))
    with sqlite3.connect(store.database) as db:
        if tamper == "state":
            db.execute("UPDATE kee_tasks SET state='rejected' WHERE task_id='legacy-1'")
        else:
            db.execute("UPDATE kee_tasks SET version=version+1 WHERE task_id='legacy-1'")
    assert store.verify_event_chain("legacy-1")["status"] == "integrity_failure"


@pytest.mark.parametrize("tamper", ["payload", "digest", "missing", "duplicate"])
def test_migration_boundary_tampering_fails_closed(tmp_path, tamper):
    store = _migrated_store(tmp_path)
    with sqlite3.connect(store.database) as db:
        boundary = db.execute(
            "SELECT event_id, task_id, from_state, to_state, event_type, actor, occurred_at, "
            "payload_json, event_sha256, task_sequence, previous_event_sha256 "
            "FROM kee_task_events WHERE task_id='legacy-1' AND digest_version=2"
        ).fetchone()
        if tamper == "payload":
            db.execute(
                "UPDATE kee_task_events SET payload_json=? WHERE event_id=?",
                ('{"legacy_event_count":999}', boundary[0]),
            )
        elif tamper == "digest":
            db.execute(
                "UPDATE kee_task_events SET event_sha256=? WHERE event_id=?",
                ("f" * 64, boundary[0]),
            )
        elif tamper == "missing":
            db.execute("DELETE FROM kee_task_events WHERE event_id=?", (boundary[0],))
        else:
            # Add a second, internally valid V2 migration_boundary at a fresh
            # sequence. Its digest is correct; rejection must come from lifecycle
            # semantics (a second boundary is never a legal transition).
            duplicate = {
                "digest_version": 2,
                "task_id": boundary[1],
                "task_sequence": boundary[9] + 10,
                "previous_event_sha256": boundary[8],
                "from_state": boundary[2],
                "to_state": boundary[3],
                "event_type": boundary[4],
                "actor": boundary[5],
                "occurred_at": boundary[6],
                "payload": json.loads(boundary[7]),
            }
            duplicate_digest = task_event_v2_sha256(duplicate)
            db.execute(
                "INSERT INTO kee_task_events "
                "(task_id, from_state, to_state, event_type, actor, occurred_at, "
                "payload_json, event_sha256, digest_version, task_sequence, previous_event_sha256) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, 2, ?, ?)",
                (
                    duplicate["task_id"], duplicate["from_state"], duplicate["to_state"],
                    duplicate["event_type"], duplicate["actor"], duplicate["occurred_at"],
                    boundary[7], duplicate_digest, duplicate["task_sequence"],
                    duplicate["previous_event_sha256"],
                ),
            )
    assert store.verify_event_chain("legacy-1")["status"] == "integrity_failure"


def test_deleted_legacy_prefix_event_is_detected_after_migration(tmp_path):
    store = _migrated_store(tmp_path, transitions=(("proposed", "approved"),))
    with sqlite3.connect(store.database) as db:
        legacy_id = db.execute(
            "SELECT event_id FROM kee_task_events WHERE task_id='legacy-1' "
            "AND digest_version=1 ORDER BY event_id LIMIT 1"
        ).fetchone()[0]
        db.execute("DELETE FROM kee_task_events WHERE event_id=?", (legacy_id,))
    assert store.verify_event_chain("legacy-1")["status"] == "integrity_failure"


def test_reordered_legacy_prefix_events_are_detected_after_migration(tmp_path):
    store = _migrated_store(
        tmp_path,
        transitions=(("proposed", "approved"), ("approved", "running")),
    )
    with sqlite3.connect(store.database) as db:
        ids = [row[0] for row in db.execute(
            "SELECT event_id FROM kee_task_events WHERE task_id='legacy-1' "
            "AND digest_version=1 ORDER BY event_id"
        )]
        db.execute("UPDATE kee_task_events SET event_id=-1 WHERE event_id=?", (ids[0],))
        db.execute("UPDATE kee_task_events SET event_id=? WHERE event_id=?", (ids[0], ids[1]))
        db.execute("UPDATE kee_task_events SET event_id=? WHERE event_id=-1", (ids[1],))
    assert store.verify_event_chain("legacy-1")["status"] == "integrity_failure"


def test_mixed_v1_v2_interleaving_is_detected_after_migration(tmp_path):
    store = _migrated_store(
        tmp_path,
        transitions=(("proposed", "approved"), ("approved", "running")),
    )
    with sqlite3.connect(store.database) as db:
        legacy_ids = [row[0] for row in db.execute(
            "SELECT event_id FROM kee_task_events WHERE task_id='legacy-1' "
            "AND digest_version=1 ORDER BY event_id"
        )]
        # Flip only the middle legacy event to V2, leaving a V1 event after it.
        # A distinct sequence avoids the partial unique index masking the verifier.
        db.execute(
            "UPDATE kee_task_events SET digest_version=2, task_sequence=99 "
            "WHERE event_id=?",
            (legacy_ids[1],),
        )
    assert store.verify_event_chain("legacy-1")["status"] == "integrity_failure"
