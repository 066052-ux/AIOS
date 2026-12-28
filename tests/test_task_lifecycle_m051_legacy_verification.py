import hashlib
import json
import sqlite3

from kee.task_lifecycle import TaskLifecycleStore


def canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)


def digest(value):
    return hashlib.sha256(canonical(value).encode("utf-8")).hexdigest()


def make_legacy_store(path):
    task = {
        "task_id": "legacy-v1",
        "action": "research",
        "status": "proposed",
        "execution": "not_executed",
    }
    task_json = canonical(task)
    task_sha = digest(task)
    payload = {"task_sha256": task_sha}
    event = {
        "task_id": "legacy-v1",
        "from_state": None,
        "to_state": "proposed",
        "event_type": "submitted",
        "actor": "user",
        "occurred_at": "2026-12-25T00:00:00Z",
        "payload": payload,
    }
    with sqlite3.connect(path) as db:
        db.executescript("""
            CREATE TABLE kee_tasks (
                task_id TEXT PRIMARY KEY, task_json TEXT NOT NULL,
                task_sha256 TEXT NOT NULL, state TEXT NOT NULL,
                version INTEGER NOT NULL, created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            CREATE TABLE kee_task_events (
                event_id INTEGER PRIMARY KEY AUTOINCREMENT,
                task_id TEXT NOT NULL REFERENCES kee_tasks(task_id),
                from_state TEXT, to_state TEXT NOT NULL, event_type TEXT NOT NULL,
                actor TEXT NOT NULL, occurred_at TEXT NOT NULL,
                payload_json TEXT NOT NULL, event_sha256 TEXT NOT NULL UNIQUE
            );
        """)
        db.execute(
            "INSERT INTO kee_tasks VALUES (?, ?, ?, ?, ?, ?, ?)",
            ("legacy-v1", task_json, task_sha, "proposed", 1, "t0", "t0"),
        )
        db.execute(
            """INSERT INTO kee_task_events
               (task_id, from_state, to_state, event_type, actor, occurred_at,
                payload_json, event_sha256)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            ("legacy-v1", None, "proposed", "submitted", "user",
             "2026-12-25T00:00:00Z", canonical(payload), digest(event)),
        )
    return task, task_sha


def test_legacy_v1_verifier_returns_explicit_legacy_verified(tmp_path):
    path = tmp_path / "legacy-valid.db"
    make_legacy_store(path)
    store = TaskLifecycleStore(path)
    result = store.verify_event_chain("legacy-v1")
    assert result["status"] == "legacy_verified"
    assert result["digest_version"] == 1
    assert result["event_count"] == 1


def test_legacy_v1_verifier_rejects_task_payload_tampering(tmp_path):
    path = tmp_path / "legacy-task-tamper.db"
    make_legacy_store(path)
    store = TaskLifecycleStore(path)
    with sqlite3.connect(path) as db:
        db.execute(
            "UPDATE kee_tasks SET task_json=? WHERE task_id=?",
            ('{"action":"changed","execution":"not_executed","status":"proposed","task_id":"legacy-v1"}',
             "legacy-v1"),
        )
    result = store.verify_event_chain("legacy-v1")
    assert result == {
        "status": "integrity_failure",
        "reason": "legacy_task_fingerprint_mismatch",
    }


def test_legacy_v1_verifier_rejects_submission_fingerprint_mismatch(tmp_path):
    path = tmp_path / "legacy-submit-tamper.db"
    make_legacy_store(path)
    store = TaskLifecycleStore(path)
    with sqlite3.connect(path) as db:
        db.execute(
            "UPDATE kee_task_events SET payload_json=? WHERE task_id=?",
            ('{"task_sha256":"bad"}', "legacy-v1"),
        )
    result = store.verify_event_chain("legacy-v1")
    assert result["status"] == "integrity_failure"
    assert result["reason"] == "event_fingerprint_mismatch"
