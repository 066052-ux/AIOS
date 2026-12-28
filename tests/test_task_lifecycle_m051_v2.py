import sqlite3

from kee.task_lifecycle import TaskLifecycleStore


def sample_task(task_id="v2-task"):
    return {
        "task_id": task_id,
        "action": "research",
        "status": "proposed",
        "execution": "not_executed",
        "reason": "M051 v2 integration test",
    }


def test_new_task_uses_v2_genesis_and_contiguous_linked_events(tmp_path):
    path = tmp_path / "v2.db"
    store = TaskLifecycleStore(path)
    created = store.submit_task(
        sample_task(), actor="user", occurred_at="2026-12-25T10:00:00Z"
    )
    assert created["status"] == "created"
    assert store.verify_event_chain("v2-task") == {
        "status": "chain_valid",
        "event_count": 1,
        "task_sha256": created["task_sha256"],
        "digest_version": 2,
    }

    approved = store.transition_task(
        "v2-task", expected_state="proposed", new_state="approved",
        actor="reviewer", occurred_at="2026-12-25T10:01:00Z",
        expected_version=1,
    )
    assert approved["version"] == 2
    result = store.verify_event_chain("v2-task")
    assert result["status"] == "chain_valid"
    assert result["event_count"] == 2

    with sqlite3.connect(path) as db:
        events = db.execute(
            "SELECT digest_version, task_sequence, previous_event_sha256 "
            "FROM kee_task_events WHERE task_id=? ORDER BY task_sequence",
            ("v2-task",),
        ).fetchall()
    assert [row[0] for row in events] == [2, 2]
    assert [row[1] for row in events] == [1, 2]
    assert events[1][2] != events[0][2]


def test_v2_verifier_rejects_task_payload_tampering(tmp_path):
    path = tmp_path / "task-tamper.db"
    store = TaskLifecycleStore(path)
    store.submit_task(sample_task(), actor="user", occurred_at="t0")
    with sqlite3.connect(path) as db:
        db.execute(
            "UPDATE kee_tasks SET task_json=? WHERE task_id=?",
            ('{"action":"changed","execution":"not_executed","reason":"x","status":"proposed","task_id":"v2-task"}',
             "v2-task"),
        )
    result = store.verify_event_chain("v2-task")
    assert result["status"] == "integrity_failure"
    assert result["reason"] == "task_fingerprint_mismatch"


def test_v2_verifier_rejects_previous_digest_tampering(tmp_path):
    path = tmp_path / "event-tamper.db"
    store = TaskLifecycleStore(path)
    store.submit_task(sample_task(), actor="user", occurred_at="t0")
    with sqlite3.connect(path) as db:
        db.execute(
            "UPDATE kee_task_events SET previous_event_sha256=? WHERE task_id=?",
            ("f" * 64, "v2-task"),
        )
    result = store.verify_event_chain("v2-task")
    assert result["status"] == "integrity_failure"
    assert result["reason"] == "previous_digest_mismatch"


def test_v2_verifier_rejects_sequence_gap(tmp_path):
    path = tmp_path / "sequence.db"
    store = TaskLifecycleStore(path)
    store.submit_task(sample_task(), actor="user", occurred_at="t0")
    store.transition_task(
        "v2-task", expected_state="proposed", new_state="approved",
        actor="reviewer", occurred_at="t1",
    )
    with sqlite3.connect(path) as db:
        db.execute(
            "UPDATE kee_task_events SET task_sequence=3 "
            "WHERE task_id=? AND digest_version=2 AND task_sequence=2",
            ("v2-task",),
        )
    result = store.verify_event_chain("v2-task")
    assert result["status"] == "integrity_failure"
    assert result["reason"] == "task_sequence_gap_or_duplicate"
