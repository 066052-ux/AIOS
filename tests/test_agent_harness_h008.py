from concurrent.futures import ThreadPoolExecutor
import multiprocessing
from dataclasses import replace
from datetime import datetime, timezone
import sqlite3

import pytest

from aios_harness.contracts import Plan, PlanStep, RiskTier
from aios_harness.kernel import (
    CheckpointConflict, ExecutionBudget, ExecutionCheckpoint, ExecutionUsage,
    LocalExecutionKernel, StepExecutionResult,
)
from aios_harness.persistence import (
    PersistenceError, SQLiteCheckpointStore, UnsupportedCheckpointPayload,
    _checkpoint_from_dict, _checkpoint_to_dict,
)
from aios_harness.state import RunState, StepState


def make_result(store, run_id="durable"):
    plan = Plan(
        "plan-1", "task-1", 1,
        (PlanStep("first", "local", expected_output_schema={"type": "object"}),),
        RiskTier.LOW,
    )
    return LocalExecutionKernel(store).execute(
        plan, run_id=run_id,
        runner=lambda step, outputs: StepExecutionResult(output={"ok": True, "count": 2}),
        budget=ExecutionBudget(),
    )


def test_sqlite_checkpoint_round_trip_survives_store_reopen(tmp_path):
    db = str(tmp_path / "harness.sqlite3")
    store = SQLiteCheckpointStore(db)
    result = make_result(store)
    expected = result.checkpoint
    store.close()

    reopened = SQLiteCheckpointStore(db)
    actual = reopened.load("durable")
    assert actual == expected
    assert actual.run.state is RunState.SUCCEEDED
    assert actual.steps[0].state is StepState.SUCCEEDED
    assert actual.outputs["first"] == {"ok": True, "count": 2}
    reopened.close()


def test_save_uses_compare_and_set_and_rejects_stale_versions(tmp_path):
    store = SQLiteCheckpointStore(str(tmp_path / "cas.sqlite3"))
    result = make_result(store)
    stale = replace(
        result.checkpoint,
        checkpoint_version=result.checkpoint.checkpoint_version + 1,
    )
    with pytest.raises(CheckpointConflict):
        store.save(stale, expected_version=0)
    assert store.load("durable") == result.checkpoint
    store.close()


def test_save_and_append_only_event_are_atomic_and_queryable(tmp_path):
    store = SQLiteCheckpointStore(str(tmp_path / "events.sqlite3"))
    result = make_result(store)
    events = store.list_events("durable")
    assert len(events) == result.checkpoint.checkpoint_version
    assert events[-1]["event_type"] == "checkpoint.saved"
    assert events[-1]["payload"]["run_state"] == "SUCCEEDED"
    assert store.list_events("durable", after_event_id=events[-1]["event_id"]) == ()
    store.close()


def test_rejects_non_json_checkpoint_output_without_partial_write(tmp_path):
    store = SQLiteCheckpointStore(str(tmp_path / "strict.sqlite3"))
    plan = Plan("plan-1", "task-1", 1, (PlanStep("first", "local"),), RiskTier.LOW)
    kernel = LocalExecutionKernel(store)
    result = kernel.execute(
        plan, run_id="not-json",
        runner=lambda step, outputs: StepExecutionResult(output={"safe": True}),
    )
    invalid = replace(
        result.checkpoint,
        outputs={"first": object()},
        checkpoint_version=result.checkpoint.checkpoint_version + 1,
    )
    with pytest.raises(UnsupportedCheckpointPayload):
        store.save(invalid, expected_version=result.checkpoint.checkpoint_version)
    assert store.load("not-json") == result.checkpoint
    store.close()


def test_integrity_check_detects_modified_persisted_payload(tmp_path):
    db = str(tmp_path / "integrity.sqlite3")
    store = SQLiteCheckpointStore(db)
    make_result(store)
    store._connection.execute(
        "UPDATE harness_checkpoints SET payload_json = '{}' WHERE run_id = 'durable'"
    )
    with pytest.raises(PersistenceError, match="integrity"):
        store.load("durable")
    store.close()


def test_rejects_unsupported_schema_version(tmp_path):
    db = str(tmp_path / "future.sqlite3")
    import sqlite3
    connection = sqlite3.connect(db)
    connection.execute("PRAGMA user_version = 99")
    connection.close()
    with pytest.raises(PersistenceError, match="newer"):
        SQLiteCheckpointStore(db)


def test_invalid_event_pagination_is_rejected(tmp_path):
    store = SQLiteCheckpointStore(str(tmp_path / "pagination.sqlite3"))
    with pytest.raises(ValueError):
        store.list_events("missing", limit=1001)
    with pytest.raises(ValueError):
        store.list_events("missing", after_event_id=-1)
    store.close()


def test_checkpoint_event_table_rejects_update_and_delete(tmp_path):
    db = str(tmp_path / "append-only.sqlite3")
    store = SQLiteCheckpointStore(db)
    make_result(store)
    with pytest.raises(sqlite3.IntegrityError, match="append-only"):
        store._connection.execute(
            "UPDATE harness_checkpoint_events SET event_type = 'tampered' WHERE run_id = 'durable'"
        )
    store._connection.rollback()
    with pytest.raises(sqlite3.IntegrityError, match="append-only"):
        store._connection.execute(
            "DELETE FROM harness_checkpoint_events WHERE run_id = 'durable'"
        )
    store._connection.rollback()
    assert len(store.list_events("durable")) == store.load("durable").checkpoint_version
    store.close()


def test_checkpoint_version_index_must_match_payload_version(tmp_path):
    store = SQLiteCheckpointStore(str(tmp_path / "version-index.sqlite3"))
    make_result(store)
    store._connection.execute(
        "UPDATE harness_checkpoints SET checkpoint_version = checkpoint_version + 1 WHERE run_id = 'durable'"
    )
    with pytest.raises(PersistenceError, match="version"):
        store.load("durable")
    store.close()


def test_concurrent_checkpoint_writers_use_database_compare_and_set(tmp_path):
    db = str(tmp_path / "concurrent.sqlite3")
    store_a = SQLiteCheckpointStore(db)
    store_b = SQLiteCheckpointStore(db)
    result = make_result(store_a)
    next_checkpoint = replace(
        result.checkpoint,
        checkpoint_version=result.checkpoint.checkpoint_version + 1,
    )

    def save(store):
        try:
            store.save(next_checkpoint, expected_version=result.checkpoint.checkpoint_version)
            return "saved"
        except CheckpointConflict:
            return "conflict"

    with ThreadPoolExecutor(max_workers=2) as pool:
        outcomes = list(pool.map(save, (store_a, store_b)))
    assert sorted(outcomes) == ["conflict", "saved"]
    assert store_a.load("durable").checkpoint_version == next_checkpoint.checkpoint_version
    assert len(store_a.list_events("durable")) == next_checkpoint.checkpoint_version
    store_a.close()
    store_b.close()



def _save_checkpoint_in_process(db, checkpoint_data, expected_version, start, results):
    store = SQLiteCheckpointStore(db)
    try:
        if not start.wait(timeout=15):
            raise TimeoutError("checkpoint CAS race start barrier timed out")
        checkpoint = _checkpoint_from_dict(checkpoint_data)
        try:
            store.save(checkpoint, expected_version=expected_version)
            results.put("saved")
        except CheckpointConflict:
            results.put("conflict")
    finally:
        store.close()



def test_checkpoint_cas_serializes_independent_process_writers(tmp_path):
    db = str(tmp_path / "cross-process-cas.sqlite3")
    store = SQLiteCheckpointStore(db)
    result = make_result(store)
    next_checkpoint = replace(
        result.checkpoint,
        checkpoint_version=result.checkpoint.checkpoint_version + 1,
    )
    store.close()

    context = multiprocessing.get_context("spawn")
    start = context.Event()
    results = context.Queue()
    workers = [
        context.Process(
            target=_save_checkpoint_in_process,
            args=(db, _checkpoint_to_dict(next_checkpoint), result.checkpoint.checkpoint_version, start, results),
        )
        for _ in range(2)
    ]
    try:
        for worker in workers:
            worker.start()
        start.set()
        outcomes = [results.get(timeout=30) for _ in workers]
        for worker in workers:
            worker.join(timeout=15)
            if worker.is_alive():
                worker.terminate()
                worker.join(timeout=5)
                pytest.fail("checkpoint CAS worker did not exit")
            assert worker.exitcode == 0

        assert sorted(outcomes) == ["conflict", "saved"]
        reopened = SQLiteCheckpointStore(db)
        try:
            persisted = reopened.load("durable")
            assert persisted == next_checkpoint
            events = reopened.list_events("durable")
            assert [event["checkpoint_version"] for event in events] == list(
                range(1, next_checkpoint.checkpoint_version + 1)
            )
            assert len(events) == next_checkpoint.checkpoint_version
        finally:
            reopened.close()
    finally:
        for worker in workers:
            if worker.is_alive():
                worker.terminate()
                worker.join(timeout=5)



def test_timeout_must_be_finite(tmp_path):
    with pytest.raises(ValueError, match="finite"):
        SQLiteCheckpointStore(str(tmp_path / "nan.sqlite3"), timeout_seconds=float("nan"))
    with pytest.raises(ValueError, match="finite"):
        SQLiteCheckpointStore(str(tmp_path / "inf.sqlite3"), timeout_seconds=float("inf"))
