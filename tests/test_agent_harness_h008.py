from dataclasses import replace
from datetime import datetime, timezone

import pytest

from aios_harness.contracts import Plan, PlanStep, RiskTier
from aios_harness.kernel import (
    CheckpointConflict, ExecutionBudget, ExecutionCheckpoint, ExecutionUsage,
    LocalExecutionKernel, StepExecutionResult,
)
from aios_harness.persistence import (
    PersistenceError, SQLiteCheckpointStore, UnsupportedCheckpointPayload,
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
