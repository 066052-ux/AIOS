"""Durable SQLite persistence for Agent Harness execution checkpoints (H008).

Only explicit JSON-compatible checkpoint outputs are persisted. This module
never uses pickle or imports executable objects from stored data.
"""
from __future__ import annotations

from dataclasses import asdict
from datetime import datetime, timezone
import hashlib
import json
import sqlite3
from math import isfinite
from pathlib import Path
from threading import RLock
from typing import Any

from .contracts import Plan, PlanStep, RiskTier, SideEffectClass
from .kernel import (
    ArtifactUsage, CheckpointConflict, ExecutionBudget, ExecutionCheckpoint,
    ExecutionUsage, CheckpointStore,
)
from .state import RunRecord, RunState, StepRecord, StepState


class PersistenceError(RuntimeError):
    """Raised when a persisted checkpoint cannot be safely read or written."""


class UnsupportedCheckpointPayload(PersistenceError):
    """Raised when checkpoint output contains values outside the JSON data model."""


def _dt(value: datetime) -> str:
    if value.tzinfo is None or value.utcoffset() is None:
        raise PersistenceError("checkpoint timestamps must be timezone-aware")
    return value.isoformat()


def _parse_dt(value: str) -> datetime:
    result = datetime.fromisoformat(value)
    if result.tzinfo is None or result.utcoffset() is None:
        raise PersistenceError("stored timestamp is not timezone-aware")
    return result


def _json(value: Any) -> str:
    try:
        return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)
    except (TypeError, ValueError) as exc:
        raise UnsupportedCheckpointPayload(
            "checkpoint outputs and schemas must contain JSON-compatible values"
        ) from exc


def _checkpoint_to_dict(c: ExecutionCheckpoint) -> dict[str, Any]:
    return {
        "run": {
            "run_id": c.run.run_id, "task_id": c.run.task_id,
            "state": c.run.state.value, "version": c.run.version,
            "updated_at": _dt(c.run.updated_at), "actor": c.run.actor, "reason": c.run.reason,
        },
        "plan": {
            "plan_id": c.plan.plan_id, "task_id": c.plan.task_id, "version": c.plan.version,
            "risk_tier": c.plan.risk_tier.value, "planner_version": c.plan.planner_version,
            "required_capabilities": [list(x) for x in c.plan.required_capabilities],
            "acceptance_criteria": list(c.plan.acceptance_criteria),
            "steps": [{
                "step_id": s.step_id, "kind": s.kind, "input_refs": list(s.input_refs),
                "dependencies": list(s.dependencies), "expected_output_schema": dict(s.expected_output_schema),
                "required_capability": list(s.required_capability) if s.required_capability else None,
                "timeout_seconds": s.timeout_seconds, "side_effect_class": s.side_effect_class.value,
                "retry_policy_ref": s.retry_policy_ref,
            } for s in c.plan.steps],
        },
        "steps": [{
            "step_id": s.step_id, "run_id": s.run_id, "state": s.state.value,
            "version": s.version, "updated_at": _dt(s.updated_at), "actor": s.actor, "reason": s.reason,
        } for s in c.steps],
        "outputs": dict(c.outputs),
        "attempts": dict(c.attempts),
        "usage": asdict(c.usage),
        "checkpoint_version": c.checkpoint_version,
        "pause_reason": c.pause_reason,
        "budget": asdict(c.budget),
    }


def _checkpoint_from_dict(data: dict[str, Any]) -> ExecutionCheckpoint:
    try:
        run_data = data["run"]
        run = RunRecord(
            run_id=run_data["run_id"], task_id=run_data["task_id"],
            state=RunState(run_data["state"]), version=run_data["version"],
            updated_at=_parse_dt(run_data["updated_at"]), actor=run_data["actor"], reason=run_data["reason"],
        )
        plan_data = data["plan"]
        plan_steps = tuple(PlanStep(
            step_id=s["step_id"], kind=s["kind"], input_refs=tuple(s["input_refs"]),
            dependencies=tuple(s["dependencies"]), expected_output_schema=s["expected_output_schema"],
            required_capability=tuple(s["required_capability"]) if s["required_capability"] else None,
            timeout_seconds=s["timeout_seconds"], side_effect_class=SideEffectClass(s["side_effect_class"]),
            retry_policy_ref=s["retry_policy_ref"],
        ) for s in plan_data["steps"])
        plan = Plan(
            plan_id=plan_data["plan_id"], task_id=plan_data["task_id"], version=plan_data["version"],
            steps=plan_steps, risk_tier=RiskTier(plan_data["risk_tier"]),
            required_capabilities=tuple(tuple(x) for x in plan_data["required_capabilities"]),
            acceptance_criteria=tuple(plan_data["acceptance_criteria"]),
            planner_version=plan_data["planner_version"],
        )
        steps = tuple(StepRecord(
            step_id=s["step_id"], run_id=s["run_id"], state=StepState(s["state"]),
            version=s["version"], updated_at=_parse_dt(s["updated_at"]), actor=s["actor"], reason=s["reason"],
        ) for s in data["steps"])
        usage = ExecutionUsage(**data["usage"])
        budget = ExecutionBudget(**data["budget"])
        return ExecutionCheckpoint(
            run=run, plan=plan, steps=steps, outputs=data["outputs"], attempts=data["attempts"],
            usage=usage, checkpoint_version=data["checkpoint_version"],
            pause_reason=data["pause_reason"], budget=budget,
        )
    except (KeyError, TypeError, ValueError) as exc:
        raise PersistenceError("stored checkpoint payload is invalid or incompatible") from exc


class SQLiteCheckpointStore:
    """File-backed checkpoint store with transactional compare-and-set.

    A successful save and its append-only event are committed atomically.
    The default database uses WAL and FULL synchronous durability. Use one
    store instance per process; SQLite serializes writers across processes.
    """

    SCHEMA_VERSION = 1

    def __init__(self, database: str, *, timeout_seconds: float = 10.0) -> None:
        if not isinstance(database, str) or not database.strip():
            raise ValueError("database must be a non-empty path")
        if isinstance(timeout_seconds, bool) or not isinstance(timeout_seconds, (int, float)) or not isfinite(timeout_seconds) or timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be finite and positive")
        self.database = database
        if database != ":memory:":
            Path(database).parent.mkdir(parents=True, exist_ok=True)
        self._lock = RLock()
        try:
            self._connection = sqlite3.connect(
                database, timeout=float(timeout_seconds), isolation_level=None, check_same_thread=False
            )
            self._connection.row_factory = sqlite3.Row
            self._connection.execute("PRAGMA foreign_keys = ON")
            self._connection.execute("PRAGMA busy_timeout = %d" % int(timeout_seconds * 1000))
            if database != ":memory:":
                self._connection.execute("PRAGMA journal_mode = WAL")
                self._connection.execute("PRAGMA synchronous = FULL")
            self._initialize()
        except sqlite3.Error as exc:
            connection = getattr(self, "_connection", None)
            if connection is not None:
                connection.close()
            raise PersistenceError("unable to initialize SQLite checkpoint store") from exc
        except PersistenceError:
            connection = getattr(self, "_connection", None)
            if connection is not None:
                connection.close()
            raise

    def _initialize(self) -> None:
        version = self._connection.execute("PRAGMA user_version").fetchone()[0]
        if version > self.SCHEMA_VERSION:
            raise PersistenceError("database schema is newer than this runtime")
        self._connection.executescript("""
            CREATE TABLE IF NOT EXISTS harness_checkpoints (
                run_id TEXT PRIMARY KEY,
                checkpoint_version INTEGER NOT NULL CHECK(checkpoint_version > 0),
                payload_json TEXT NOT NULL,
                payload_sha256 TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS harness_checkpoint_events (
                event_id INTEGER PRIMARY KEY AUTOINCREMENT,
                run_id TEXT NOT NULL,
                checkpoint_version INTEGER NOT NULL,
                event_type TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                created_at TEXT NOT NULL,
                UNIQUE(run_id, checkpoint_version),
                FOREIGN KEY(run_id) REFERENCES harness_checkpoints(run_id) ON DELETE RESTRICT
            );
            CREATE INDEX IF NOT EXISTS idx_harness_events_run
                ON harness_checkpoint_events(run_id, event_id);
            CREATE TRIGGER IF NOT EXISTS harness_checkpoint_events_no_update
                BEFORE UPDATE ON harness_checkpoint_events
                BEGIN SELECT RAISE(ABORT, 'checkpoint audit events are append-only'); END;
            CREATE TRIGGER IF NOT EXISTS harness_checkpoint_events_no_delete
                BEFORE DELETE ON harness_checkpoint_events
                BEGIN SELECT RAISE(ABORT, 'checkpoint audit events are append-only'); END;
        """)
        self._connection.execute(f"PRAGMA user_version = {self.SCHEMA_VERSION}")

    def load(self, run_id: str) -> ExecutionCheckpoint | None:
        if not isinstance(run_id, str) or not run_id.strip():
            raise ValueError("run_id must be a non-empty string")
        with self._lock:
            row = self._connection.execute(
                "SELECT checkpoint_version, payload_json, payload_sha256 FROM harness_checkpoints WHERE run_id = ?",
                (run_id,),
            ).fetchone()
        if row is None:
            return None
        raw = row["payload_json"]
        digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()
        if digest != row["payload_sha256"]:
            raise PersistenceError("checkpoint payload integrity check failed")
        try:
            checkpoint = _checkpoint_from_dict(json.loads(raw))
        except json.JSONDecodeError as exc:
            raise PersistenceError("stored checkpoint JSON is malformed") from exc
        if checkpoint.run.run_id != run_id:
            raise PersistenceError("stored checkpoint run_id does not match its key")
        if checkpoint.checkpoint_version != row["checkpoint_version"]:
            raise PersistenceError("stored checkpoint version does not match its database index")
        return checkpoint

    def save(self, checkpoint: ExecutionCheckpoint, *, expected_version: int | None) -> None:
        if not isinstance(checkpoint, ExecutionCheckpoint):
            raise ValueError("checkpoint must be an ExecutionCheckpoint")
        if expected_version is not None and (
            isinstance(expected_version, bool) or not isinstance(expected_version, int) or expected_version < 0
        ):
            raise ValueError("expected_version must be None or a non-negative integer")
        raw = _json(_checkpoint_to_dict(checkpoint))
        digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()
        now = datetime.now(timezone.utc).isoformat()
        event_payload = _json({
            "run_state": checkpoint.run.state.value,
            "run_version": checkpoint.run.version,
            "plan_id": checkpoint.plan.plan_id,
            "actor": checkpoint.run.actor,
            "reason": checkpoint.run.reason,
            "payload_sha256": digest,
        })
        with self._lock:
            try:
                self._connection.execute("BEGIN IMMEDIATE")
                row = self._connection.execute(
                    "SELECT checkpoint_version FROM harness_checkpoints WHERE run_id = ?",
                    (checkpoint.run.run_id,),
                ).fetchone()
                actual = row["checkpoint_version"] if row else None
                if actual != expected_version:
                    raise CheckpointConflict(
                        f"checkpoint version conflict: expected {expected_version}, current {actual}"
                    )
                wanted = 1 if actual is None else actual + 1
                if checkpoint.checkpoint_version != wanted:
                    raise CheckpointConflict(
                        f"checkpoint version must advance to {wanted}, got {checkpoint.checkpoint_version}"
                    )
                self._connection.execute("""
                    INSERT INTO harness_checkpoints(run_id, checkpoint_version, payload_json, payload_sha256, updated_at)
                    VALUES (?, ?, ?, ?, ?)
                    ON CONFLICT(run_id) DO UPDATE SET
                        checkpoint_version=excluded.checkpoint_version,
                        payload_json=excluded.payload_json,
                        payload_sha256=excluded.payload_sha256,
                        updated_at=excluded.updated_at
                """, (checkpoint.run.run_id, checkpoint.checkpoint_version, raw, digest, now))
                self._connection.execute("""
                    INSERT INTO harness_checkpoint_events(run_id, checkpoint_version, event_type, payload_json, created_at)
                    VALUES (?, ?, 'checkpoint.saved', ?, ?)
                """, (checkpoint.run.run_id, checkpoint.checkpoint_version, event_payload, now))
                self._connection.execute("COMMIT")
            except CheckpointConflict:
                self._connection.execute("ROLLBACK")
                raise
            except sqlite3.Error as exc:
                self._connection.execute("ROLLBACK")
                raise PersistenceError("transactional checkpoint save failed") from exc

    def list_events(self, run_id: str, *, after_event_id: int = 0, limit: int = 100) -> tuple[dict[str, Any], ...]:
        if not isinstance(run_id, str) or not run_id.strip():
            raise ValueError("run_id must be a non-empty string")
        if isinstance(after_event_id, bool) or not isinstance(after_event_id, int) or after_event_id < 0:
            raise ValueError("after_event_id must be a non-negative integer")
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 1000:
            raise ValueError("limit must be between 1 and 1000")
        with self._lock:
            rows = self._connection.execute("""
                SELECT event_id, run_id, checkpoint_version, event_type, payload_json, created_at
                FROM harness_checkpoint_events
                WHERE run_id = ? AND event_id > ? ORDER BY event_id LIMIT ?
            """, (run_id, after_event_id, limit)).fetchall()
        try:
            return tuple({
                "event_id": row["event_id"], "run_id": row["run_id"],
                "checkpoint_version": row["checkpoint_version"], "event_type": row["event_type"],
                "payload": json.loads(row["payload_json"]), "created_at": row["created_at"],
            } for row in rows)
        except json.JSONDecodeError as exc:
            raise PersistenceError("stored checkpoint event JSON is malformed") from exc

    def close(self) -> None:
        with self._lock:
            self._connection.close()

    def __enter__(self) -> "SQLiteCheckpointStore":
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.close()
