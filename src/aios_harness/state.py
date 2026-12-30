"""Pure, deterministic run and step state transition functions."""

from __future__ import annotations

from dataclasses import dataclass, replace
from datetime import datetime, timezone
from enum import Enum


class StateTransitionError(ValueError):
    """Raised when a requested state transition is not permitted."""


class StateVersionConflict(StateTransitionError):
    """Raised when the caller attempts to update a stale state version."""


class RunState(str, Enum):
    CREATED = "CREATED"
    CLASSIFYING = "CLASSIFYING"
    PLANNING = "PLANNING"
    AWAITING_APPROVAL = "AWAITING_APPROVAL"
    READY = "READY"
    RUNNING = "RUNNING"
    PAUSED = "PAUSED"
    CANCELLING = "CANCELLING"
    SUCCEEDED = "SUCCEEDED"
    FAILED = "FAILED"
    CANCELLED = "CANCELLED"
    EXPIRED = "EXPIRED"


class StepState(str, Enum):
    PENDING = "PENDING"
    READY = "READY"
    RUNNING = "RUNNING"
    RETRY_WAIT = "RETRY_WAIT"
    AWAITING_APPROVAL = "AWAITING_APPROVAL"
    SUCCEEDED = "SUCCEEDED"
    FAILED = "FAILED"
    SKIPPED = "SKIPPED"
    CANCELLED = "CANCELLED"
    UNKNOWN = "UNKNOWN"


RUN_TRANSITIONS = {
    RunState.CREATED: {RunState.CLASSIFYING},
    RunState.CLASSIFYING: {RunState.PLANNING, RunState.FAILED},
    RunState.PLANNING: {RunState.AWAITING_APPROVAL, RunState.READY, RunState.FAILED},
    RunState.AWAITING_APPROVAL: {RunState.READY, RunState.PAUSED, RunState.CANCELLED, RunState.EXPIRED},
    RunState.READY: {RunState.RUNNING, RunState.CANCELLED, RunState.EXPIRED},
    RunState.RUNNING: {RunState.PAUSED, RunState.CANCELLING, RunState.SUCCEEDED, RunState.FAILED},
    RunState.PAUSED: {RunState.READY, RunState.CANCELLED, RunState.EXPIRED},
    RunState.CANCELLING: {RunState.CANCELLED, RunState.FAILED},
    RunState.SUCCEEDED: set(),
    RunState.FAILED: set(),
    RunState.CANCELLED: set(),
    RunState.EXPIRED: set(),
}

STEP_TRANSITIONS = {
    StepState.PENDING: {StepState.READY, StepState.SKIPPED, StepState.CANCELLED},
    StepState.READY: {StepState.RUNNING, StepState.CANCELLED},
    StepState.RUNNING: {
        StepState.RETRY_WAIT, StepState.AWAITING_APPROVAL, StepState.SUCCEEDED,
        StepState.FAILED, StepState.CANCELLED, StepState.UNKNOWN,
    },
    StepState.RETRY_WAIT: {StepState.READY, StepState.FAILED, StepState.CANCELLED},
    StepState.AWAITING_APPROVAL: {StepState.READY, StepState.CANCELLED, StepState.FAILED},
    StepState.SUCCEEDED: set(),
    StepState.FAILED: set(),
    StepState.SKIPPED: set(),
    StepState.CANCELLED: set(),
    StepState.UNKNOWN: set(),
}


def _validate_transition_args(actor: str, reason: str, expected_version: int, at: datetime | None) -> datetime:
    if not isinstance(actor, str) or not actor.strip():
        raise StateTransitionError("actor must be a non-empty string")
    if not isinstance(reason, str) or not reason.strip():
        raise StateTransitionError("reason must be a non-empty string")
    if isinstance(expected_version, bool) or not isinstance(expected_version, int) or expected_version < 0:
        raise StateTransitionError("expected_version must be a non-negative integer")
    moment = at or datetime.now(timezone.utc)
    if not isinstance(moment, datetime) or moment.tzinfo is None or moment.utcoffset() is None:
        raise StateTransitionError("transition timestamp must be timezone-aware")
    return moment


@dataclass(frozen=True)
class RunRecord:
    run_id: str
    task_id: str
    state: RunState = RunState.CREATED
    version: int = 0
    updated_at: datetime = datetime.min.replace(tzinfo=timezone.utc)
    actor: str = "system"
    reason: str = "created"

    def __post_init__(self) -> None:
        if not isinstance(self.run_id, str) or not self.run_id.strip():
            raise StateTransitionError("run_id must be a non-empty string")
        if not isinstance(self.task_id, str) or not self.task_id.strip():
            raise StateTransitionError("task_id must be a non-empty string")
        if not isinstance(self.state, RunState):
            raise StateTransitionError("state must be a RunState")
        if isinstance(self.version, bool) or not isinstance(self.version, int) or self.version < 0:
            raise StateTransitionError("version must be a non-negative integer")
        _validate_transition_args(self.actor, self.reason, self.version, self.updated_at)


@dataclass(frozen=True)
class StepRecord:
    step_id: str
    run_id: str
    state: StepState = StepState.PENDING
    version: int = 0
    updated_at: datetime = datetime.min.replace(tzinfo=timezone.utc)
    actor: str = "system"
    reason: str = "created"

    def __post_init__(self) -> None:
        if not isinstance(self.step_id, str) or not self.step_id.strip():
            raise StateTransitionError("step_id must be a non-empty string")
        if not isinstance(self.run_id, str) or not self.run_id.strip():
            raise StateTransitionError("run_id must be a non-empty string")
        if not isinstance(self.state, StepState):
            raise StateTransitionError("state must be a StepState")
        if isinstance(self.version, bool) or not isinstance(self.version, int) or self.version < 0:
            raise StateTransitionError("version must be a non-negative integer")
        _validate_transition_args(self.actor, self.reason, self.version, self.updated_at)


def transition_run(
    record: RunRecord, target: RunState, *, actor: str, reason: str,
    expected_version: int, at: datetime | None = None,
) -> RunRecord:
    moment = _validate_transition_args(actor, reason, expected_version, at)
    if not isinstance(record, RunRecord) or not isinstance(target, RunState):
        raise StateTransitionError("record and target must be valid run state objects")
    if record.version != expected_version:
        raise StateVersionConflict(
            f"run version conflict: expected {expected_version}, current {record.version}"
        )
    if target not in RUN_TRANSITIONS[record.state]:
        raise StateTransitionError(f"invalid run transition: {record.state.value} -> {target.value}")
    return replace(record, state=target, version=record.version + 1, updated_at=moment, actor=actor, reason=reason)


def transition_step(
    record: StepRecord, target: StepState, *, actor: str, reason: str,
    expected_version: int, at: datetime | None = None,
) -> StepRecord:
    moment = _validate_transition_args(actor, reason, expected_version, at)
    if not isinstance(record, StepRecord) or not isinstance(target, StepState):
        raise StateTransitionError("record and target must be valid step state objects")
    if record.version != expected_version:
        raise StateVersionConflict(
            f"step version conflict: expected {expected_version}, current {record.version}"
        )
    if target not in STEP_TRANSITIONS[record.state]:
        raise StateTransitionError(f"invalid step transition: {record.state.value} -> {target.value}")
    return replace(record, state=target, version=record.version + 1, updated_at=moment, actor=actor, reason=reason)
