"""Deterministic, sequential, local-only Agent Harness execution kernel (H002).

This module does not invoke models, tools, or external side effects. A step
runner is a trusted in-process callback and must remain local and side-effect
free until the H003 gateway exists.
"""
from __future__ import annotations

from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from math import isfinite
from threading import RLock
from time import monotonic
from types import MappingProxyType
from typing import Any, Callable, Mapping, Protocol

from .contracts import Plan, PlanStep, SideEffectClass
from .state import (
    RunRecord, RunState, StateTransitionError, StepRecord, StepState,
    transition_run, transition_step,
)


class KernelError(RuntimeError):
    """Base class for local execution kernel errors."""


class BudgetExceeded(KernelError):
    """Raised when a configured execution budget is exhausted."""


class CheckpointConflict(KernelError):
    """Raised when checkpoint compare-and-set detects a stale version."""


class RetryableStepError(KernelError):
    """A step-local failure explicitly declared safe to retry."""


class UnknownStepOutcome(KernelError):
    """A step result cannot be determined; it must not be retried."""


class ExecutionCancelled(KernelError):
    """Internal signal for cooperative cancellation at a step boundary."""


@dataclass(frozen=True)
class ExecutionBudget:
    max_steps: int = 32
    max_model_turns: int = 0
    max_tool_calls: int = 0
    max_retries_per_step: int = 0
    max_wall_clock_seconds: float = 300.0
    max_context_tokens: int = 32000
    max_artifacts: int = 32
    max_artifact_bytes: int = 10_000_000
    max_parallelism: int = 1

    def __post_init__(self) -> None:
        integer_limits = (
            "max_steps", "max_model_turns", "max_tool_calls",
            "max_retries_per_step", "max_context_tokens",
            "max_artifacts", "max_artifact_bytes", "max_parallelism",
        )
        for name in integer_limits:
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                raise ValueError(f"{name} must be a non-negative integer")
        if self.max_steps < 1 or self.max_parallelism != 1:
            raise ValueError("max_steps must be positive and max_parallelism must equal 1")
        if isinstance(self.max_wall_clock_seconds, bool) or not isinstance(
            self.max_wall_clock_seconds, (int, float)
        ) or not isfinite(self.max_wall_clock_seconds) or self.max_wall_clock_seconds <= 0:
            raise ValueError("max_wall_clock_seconds must be finite and positive")


@dataclass(frozen=True)
class ArtifactUsage:
    artifact_ref: str
    size_bytes: int

    def __post_init__(self) -> None:
        if not isinstance(self.artifact_ref, str) or not self.artifact_ref.strip():
            raise ValueError("artifact_ref must be a non-empty string")
        if isinstance(self.size_bytes, bool) or not isinstance(self.size_bytes, int) or self.size_bytes < 0:
            raise ValueError("size_bytes must be a non-negative integer")


@dataclass(frozen=True)
class StepExecutionResult:
    output: Any = None
    model_turns: int = 0
    tool_calls: int = 0
    context_tokens: int = 0
    artifacts: tuple[ArtifactUsage, ...] = ()

    def __post_init__(self) -> None:
        for name in ("model_turns", "tool_calls", "context_tokens"):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                raise ValueError(f"{name} must be a non-negative integer")
        if not isinstance(self.artifacts, (tuple, list)) or any(
            not isinstance(item, ArtifactUsage) for item in self.artifacts
        ):
            raise ValueError("artifacts must contain ArtifactUsage objects")
        object.__setattr__(self, "artifacts", tuple(self.artifacts))


@dataclass(frozen=True)
class ExecutionUsage:
    steps_started: int = 0
    model_turns: int = 0
    tool_calls: int = 0
    retries: int = 0
    context_tokens: int = 0
    artifacts: int = 0
    artifact_bytes: int = 0
    elapsed_seconds: float = 0.0


@dataclass(frozen=True)
class ExecutionCheckpoint:
    run: RunRecord
    plan: Plan
    steps: tuple[StepRecord, ...]
    outputs: Mapping[str, Any] = field(default_factory=dict)
    attempts: Mapping[str, int] = field(default_factory=dict)
    usage: ExecutionUsage = field(default_factory=ExecutionUsage)
    checkpoint_version: int = 1
    pause_reason: str | None = None
    budget: ExecutionBudget = field(default_factory=ExecutionBudget)

    def __post_init__(self) -> None:
        if not isinstance(self.run, RunRecord) or not isinstance(self.plan, Plan):
            raise ValueError("checkpoint requires a RunRecord and Plan")
        if self.run.task_id != self.plan.task_id:
            raise ValueError("checkpoint run and plan task IDs must match")
        if isinstance(self.checkpoint_version, bool) or not isinstance(
            self.checkpoint_version, int
        ) or self.checkpoint_version < 1:
            raise ValueError("checkpoint_version must be a positive integer")
        object.__setattr__(self, "steps", tuple(self.steps))
        object.__setattr__(self, "outputs", MappingProxyType(dict(self.outputs)))
        object.__setattr__(self, "attempts", MappingProxyType(dict(self.attempts)))


class CheckpointStore(Protocol):
    def load(self, run_id: str) -> ExecutionCheckpoint | None: ...
    def save(
        self, checkpoint: ExecutionCheckpoint, *, expected_version: int | None
    ) -> None: ...


class InMemoryCheckpointStore:
    """Process-local checkpoint store; not durable across process restarts."""

    def __init__(self) -> None:
        self._items: dict[str, ExecutionCheckpoint] = {}
        self._lock = RLock()

    def load(self, run_id: str) -> ExecutionCheckpoint | None:
        with self._lock:
            return self._items.get(run_id)

    def save(
        self, checkpoint: ExecutionCheckpoint, *, expected_version: int | None
    ) -> None:
        with self._lock:
            current = self._items.get(checkpoint.run.run_id)
            actual = current.checkpoint_version if current else None
            if actual != expected_version:
                raise CheckpointConflict(
                    f"checkpoint version conflict: expected {expected_version}, current {actual}"
                )
            wanted = 1 if actual is None else actual + 1
            if checkpoint.checkpoint_version != wanted:
                raise CheckpointConflict(
                    f"checkpoint version must advance to {wanted}, got {checkpoint.checkpoint_version}"
                )
            self._items[checkpoint.run.run_id] = checkpoint


@dataclass
class ExecutionControl:
    """Cooperative controls observed between steps; cannot interrupt an active callback."""

    pause_requested: bool = False
    cancel_requested: bool = False

    def request_pause(self) -> None:
        self.pause_requested = True

    def request_cancel(self) -> None:
        self.cancel_requested = True


@dataclass(frozen=True)
class ExecutionResult:
    checkpoint: ExecutionCheckpoint
    completed: bool
    paused: bool
    cancelled: bool
    reason: str | None = None

    @property
    def run(self) -> RunRecord:
        return self.checkpoint.run


StepRunner = Callable[[PlanStep, Mapping[str, Any]], StepExecutionResult]


def _execution_order(plan: Plan) -> tuple[PlanStep, ...]:
    if not plan.steps:
        raise KernelError("plan must contain at least one step")
    by_id = {step.step_id: step for step in plan.steps}
    pending = list(plan.steps)
    completed: set[str] = set()
    ordered: list[PlanStep] = []
    while pending:
        ready = next(
            (step for step in pending if set(step.dependencies).issubset(completed)),
            None,
        )
        if ready is None:
            raise KernelError("plan dependency graph contains a cycle")
        ordered.append(ready)
        completed.add(ready.step_id)
        pending.remove(ready)
    return tuple(ordered)


class LocalExecutionKernel:
    """Sequential local executor with versioned checkpoints and hard usage ceilings."""

    def __init__(self, checkpoint_store: CheckpointStore | None = None) -> None:
        self.checkpoints = checkpoint_store or InMemoryCheckpointStore()

    def execute(
        self,
        plan: Plan,
        *,
        run_id: str,
        runner: StepRunner,
        budget: ExecutionBudget | None = None,
        context_tokens: int = 0,
        control: ExecutionControl | None = None,
    ) -> ExecutionResult:
        if not isinstance(plan, Plan):
            raise KernelError("plan must be a Plan")
        if not isinstance(run_id, str) or not run_id.strip():
            raise KernelError("run_id must be a non-empty string")
        if not callable(runner):
            raise KernelError("runner must be callable")
        limits = budget or ExecutionBudget()
        if len(plan.steps) > limits.max_steps:
            raise BudgetExceeded("plan step count exceeds max_steps")
        if isinstance(context_tokens, bool) or not isinstance(context_tokens, int) or context_tokens < 0:
            raise KernelError("context_tokens must be a non-negative integer")
        if context_tokens > limits.max_context_tokens:
            raise BudgetExceeded("context token budget exhausted")
        _execution_order(plan)
        if any(step.side_effect_class is not SideEffectClass.NONE for step in plan.steps):
            raise KernelError("H002 only accepts side-effect-free steps; tool effects require H003 gateway")
        if self.checkpoints.load(run_id) is not None:
            raise KernelError(f"run_id already exists: {run_id}")
        now = datetime.now(timezone.utc)
        run = RunRecord(run_id, plan.task_id, state=RunState.READY, updated_at=now)
        records = tuple(StepRecord(step.step_id, run_id) for step in plan.steps)
        initial = ExecutionCheckpoint(
            run=run, plan=plan, steps=records,
            usage=ExecutionUsage(context_tokens=context_tokens), budget=limits,
        )
        self.checkpoints.save(initial, expected_version=None)
        return self._drive(initial, runner, limits, control or ExecutionControl())

    def resume(
        self,
        run_id: str,
        *,
        runner: StepRunner,
        budget: ExecutionBudget | None = None,
        control: ExecutionControl | None = None,
    ) -> ExecutionResult:
        checkpoint = self.checkpoints.load(run_id)
        if checkpoint is None:
            raise KernelError(f"checkpoint not found: {run_id}")
        if checkpoint.run.state is not RunState.PAUSED:
            raise KernelError("only a PAUSED run can be resumed")
        if not callable(runner):
            raise KernelError("runner must be callable")
        limits = budget or checkpoint.budget
        budget_fields = ("max_steps", "max_model_turns", "max_tool_calls", "max_retries_per_step",
                         "max_wall_clock_seconds", "max_context_tokens", "max_artifacts",
                         "max_artifact_bytes", "max_parallelism")
        if any(getattr(limits, name) > getattr(checkpoint.budget, name) for name in budget_fields):
            raise BudgetExceeded("resume cannot increase the original execution budget")
        if checkpoint.usage.steps_started > limits.max_steps:
            raise BudgetExceeded("checkpoint already exceeds max_steps")
        if checkpoint.usage.context_tokens > limits.max_context_tokens:
            raise BudgetExceeded("checkpoint context token budget exceeds current budget")
        run = transition_run(
            checkpoint.run, RunState.READY, actor="kernel",
            reason="resume_requested", expected_version=checkpoint.run.version,
        )
        resumed = replace(
            checkpoint, run=run, checkpoint_version=checkpoint.checkpoint_version + 1,
            pause_reason=None,
        )
        self.checkpoints.save(resumed, expected_version=checkpoint.checkpoint_version)
        return self._drive(resumed, runner, limits, control or ExecutionControl())

    def _drive(
        self,
        checkpoint: ExecutionCheckpoint,
        runner: StepRunner,
        budget: ExecutionBudget,
        control: ExecutionControl,
    ) -> ExecutionResult:
        start = monotonic()
        base_elapsed = checkpoint.usage.elapsed_seconds
        run = checkpoint.run
        if run.state is RunState.READY:
            run = transition_run(run, RunState.RUNNING, actor="kernel", reason="execution_started",
                                 expected_version=run.version)
            checkpoint = self._persist(
                replace(checkpoint, run=run, checkpoint_version=checkpoint.checkpoint_version + 1),
                checkpoint.checkpoint_version,
            )
        step_map = {record.step_id: record for record in checkpoint.steps}
        outputs = dict(checkpoint.outputs)
        attempts = dict(checkpoint.attempts)
        usage = checkpoint.usage

        def elapsed_total() -> float:
            return base_elapsed + (monotonic() - start)

        def persist(current_run: RunRecord, current_steps: Mapping[str, StepRecord],
                    reason: str | None = None) -> None:
            nonlocal checkpoint, usage
            elapsed = elapsed_total()
            usage = replace(usage, elapsed_seconds=elapsed)
            ordered_records = tuple(current_steps[s.step_id] for s in checkpoint.plan.steps)
            updated = replace(
                checkpoint, run=current_run, steps=ordered_records,
                outputs=outputs, attempts=attempts, usage=usage,
                checkpoint_version=checkpoint.checkpoint_version + 1,
                pause_reason=reason,
            )
            checkpoint = self._persist(updated, checkpoint.checkpoint_version)

        try:
            if elapsed_total() >= budget.max_wall_clock_seconds:
                raise BudgetExceeded("wall-clock budget exhausted before execution")
            for step in _execution_order(checkpoint.plan):
                record = step_map[step.step_id]
                if record.state is StepState.SUCCEEDED:
                    continue
                if control.cancel_requested:
                    raise ExecutionCancelled("cancellation requested")
                if control.pause_requested:
                    run = transition_run(run, RunState.PAUSED, actor="kernel",
                                         reason="pause_requested", expected_version=run.version)
                    persist(run, step_map, "pause_requested")
                    return ExecutionResult(checkpoint, False, True, False, "pause_requested")
                if elapsed_total() >= budget.max_wall_clock_seconds:
                    raise BudgetExceeded("wall-clock budget exhausted")
                if not set(step.dependencies).issubset(outputs):
                    raise KernelError(f"dependencies not completed for step {step.step_id}")
                if record.state is StepState.PENDING:
                    record = transition_step(record, StepState.READY, actor="kernel",
                                             reason="dependencies_satisfied", expected_version=record.version)
                    step_map[step.step_id] = record
                if record.state is StepState.RETRY_WAIT:
                    record = transition_step(record, StepState.READY, actor="kernel",
                                             reason="retry_budget_available", expected_version=record.version)
                    step_map[step.step_id] = record
                if record.state is not StepState.READY:
                    raise KernelError(f"step {step.step_id} is not executable from {record.state.value}")
                record = transition_step(record, StepState.RUNNING, actor="kernel",
                                         reason="step_started", expected_version=record.version)
                step_map[step.step_id] = record
                usage = replace(usage, steps_started=usage.steps_started + 1)
                if usage.steps_started > budget.max_steps:
                    raise BudgetExceeded("step execution budget exhausted")
                persist(run, step_map)
                while True:
                    attempts[step.step_id] = attempts.get(step.step_id, 0) + 1
                    attempt_started = monotonic()
                    try:
                        result = runner(step, MappingProxyType(dict(outputs)))
                    except RetryableStepError:
                        retries = attempts[step.step_id] - 1
                        if retries >= budget.max_retries_per_step:
                            record = transition_step(
                                record, StepState.FAILED, actor="kernel",
                                reason="retry_budget_exhausted", expected_version=record.version,
                            )
                            step_map[step.step_id] = record
                            raise
                        usage = replace(usage, retries=usage.retries + 1)
                        record = transition_step(
                            record, StepState.RETRY_WAIT, actor="kernel",
                            reason="explicit_retryable_failure", expected_version=record.version,
                        )
                        step_map[step.step_id] = record
                        persist(run, step_map)
                        record = transition_step(
                            record, StepState.READY, actor="kernel",
                            reason="bounded_local_retry", expected_version=record.version,
                        )
                        record = transition_step(
                            record, StepState.RUNNING, actor="kernel",
                            reason="retry_started", expected_version=record.version,
                        )
                        step_map[step.step_id] = record
                        persist(run, step_map)
                        continue
                    except UnknownStepOutcome:
                        record = transition_step(
                            record, StepState.UNKNOWN, actor="kernel",
                            reason="outcome_unknown_no_retry", expected_version=record.version,
                        )
                        step_map[step.step_id] = record
                        raise

                    if monotonic() - attempt_started > step.timeout_seconds:
                        raise BudgetExceeded(f"step timeout exceeded: {step.step_id}")
                    if elapsed_total() > budget.max_wall_clock_seconds:
                        raise BudgetExceeded("wall-clock budget exhausted during step")
                    if not isinstance(result, StepExecutionResult):
                        raise KernelError("step runner must return StepExecutionResult")
                    if result.tool_calls:
                        raise KernelError("H002 does not invoke tools; tool_calls must be zero until H003")
                    next_usage = replace(
                        usage,
                        model_turns=usage.model_turns + result.model_turns,
                        tool_calls=usage.tool_calls + result.tool_calls,
                        context_tokens=usage.context_tokens + result.context_tokens,
                        artifacts=usage.artifacts + len(result.artifacts),
                        artifact_bytes=usage.artifact_bytes + sum(a.size_bytes for a in result.artifacts),
                    )
                    if next_usage.model_turns > budget.max_model_turns:
                        raise BudgetExceeded("model turn budget exhausted")
                    if next_usage.tool_calls > budget.max_tool_calls:
                        raise BudgetExceeded("tool call budget exhausted")
                    if next_usage.context_tokens > budget.max_context_tokens:
                        raise BudgetExceeded("context token budget exhausted")
                    if next_usage.artifacts > budget.max_artifacts:
                        raise BudgetExceeded("artifact count budget exhausted")
                    if next_usage.artifact_bytes > budget.max_artifact_bytes:
                        raise BudgetExceeded("artifact byte budget exhausted")
                    usage = next_usage
                    outputs[step.step_id] = result.output
                    record = transition_step(
                        record, StepState.SUCCEEDED, actor="kernel",
                        reason="step_completed" if attempts[step.step_id] == 1 else "retry_completed",
                        expected_version=record.version,
                    )
                    step_map[step.step_id] = record
                    persist(run, step_map)
                    break

            if control.cancel_requested:
                raise ExecutionCancelled("cancellation requested")
            if elapsed_total() > budget.max_wall_clock_seconds:
                raise BudgetExceeded("wall-clock budget exhausted before completion")
            run = transition_run(run, RunState.SUCCEEDED, actor="kernel",
                                 reason="all_steps_succeeded", expected_version=run.version)
            persist(run, step_map)
            return ExecutionResult(checkpoint, True, False, False)
        except ExecutionCancelled as exc:
            if run.state is RunState.RUNNING:
                run = transition_run(run, RunState.CANCELLING, actor="kernel",
                                     reason="cancellation_requested", expected_version=run.version)
            for step_id, record in tuple(step_map.items()):
                if record.state in {StepState.PENDING, StepState.READY}:
                    step_map[step_id] = transition_step(
                        record, StepState.CANCELLED, actor="kernel",
                        reason="run_cancelled", expected_version=record.version,
                    )
            run = transition_run(run, RunState.CANCELLED, actor="kernel",
                                 reason="cancelled_at_step_boundary", expected_version=run.version)
            persist(run, step_map, str(exc))
            return ExecutionResult(checkpoint, False, False, True, str(exc))
        except Exception as exc:
            for step_id, record in tuple(step_map.items()):
                if record.state is StepState.RUNNING:
                    target = StepState.UNKNOWN if isinstance(exc, UnknownStepOutcome) else StepState.FAILED
                    step_map[step_id] = transition_step(
                        record, target, actor="kernel", reason=type(exc).__name__,
                        expected_version=record.version,
                    )
            if run.state is RunState.RUNNING:
                run = transition_run(run, RunState.FAILED, actor="kernel",
                                     reason=type(exc).__name__, expected_version=run.version)
            persist(run, step_map, type(exc).__name__)
            if isinstance(exc, (KernelError, BudgetExceeded, StateTransitionError)):
                raise
            raise KernelError(f"step execution failed: {type(exc).__name__}") from exc

    def _persist(
        self, checkpoint: ExecutionCheckpoint, expected_version: int
    ) -> ExecutionCheckpoint:
        self.checkpoints.save(checkpoint, expected_version=expected_version)
        return checkpoint
