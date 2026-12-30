from dataclasses import replace

import pytest
from time import sleep

from aios_harness.contracts import Plan, PlanStep, RiskTier, SideEffectClass
from aios_harness.kernel import (
    ArtifactUsage, BudgetExceeded, CheckpointConflict, ExecutionBudget,
    ExecutionControl, InMemoryCheckpointStore, KernelError, LocalExecutionKernel,
    RetryableStepError, StepExecutionResult, UnknownStepOutcome,
)
from aios_harness.state import RunState, StepState


def make_plan(*steps):
    return Plan("p1", "t1", 1, tuple(steps), RiskTier.LOW)


def ok_runner(step, outputs):
    return StepExecutionResult(output=f"done:{step.step_id}")


def test_executes_steps_sequentially_and_respects_dependencies():
    order = []
    def runner(step, outputs):
        order.append(step.step_id)
        if step.step_id == "second":
            assert outputs["first"] == "done:first"
        return StepExecutionResult(output=f"done:{step.step_id}")
    plan = make_plan(
        PlanStep("first", "local"),
        PlanStep("second", "local", dependencies=("first",)),
    )
    result = LocalExecutionKernel().execute(plan, run_id="r1", runner=runner)
    assert result.completed
    assert result.run.state is RunState.SUCCEEDED
    assert order == ["first", "second"]
    assert all(s.state is StepState.SUCCEEDED for s in result.checkpoint.steps)


def test_dependency_order_is_topologically_resolved_stably():
    order = []
    plan = make_plan(
        PlanStep("later", "local", dependencies=("earlier",)),
        PlanStep("earlier", "local"),
    )
    result = LocalExecutionKernel().execute(
        plan, run_id="r2",
        runner=lambda step, outputs: (order.append(step.step_id) or StepExecutionResult()),
    )
    assert result.completed
    assert order == ["earlier", "later"]


def test_rejects_cycles_empty_plans_and_side_effecting_steps():
    kernel = LocalExecutionKernel()
    with pytest.raises(KernelError, match="cycle"):
        kernel.execute(
            make_plan(PlanStep("a", "local", dependencies=("b",)),
                      PlanStep("b", "local", dependencies=("a",))),
            run_id="cycle", runner=ok_runner,
        )
    with pytest.raises(KernelError, match="at least one"):
        kernel.execute(make_plan(), run_id="empty", runner=ok_runner)
    with pytest.raises(KernelError, match="side-effect-free"):
        kernel.execute(
            make_plan(PlanStep("effect", "tool", side_effect_class=SideEffectClass.REVERSIBLE)),
            run_id="effect", runner=ok_runner,
        )


def test_rejects_duplicate_run_id_and_non_callable_runner():
    kernel = LocalExecutionKernel()
    plan = make_plan(PlanStep("a", "local"))
    kernel.execute(plan, run_id="same", runner=ok_runner)
    with pytest.raises(KernelError, match="already exists"):
        kernel.execute(plan, run_id="same", runner=ok_runner)
    with pytest.raises(KernelError, match="callable"):
        kernel.execute(plan, run_id="bad", runner=None)


def test_pause_checkpoint_and_resume_without_repeating_completed_steps():
    store = InMemoryCheckpointStore()
    kernel = LocalExecutionKernel(store)
    control = ExecutionControl()
    calls = []
    def pausing_runner(step, outputs):
        calls.append(step.step_id)
        if step.step_id == "one":
            control.request_pause()
        return StepExecutionResult(output=step.step_id)
    plan = make_plan(PlanStep("one", "local"), PlanStep("two", "local"))
    paused = kernel.execute(plan, run_id="pause", runner=pausing_runner, control=control)
    assert paused.paused and paused.run.state is RunState.PAUSED
    assert calls == ["one"]
    resumed = kernel.resume(
        "pause", runner=lambda step, outputs: (calls.append(step.step_id) or StepExecutionResult(output=step.step_id))
    )
    assert resumed.completed
    assert calls == ["one", "two"]


def test_cancel_is_cooperative_and_marks_unstarted_steps_cancelled():
    control = ExecutionControl()
    def runner(step, outputs):
        control.request_cancel()
        return StepExecutionResult(output="finished current local step")
    result = LocalExecutionKernel().execute(
        make_plan(PlanStep("one", "local"), PlanStep("two", "local")),
        run_id="cancel", runner=runner, control=control,
    )
    assert result.cancelled
    assert result.run.state is RunState.CANCELLED
    states = {s.step_id: s.state for s in result.checkpoint.steps}
    assert states == {"one": StepState.SUCCEEDED, "two": StepState.CANCELLED}


def test_enforces_step_and_context_budgets():
    kernel = LocalExecutionKernel()
    plan = make_plan(PlanStep("one", "local"), PlanStep("two", "local"))
    with pytest.raises(BudgetExceeded, match="step count"):
        kernel.execute(plan, run_id="steps", runner=ok_runner, budget=ExecutionBudget(max_steps=1))
    with pytest.raises(BudgetExceeded, match="context token"):
        kernel.execute(make_plan(PlanStep("one", "local")), run_id="context",
                       runner=ok_runner, context_tokens=20,
                       budget=ExecutionBudget(max_context_tokens=10))


def test_enforces_model_tool_artifact_and_byte_budgets():
    plan = make_plan(PlanStep("one", "local"))
    with pytest.raises(BudgetExceeded, match="model turn"):
        LocalExecutionKernel().execute(
            plan, run_id="model",
            runner=lambda s, o: StepExecutionResult(model_turns=1),
            budget=ExecutionBudget(max_model_turns=0),
        )
    with pytest.raises(KernelError, match="does not invoke tools"):
        LocalExecutionKernel().execute(
            plan, run_id="tool",
            runner=lambda s, o: StepExecutionResult(tool_calls=1),
            budget=ExecutionBudget(max_tool_calls=1),
        )
    with pytest.raises(BudgetExceeded, match="artifact count"):
        LocalExecutionKernel().execute(
            plan, run_id="artifact",
            runner=lambda s, o: StepExecutionResult(artifacts=(ArtifactUsage("a", 2),)),
            budget=ExecutionBudget(max_artifacts=0),
        )
    with pytest.raises(BudgetExceeded, match="artifact byte"):
        LocalExecutionKernel().execute(
            plan, run_id="bytes",
            runner=lambda s, o: StepExecutionResult(artifacts=(ArtifactUsage("a", 9),)),
            budget=ExecutionBudget(max_artifact_bytes=8),
        )


def test_allows_only_explicit_bounded_retry_for_local_step():
    attempts = {"n": 0}
    def runner(step, outputs):
        attempts["n"] += 1
        if attempts["n"] == 1:
            raise RetryableStepError("local transient failure")
        return StepExecutionResult(output="ok")
    result = LocalExecutionKernel().execute(
        make_plan(PlanStep("one", "local")), run_id="retry",
        runner=runner, budget=ExecutionBudget(max_retries_per_step=1),
    )
    assert result.completed
    assert attempts["n"] == 2
    assert result.checkpoint.usage.retries == 1


def test_retry_budget_exhaustion_fails_without_unbounded_loop():
    def runner(step, outputs):
        raise RetryableStepError("still failing")
    with pytest.raises(RetryableStepError):
        LocalExecutionKernel().execute(
            make_plan(PlanStep("one", "local")), run_id="retry-exhausted",
            runner=runner, budget=ExecutionBudget(max_retries_per_step=0),
        )


def test_unknown_outcome_is_terminal_and_never_retried():
    attempts = {"n": 0}
    def runner(step, outputs):
        attempts["n"] += 1
        raise UnknownStepOutcome("cannot determine local operation outcome")
    kernel = LocalExecutionKernel()
    with pytest.raises(UnknownStepOutcome):
        kernel.execute(
            make_plan(PlanStep("one", "local")), run_id="unknown", runner=runner,
            budget=ExecutionBudget(max_retries_per_step=5),
        )
    checkpoint = kernel.checkpoints.load("unknown")
    assert attempts["n"] == 1
    assert checkpoint.run.state is RunState.FAILED
    assert checkpoint.steps[0].state is StepState.UNKNOWN


def test_checkpoint_compare_and_set_rejects_stale_versions():
    store = InMemoryCheckpointStore()
    kernel = LocalExecutionKernel(store)
    result = kernel.execute(make_plan(PlanStep("one", "local")), run_id="cas", runner=ok_runner)
    stale = replace(result.checkpoint, checkpoint_version=result.checkpoint.checkpoint_version + 1)
    with pytest.raises(CheckpointConflict):
        store.save(stale, expected_version=0)


def test_resume_rejects_missing_or_non_paused_runs():
    kernel = LocalExecutionKernel()
    with pytest.raises(KernelError, match="not found"):
        kernel.resume("missing", runner=ok_runner)
    result = kernel.execute(make_plan(PlanStep("one", "local")), run_id="done", runner=ok_runner)
    with pytest.raises(KernelError, match="PAUSED"):
        kernel.resume("done", runner=ok_runner)


def test_execution_budget_validation_and_parallelism_guard():
    with pytest.raises(ValueError):
        ExecutionBudget(max_parallelism=2)
    with pytest.raises(ValueError):
        ExecutionBudget(max_wall_clock_seconds=float("inf"))
    with pytest.raises(ValueError):
        ArtifactUsage("artifact", -1)

def test_resume_cannot_expand_original_budget():
    control = ExecutionControl()
    kernel = LocalExecutionKernel()
    original = ExecutionBudget(max_steps=2, max_retries_per_step=0)
    paused = kernel.execute(
        make_plan(PlanStep("one", "local"), PlanStep("two", "local")),
        run_id="budget-resume",
        runner=lambda step, outputs: (control.request_pause() or StepExecutionResult(output=step.step_id)),
        budget=original,
        control=control,
    )
    assert paused.paused
    with pytest.raises(BudgetExceeded, match="cannot increase"):
        kernel.resume(
            "budget-resume", runner=ok_runner,
            budget=ExecutionBudget(max_steps=3, max_retries_per_step=0),
        )

def test_honors_more_than_one_configured_retry():
    attempts = {"n": 0}
    def runner(step, outputs):
        attempts["n"] += 1
        if attempts["n"] < 3:
            raise RetryableStepError("temporary local failure")
        return StepExecutionResult(output="recovered")
    result = LocalExecutionKernel().execute(
        make_plan(PlanStep("one", "local")), run_id="retry-twice",
        runner=runner, budget=ExecutionBudget(max_retries_per_step=2),
    )
    assert result.completed
    assert attempts["n"] == 3
    assert result.checkpoint.usage.retries == 2

def test_wall_clock_budget_is_checked_after_a_step_returns():
    def slow_runner(step, outputs):
        sleep(0.03)
        return StepExecutionResult(output="late")
    with pytest.raises(BudgetExceeded, match="wall-clock budget"):
        LocalExecutionKernel().execute(
            make_plan(PlanStep("slow", "local")), run_id="wall-clock",
            runner=slow_runner,
            budget=ExecutionBudget(max_wall_clock_seconds=0.01),
        )


def test_per_step_timeout_is_checked_after_callback_returns():
    def slow_runner(step, outputs):
        sleep(0.03)
        return StepExecutionResult(output="late")
    with pytest.raises(BudgetExceeded, match="step timeout"):
        LocalExecutionKernel().execute(
            make_plan(PlanStep("slow", "local", timeout_seconds=0.01)),
            run_id="step-timeout", runner=slow_runner,
        )
