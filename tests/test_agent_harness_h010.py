import pytest

from aios_harness.context import ContextRequest
from aios_harness.contracts import (
    Plan, PlanStep, RiskTier, SideEffectClass, TaskClass, TaskEnvelope,
)
from aios_harness.kernel import ExecutionBudget, ExecutionControl, LocalExecutionKernel, StepExecutionResult
from aios_harness.model_gateway import (
    MessageRole, ModelMessage, ModelRequest, ResponseFormat, TrustBoundary,
)
from aios_harness.runtime import (
    AgentHarnessRuntime, RunRequest, RuntimeIdentityError, RuntimePolicyError,
)


def make_task(task_class=TaskClass.ANSWER):
    return TaskEnvelope("task-1", "actor:1", "scope:1", "Answer a question", task_class)


def make_plan(*steps, task_id="task-1", capabilities=()):
    return Plan("plan-1", task_id, 1, tuple(steps), RiskTier.LOW,
                required_capabilities=capabilities)


def test_preflight_accepts_readonly_answer_plan():
    task = make_task()
    plan = make_plan(PlanStep("step-1", "synthesize"))
    result = AgentHarnessRuntime().preflight(
        RunRequest(task, plan, "run-1", ExecutionBudget())
    )
    assert result.task_id == "task-1"
    assert result.run_id == "run-1"
    assert result.plan_id == "plan-1"
    assert result.step_ids == ("step-1",)
    assert result.resumed is False


def test_preflight_rejects_task_plan_identity_mismatch():
    with pytest.raises(RuntimeIdentityError, match="task_id"):
        AgentHarnessRuntime().preflight(
            RunRequest(make_task(), make_plan(PlanStep("s1", "local"), task_id="other"), "r1")
        )


def test_preflight_rejects_execution_and_evolution_classes():
    for task_class in (TaskClass.EXECUTION, TaskClass.EVOLUTION):
        with pytest.raises(RuntimePolicyError, match="not enabled"):
            AgentHarnessRuntime().preflight(
                RunRequest(make_task(task_class), make_plan(PlanStep("s1", "local")), "r1")
            )


def test_preflight_rejects_side_effecting_plan_and_tool_capabilities():
    runtime = AgentHarnessRuntime()
    task = make_task()
    with pytest.raises(RuntimePolicyError, match="read-only"):
        runtime.preflight(RunRequest(
            task,
            make_plan(PlanStep("s1", "tool", side_effect_class=SideEffectClass.REVERSIBLE)),
            "r1",
        ))
    with pytest.raises(RuntimePolicyError, match="capabilities"):
        runtime.preflight(RunRequest(
            task, make_plan(PlanStep("s1", "tool"), capabilities=(("crm", "read"),)), "r2"
        ))


def test_preflight_enforces_budget_before_any_kernel_execution():
    with pytest.raises(RuntimePolicyError, match="max_steps"):
        AgentHarnessRuntime().preflight(RunRequest(
            make_task(),
            make_plan(PlanStep("s1", "local"), PlanStep("s2", "local")),
            "r1",
            ExecutionBudget(max_steps=1),
        ))


def test_context_request_must_match_task_plan_actor_and_scope():
    task = make_task()
    plan = make_plan(PlanStep("s1", "local"))
    context = ContextRequest(
        task_id="task-1", plan_id="plan-1", plan_version=1, step_id="s1",
        actor_ref="actor:wrong", scope="scope:1", query="question",
    )
    with pytest.raises(RuntimeIdentityError, match="ContextRequest"):
        AgentHarnessRuntime().preflight(
            RunRequest(task, plan, "r1", context_request=context)
        )


def test_preflight_accepts_matching_context_request():
    task = make_task()
    plan = make_plan(PlanStep("s1", "local"))
    context = ContextRequest(
        task_id="task-1", plan_id="plan-1", plan_version=1, step_id="s1",
        actor_ref="actor:1", scope="scope:1", query="question",
    )
    result = AgentHarnessRuntime().preflight(
        RunRequest(task, plan, "r1", context_request=context)
    )
    assert result.plan_version == 1


def test_preflight_validates_persisted_checkpoint_identity_and_budget():
    task = make_task()
    plan = make_plan(PlanStep("s1", "local"), PlanStep("s2", "local"))
    control = ExecutionControl()
    def pause_after_step(step, outputs):
        control.request_pause()
        return StepExecutionResult(output="ok")
    execution = LocalExecutionKernel().execute(
        plan, run_id="r1", runner=pause_after_step, control=control
    )
    request = RunRequest(task, plan, "r1", checkpoint=execution.checkpoint)
    result = AgentHarnessRuntime().preflight(request)
    assert result.resumed is True

    wrong_plan = make_plan(PlanStep("s1", "local"), task_id="task-1")
    with pytest.raises(RuntimeIdentityError, match="checkpoint identity"):
        AgentHarnessRuntime().preflight(
            RunRequest(task, wrong_plan, "different-run", checkpoint=execution.checkpoint)
        )

    with pytest.raises(RuntimePolicyError, match="budget"):
        AgentHarnessRuntime().preflight(
            RunRequest(task, plan, "r1", ExecutionBudget(max_steps=2),
                       checkpoint=execution.checkpoint)
        )


def test_model_request_must_match_task_run_plan_actor_scope_and_step():
    task = make_task()
    plan = make_plan(PlanStep("s1", "local"))
    messages = (
        ModelMessage(MessageRole.SYSTEM, "Follow policy", TrustBoundary.TRUSTED_INSTRUCTION, "policy:1"),
        ModelMessage(MessageRole.USER, "Answer this", TrustBoundary.UNTRUSTED_DATA, "user:1"),
    )
    model = ModelRequest(
        task_id="task-1", run_id="wrong-run", plan_id="plan-1", plan_version=1,
        step_id="s1", actor_ref="actor:1", scope="scope:1",
        provider_ref="provider:1", model_ref="model:1", messages=messages,
        response_format=ResponseFormat.TEXT, estimated_input_tokens=10,
        max_output_tokens=100,
    )
    with pytest.raises(RuntimeIdentityError, match="ModelRequest"):
        AgentHarnessRuntime().preflight(
            RunRequest(task, plan, "run-1", model_request=model)
        )
