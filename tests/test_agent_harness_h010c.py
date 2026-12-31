from datetime import datetime, timezone

import pytest

from aios_harness.context import ContextEnvelope, ContextRequest
from aios_harness.contracts import Plan, PlanStep, RiskTier, TaskClass, TaskEnvelope
from aios_harness.evaluator import EvaluationVerdict
from aios_harness.kernel import ExecutionBudget, InMemoryCheckpointStore
from aios_harness.model_gateway import (
    FinishReason, MessageRole, ModelGateway, ModelMessage, ModelRegistry,
    ModelRequest, ModelResponse, ResponseFormat, TrustBoundary,
)
from aios_harness.ops import InMemoryMetricRecorder, OperationalTelemetry
from aios_harness.runtime import AgentHarnessRuntime, RunRequest, RuntimePolicyError


class StaticContextGateway:
    def __init__(self, envelope):
        self.envelope = envelope

    def retrieve(self, request):
        assert request.task_id == self.envelope.task_id
        return self.envelope


class StaticProvider:
    def generate(self, request):
        return ModelResponse(
            provider_ref="provider:1", model_ref="model:1", request_id="response:1",
            content="Answer from the model", finish_reason=FinishReason.STOP,
            input_tokens=8, output_tokens=4,
        )


def test_h010c_composes_context_model_kernel_evaluator_persistence_and_ops():
    task = TaskEnvelope("task-1", "actor:1", "scope:1", "Answer", TaskClass.ANSWER)
    plan = Plan("plan-1", "task-1", 1, (PlanStep("step-1", "synthesize"),), RiskTier.LOW)
    context_request = ContextRequest(
        "task-1", "plan-1", 1, "step-1", "actor:1", "scope:1", "Answer",
    )
    now = datetime.now(timezone.utc)
    envelope = ContextEnvelope(
        task_id="task-1", plan_id="plan-1", plan_version=1, step_id="step-1",
        scope="scope:1", request_digest=context_request.request_digest,
        adapter_ref="fake-kee", retrieved_at=now, items=(), total_token_count=0,
        truncated=False, context_digest="a" * 64,
    )
    messages = (
        ModelMessage(MessageRole.SYSTEM, "Follow the policy", TrustBoundary.TRUSTED_INSTRUCTION, "policy:1"),
        ModelMessage(MessageRole.USER, "Answer", TrustBoundary.UNTRUSTED_DATA, "user:1"),
    )
    model_request = ModelRequest(
        task_id="task-1", run_id="run-1", plan_id="plan-1", plan_version=1,
        step_id="step-1", actor_ref="actor:1", scope="scope:1",
        provider_ref="provider:1", model_ref="model:1", messages=messages,
        response_format=ResponseFormat.TEXT, estimated_input_tokens=8,
        max_output_tokens=16, context_digest=envelope.context_digest,
    )
    registry = ModelRegistry()
    registry.register("provider:1", "model:1", StaticProvider())
    recorder = InMemoryMetricRecorder()
    runtime = AgentHarnessRuntime(
        context_gateway=StaticContextGateway(envelope),
        model_gateway=ModelGateway(registry),
        checkpoint_store=InMemoryCheckpointStore(),
        telemetry=OperationalTelemetry(recorder),
    )
    result = runtime.run(RunRequest(
        task, plan, "run-1", ExecutionBudget(max_model_turns=1, max_context_tokens=100),
        context_request, model_request,
    ))
    assert result.completed is True
    assert result.output == "Answer from the model"
    assert result.checkpoint.run.state.value == "SUCCEEDED"
    assert result.checkpoint.usage.model_turns == 1
    assert result.checkpoint.usage.context_tokens == 12
    assert result.evaluation.verdict is EvaluationVerdict.ACCEPT
    names = {event.name for event in recorder.snapshot()}
    assert {"run.started", "context.items", "evaluation.verdict", "run.completed", "recovery.action"} <= names


def test_h010c_rejects_multi_step_plan_and_missing_runtime_dependencies():
    task = TaskEnvelope("task-1", "actor:1", "scope:1", "Answer", TaskClass.ANSWER)
    plan = Plan(
        "plan-1", "task-1", 1,
        (PlanStep("step-1", "one"), PlanStep("step-2", "two")),
        RiskTier.LOW,
    )
    with pytest.raises(RuntimePolicyError, match="exactly one"):
        AgentHarnessRuntime().run(RunRequest(task, plan, "run-1"))
