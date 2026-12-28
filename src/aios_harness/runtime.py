"""H010 runtime orchestration: fail-closed preflight and read-only execution."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from .context import ContextEnvelope, ContextGateway, ContextRequest
from .contracts import Plan, SideEffectClass, TaskClass, TaskEnvelope
from .evaluator import (
    DeterministicEvaluator, EvaluationInput, EvaluationProfile, EvaluationReport,
    RecoveryPlan, RecoveryPlanner,
)
from .kernel import (
    CheckpointStore, ExecutionBudget, ExecutionCheckpoint, ExecutionResult,
    ExecutionUsage, InMemoryCheckpointStore, LocalExecutionKernel, StepExecutionResult,
    UnknownStepOutcome,
)
from .model_gateway import (
    ModelGateway, ModelGatewayResult, ModelOutcome, ModelRequest, context_messages,
)
from .ops import OperationalTelemetry


class RuntimeErrorBase(RuntimeError):
    """Base error for runtime orchestration."""


class RuntimeIdentityError(RuntimeErrorBase):
    """Raised when component requests are not bound to the same run."""


class RuntimePolicyError(RuntimeErrorBase):
    """Raised when a request violates the configured execution policy."""


@dataclass(frozen=True)
class RunRequest:
    task: TaskEnvelope
    plan: Plan
    run_id: str
    budget: ExecutionBudget = ExecutionBudget()
    context_request: ContextRequest | None = None
    model_request: ModelRequest | None = None
    checkpoint: ExecutionCheckpoint | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.task, TaskEnvelope):
            raise ValueError("task must be a TaskEnvelope")
        if not isinstance(self.plan, Plan):
            raise ValueError("plan must be a Plan")
        if not isinstance(self.run_id, str) or not self.run_id.strip():
            raise ValueError("run_id must be a non-empty string")
        if not isinstance(self.budget, ExecutionBudget):
            raise ValueError("budget must be an ExecutionBudget")
        if self.context_request is not None and not isinstance(self.context_request, ContextRequest):
            raise ValueError("context_request must be a ContextRequest")
        if self.model_request is not None and not isinstance(self.model_request, ModelRequest):
            raise ValueError("model_request must be a ModelRequest")
        if self.checkpoint is not None and not isinstance(self.checkpoint, ExecutionCheckpoint):
            raise ValueError("checkpoint must be an ExecutionCheckpoint")


@dataclass(frozen=True)
class RuntimePreflight:
    task_id: str
    run_id: str
    plan_id: str
    plan_version: int
    step_ids: tuple[str, ...]
    task_class: TaskClass
    max_steps: int
    resumed: bool


@dataclass(frozen=True)
class RuntimePolicy:
    """Conservative initial policy: read-only plans for supported task classes."""

    allowed_task_classes: tuple[TaskClass, ...] = (
        TaskClass.ANSWER, TaskClass.RESEARCH, TaskClass.ANALYSIS,
        TaskClass.LEARNING, TaskClass.DECISION,
    )
    require_read_only_plan: bool = True

    def __post_init__(self) -> None:
        classes = tuple(self.allowed_task_classes)
        if not classes or any(not isinstance(item, TaskClass) for item in classes):
            raise ValueError("allowed_task_classes must contain TaskClass values")
        if len(set(classes)) != len(classes):
            raise ValueError("allowed_task_classes must be unique")
        if not isinstance(self.require_read_only_plan, bool):
            raise ValueError("require_read_only_plan must be a boolean")
        object.__setattr__(self, "allowed_task_classes", classes)


@dataclass(frozen=True)
class RunResult:
    preflight: RuntimePreflight
    checkpoint: ExecutionCheckpoint
    context: ContextEnvelope
    model_result: ModelGatewayResult | None
    evaluation: EvaluationReport
    recovery: RecoveryPlan
    completed: bool
    error_code: str | None = None

    @property
    def output(self) -> Any:
        if not self.checkpoint.outputs:
            return None
        return next(reversed(self.checkpoint.outputs.values()))


class AgentHarnessRuntime:
    """Composes H005/H009/H002/H006/H008/H007 for a single-step read-only run.

    H010-C deliberately supports one model-backed step. It does not resume
    checkpoints, invoke tools, approve actions, or retry uncertain model calls.
    """

    def __init__(
        self,
        *,
        context_gateway: ContextGateway | None = None,
        model_gateway: ModelGateway | None = None,
        checkpoint_store: CheckpointStore | None = None,
        evaluator: DeterministicEvaluator | None = None,
        recovery_planner: RecoveryPlanner | None = None,
        telemetry: OperationalTelemetry | None = None,
        policy: RuntimePolicy | None = None,
    ) -> None:
        if context_gateway is not None and not callable(getattr(context_gateway, "retrieve", None)):
            raise ValueError("context_gateway does not implement retrieve")
        if model_gateway is not None and not callable(getattr(model_gateway, "invoke", None)):
            raise ValueError("model_gateway does not implement invoke")
        if checkpoint_store is not None and not all(callable(getattr(checkpoint_store, name, None)) for name in ("load", "save")):
            raise ValueError("checkpoint_store must implement load and save")
        self.context_gateway = context_gateway
        self.model_gateway = model_gateway
        self.checkpoint_store = checkpoint_store or InMemoryCheckpointStore()
        self.kernel = LocalExecutionKernel(self.checkpoint_store)
        self.evaluator = evaluator or DeterministicEvaluator()
        self.recovery_planner = recovery_planner or RecoveryPlanner()
        self.telemetry = telemetry
        self.policy = policy or RuntimePolicy()
        if not isinstance(self.policy, RuntimePolicy):
            raise ValueError("policy must be a RuntimePolicy")

    def _emit(self, name: str, value: float, labels: dict[str, str]) -> None:
        if self.telemetry is not None:
            self.telemetry.emit(name, value, labels)

    def preflight(self, request: RunRequest) -> RuntimePreflight:
        if not isinstance(request, RunRequest):
            raise ValueError("request must be a RunRequest")
        task, plan = request.task, request.plan
        if plan.task_id != task.task_id:
            raise RuntimeIdentityError("plan task_id does not match TaskEnvelope")
        if len(plan.steps) > request.budget.max_steps:
            raise RuntimePolicyError("plan step count exceeds the configured max_steps")
        if task.task_class not in self.policy.allowed_task_classes:
            raise RuntimePolicyError(
                f"task class is not enabled in this runtime slice: {task.task_class.value}"
            )
        if self.policy.require_read_only_plan:
            if any(step.side_effect_class is not SideEffectClass.NONE for step in plan.steps):
                raise RuntimePolicyError("this runtime slice accepts read-only plans only")
            if plan.required_capabilities or any(step.required_capability for step in plan.steps):
                raise RuntimePolicyError("tool capabilities are not enabled in the read-only runtime slice")
        if request.context_request is not None:
            context = request.context_request
            expected = (task.task_id, plan.plan_id, plan.version, task.actor_ref, task.scope)
            actual = (context.task_id, context.plan_id, context.plan_version, context.actor_ref, context.scope)
            if actual != expected or context.step_id not in {step.step_id for step in plan.steps}:
                raise RuntimeIdentityError("ContextRequest identity does not match task and plan")
        if request.model_request is not None:
            model = request.model_request
            expected = (task.task_id, request.run_id, plan.plan_id, plan.version, task.actor_ref, task.scope)
            actual = (model.task_id, model.run_id, model.plan_id, model.plan_version, model.actor_ref, model.scope)
            if actual != expected or model.step_id not in {step.step_id for step in plan.steps}:
                raise RuntimeIdentityError("ModelRequest identity does not match task, run, and plan")
        resumed = request.checkpoint is not None
        if resumed:
            checkpoint = request.checkpoint
            assert checkpoint is not None
            if (checkpoint.run.run_id != request.run_id or checkpoint.run.task_id != task.task_id
                    or checkpoint.plan.plan_id != plan.plan_id or checkpoint.plan.version != plan.version):
                raise RuntimeIdentityError("checkpoint identity does not match this run request")
            if checkpoint.plan != plan:
                raise RuntimeIdentityError("checkpoint plan payload differs from the supplied plan")
            if checkpoint.run.state.value != "PAUSED":
                raise RuntimePolicyError("only a PAUSED checkpoint can enter the resume path")
            if checkpoint.budget != request.budget:
                raise RuntimePolicyError("resume cannot replace the persisted execution budget")
        return RuntimePreflight(
            task.task_id, request.run_id, plan.plan_id, plan.version,
            tuple(step.step_id for step in plan.steps), task.task_class,
            request.budget.max_steps, resumed,
        )

    def run(self, request: RunRequest, *, evaluation_profile: EvaluationProfile | None = None) -> RunResult:
        preflight = self.preflight(request)
        if request.checkpoint is not None:
            raise RuntimePolicyError("checkpoint resume is not enabled in H010-C")
        if self.context_gateway is None or self.model_gateway is None:
            raise RuntimePolicyError("runtime execution requires injected context and model gateways")
        if len(request.plan.steps) != 1:
            raise RuntimePolicyError("H010-C currently requires exactly one model-backed plan step")
        if request.context_request is None or request.model_request is None:
            raise RuntimePolicyError("H010-C requires both a scoped KEE request and a model request")
        step = request.plan.steps[0]
        if request.context_request.step_id != step.step_id or request.model_request.step_id != step.step_id:
            raise RuntimeIdentityError("context and model requests must target the single plan step")
        labels = {"component": "harness", "task_class": request.task.task_class.value}
        self._emit("run.started", 1, labels)

        context = self.context_gateway.retrieve(request.context_request)
        self._emit("context.items", len(context.items), {"component": "kee"})
        model_request = request.model_request
        expected_refs = tuple(item.knowledge_id for item in context.items)
        if model_request.context_digest != context.context_digest:
            raise RuntimeIdentityError("ModelRequest context_digest does not match retrieved KEE context")
        if model_request.context_refs != expected_refs:
            raise RuntimeIdentityError("ModelRequest context_refs do not match retrieved KEE items")
        expected_messages = context_messages(context)
        actual_messages = tuple(message for message in model_request.messages if message.role.value == "context")
        if actual_messages != expected_messages:
            raise RuntimeIdentityError("ModelRequest context messages do not match retrieved KEE content")

        model_holder: dict[str, ModelGatewayResult] = {}

        def execute_model(_step, _outputs) -> StepExecutionResult:
            result = self.model_gateway.invoke(
                model_request, budget=request.budget, usage=ExecutionUsage(),
            )
            model_holder["result"] = result
            if result.outcome in {ModelOutcome.UNKNOWN, ModelOutcome.PARTIAL}:
                raise UnknownStepOutcome(result.error_code or result.outcome.value)
            if result.outcome is not ModelOutcome.SUCCEEDED or result.response is None:
                raise RuntimeErrorBase(result.error_code or "MODEL_CALL_FAILED")
            response = result.response
            output = response.structured_output if response.structured_output is not None else response.content
            return StepExecutionResult(
                output=output, model_turns=1,
                context_tokens=response.input_tokens + response.output_tokens,
            )

        execution: ExecutionResult | None = None
        error_code: str | None = None
        try:
            execution = self.kernel.execute(
                request.plan, run_id=request.run_id, runner=execute_model,
                budget=request.budget,
            )
            checkpoint = execution.checkpoint
        except Exception as exc:
            error_code = type(exc).__name__
            checkpoint = self.checkpoint_store.load(request.run_id)
            if checkpoint is None:
                raise RuntimeErrorBase("kernel failed before producing a durable checkpoint") from exc

        output = checkpoint.outputs.get(step.step_id)
        report = self.evaluator.evaluate(
            EvaluationInput(checkpoint=checkpoint, output=output, context=context, expected_scope=request.task.scope),
            evaluation_profile or EvaluationProfile(require_context=True),
        )
        recovery = self.recovery_planner.plan(checkpoint, (), report)
        completed = checkpoint.run.state.value == "SUCCEEDED" and report.verdict.value == "accept"
        outcome = "succeeded" if completed else "failed"
        self._emit("evaluation.verdict", 1, {"component": "evaluator", "outcome": report.verdict.value})
        self._emit("run.completed" if completed else "run.failed", 1, {"component": "harness", "outcome": outcome})
        self._emit("recovery.action", 1, {"component": "recovery", "action": recovery.action.value})
        return RunResult(
            preflight=preflight, checkpoint=checkpoint, context=context,
            model_result=model_holder.get("result"), evaluation=report,
            recovery=recovery, completed=completed, error_code=error_code,
        )
