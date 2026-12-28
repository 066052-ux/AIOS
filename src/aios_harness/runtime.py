"""H010 runtime façade and fail-closed preflight validation.

This stage validates the identity and safety envelope before any component is
invoked. Execution composition is introduced in the subsequent H010-C slice.
"""
from __future__ import annotations

from dataclasses import dataclass
from .context import ContextRequest
from .contracts import Plan, SideEffectClass, TaskClass, TaskEnvelope
from .kernel import ExecutionBudget, ExecutionCheckpoint
from .model_gateway import ModelRequest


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
        TaskClass.ANSWER,
        TaskClass.RESEARCH,
        TaskClass.ANALYSIS,
        TaskClass.LEARNING,
        TaskClass.DECISION,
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


class AgentHarnessRuntime:
    """Validates H001–H009 identity bindings before execution is delegated."""

    def __init__(self, *, policy: RuntimePolicy | None = None) -> None:
        self.policy = policy or RuntimePolicy()
        if not isinstance(self.policy, RuntimePolicy):
            raise ValueError("policy must be a RuntimePolicy")

    def preflight(self, request: RunRequest) -> RuntimePreflight:
        if not isinstance(request, RunRequest):
            raise ValueError("request must be a RunRequest")

        task = request.task
        plan = request.plan
        if plan.task_id != task.task_id:
            raise RuntimeIdentityError("plan task_id does not match TaskEnvelope")
        if len(plan.steps) > request.budget.max_steps:
            raise RuntimePolicyError("plan step count exceeds the configured max_steps")
        if task.task_class not in self.policy.allowed_task_classes:
            raise RuntimePolicyError(f"task class is not enabled in this runtime slice: {task.task_class.value}")

        if self.policy.require_read_only_plan:
            if any(step.side_effect_class is not SideEffectClass.NONE for step in plan.steps):
                raise RuntimePolicyError("this runtime slice accepts read-only plans only")
            if plan.required_capabilities:
                raise RuntimePolicyError("tool capabilities are not enabled in the read-only runtime slice")

        if request.context_request is not None:
            context = request.context_request
            expected = (task.task_id, plan.plan_id, plan.version, task.actor_ref, task.scope)
            actual = (context.task_id, context.plan_id, context.plan_version, context.actor_ref, context.scope)
            if actual != expected:
                raise RuntimeIdentityError("ContextRequest identity does not match task and plan")
            if context.step_id not in {step.step_id for step in plan.steps}:
                raise RuntimeIdentityError("ContextRequest step_id is not present in the plan")

        if request.model_request is not None:
            model = request.model_request
            expected = (
                task.task_id, request.run_id, plan.plan_id, plan.version,
                task.actor_ref, task.scope,
            )
            actual = (
                model.task_id, model.run_id, model.plan_id, model.plan_version,
                model.actor_ref, model.scope,
            )
            if actual != expected:
                raise RuntimeIdentityError("ModelRequest identity does not match task, run, and plan")
            if model.step_id not in {step.step_id for step in plan.steps}:
                raise RuntimeIdentityError("ModelRequest step_id is not present in the plan")

        resumed = request.checkpoint is not None
        if resumed:
            checkpoint = request.checkpoint
            assert checkpoint is not None
            if (
                checkpoint.run.run_id != request.run_id
                or checkpoint.run.task_id != task.task_id
                or checkpoint.plan.plan_id != plan.plan_id
                or checkpoint.plan.version != plan.version
            ):
                raise RuntimeIdentityError("checkpoint identity does not match this run request")
            if checkpoint.plan != plan:
                raise RuntimeIdentityError("checkpoint plan payload differs from the supplied plan")
            if checkpoint.run.state.value != "PAUSED":
                raise RuntimePolicyError("only a PAUSED checkpoint can enter the resume path")
            if checkpoint.budget != request.budget:
                raise RuntimePolicyError("resume cannot replace the persisted execution budget")

        return RuntimePreflight(
            task_id=task.task_id,
            run_id=request.run_id,
            plan_id=plan.plan_id,
            plan_version=plan.version,
            step_ids=tuple(step.step_id for step in plan.steps),
            task_class=task.task_class,
            max_steps=request.budget.max_steps,
            resumed=resumed,
        )
