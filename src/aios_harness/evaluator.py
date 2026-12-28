"""Deterministic acceptance evaluation and safe recovery planning (H006)."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Mapping

from .contracts import EvidenceStatus, SideEffectClass, ToolOutcome
from .context import ContextEnvelope
from .kernel import ExecutionCheckpoint
from .state import RunState, StepState


class EvaluationError(RuntimeError):
    pass


class EvaluationVerdict(str, Enum):
    ACCEPT = "accept"
    REVIEW = "review"
    REJECT = "reject"


class FindingSeverity(str, Enum):
    INFO = "info"
    WARNING = "warning"
    FAILURE = "failure"


class RecoveryAction(str, Enum):
    NO_ACTION = "no_action"
    RETRY_READ_ONLY = "retry_read_only"
    RECONCILE_SIDE_EFFECT = "reconcile_side_effect"
    RESUME_PAUSED_RUN = "resume_paused_run"
    REQUEST_HUMAN_REVIEW = "request_human_review"


@dataclass(frozen=True)
class EvaluationProfile:
    required_output_fields: tuple[str, ...] = ()
    require_output_non_empty: bool = True
    require_context: bool = False
    minimum_verified_items: int = 0
    required_statuses_present: tuple[EvidenceStatus, ...] = ()
    reject_conflicted_knowledge: bool = False
    require_citations: bool = False
    minimum_citations: int = 0
    max_unknown_side_effects: int = 0
    max_failed_readonly_tools: int = 0
    require_successful_run: bool = True

    def __post_init__(self) -> None:
        fields = tuple(self.required_output_fields)
        if any(not isinstance(x, str) or not x.strip() for x in fields):
            raise ValueError("required_output_fields must contain non-empty strings")
        if len(set(fields)) != len(fields):
            raise ValueError("required_output_fields must be unique")
        statuses = tuple(self.required_statuses_present)
        if any(not isinstance(x, EvidenceStatus) for x in statuses):
            raise ValueError("required_statuses_present must contain EvidenceStatus values")
        if len(set(statuses)) != len(statuses):
            raise ValueError("required_statuses_present must be unique")
        for name in (
            "minimum_verified_items", "minimum_citations",
            "max_unknown_side_effects", "max_failed_readonly_tools",
        ):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                raise ValueError(f"{name} must be a non-negative integer")
        for name in (
            "require_output_non_empty", "require_context",
            "reject_conflicted_knowledge", "require_citations", "require_successful_run",
        ):
            if not isinstance(getattr(self, name), bool):
                raise ValueError(f"{name} must be a boolean")
        if self.require_citations and self.minimum_citations < 1:
            raise ValueError("require_citations requires minimum_citations >= 1")
        if self.minimum_citations > 0 and not self.require_citations:
            raise ValueError("minimum_citations requires require_citations=True")
        object.__setattr__(self, "required_output_fields", fields)
        object.__setattr__(self, "required_statuses_present", statuses)


@dataclass(frozen=True)
class ToolExecutionObservation:
    call_id: str
    side_effect_class: SideEffectClass
    outcome: ToolOutcome
    retryable: bool = False
    attempt_count: int = 1
    max_attempts: int = 1

    def __post_init__(self) -> None:
        if not isinstance(self.call_id, str) or not self.call_id.strip():
            raise ValueError("call_id must be a non-empty string")
        if not isinstance(self.side_effect_class, SideEffectClass):
            raise ValueError("side_effect_class must be a SideEffectClass")
        if not isinstance(self.outcome, ToolOutcome):
            raise ValueError("outcome must be a ToolOutcome")
        if not isinstance(self.retryable, bool):
            raise ValueError("retryable must be a boolean")
        for name in ("attempt_count", "max_attempts"):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int) or value < 1:
                raise ValueError(f"{name} must be a positive integer")
        if self.attempt_count > self.max_attempts:
            raise ValueError("attempt_count cannot exceed max_attempts")
        if self.outcome in {ToolOutcome.UNKNOWN, ToolOutcome.PARTIAL} and self.retryable:
            raise ValueError("UNKNOWN/PARTIAL observations cannot be retryable")
        if self.side_effect_class is not SideEffectClass.NONE and self.retryable:
            raise ValueError("side-effecting observations cannot be retryable")


@dataclass(frozen=True)
class EvaluationInput:
    checkpoint: ExecutionCheckpoint
    output: Any
    context: ContextEnvelope | None = None
    tool_observations: tuple[ToolExecutionObservation, ...] = ()
    output_source_refs: tuple[str, ...] = ()
    expected_scope: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.checkpoint, ExecutionCheckpoint):
            raise ValueError("checkpoint must be an ExecutionCheckpoint")
        if self.context is not None and not isinstance(self.context, ContextEnvelope):
            raise ValueError("context must be a ContextEnvelope")
        observations = tuple(self.tool_observations)
        if any(not isinstance(x, ToolExecutionObservation) for x in observations):
            raise ValueError("tool_observations must contain ToolExecutionObservation objects")
        if self.expected_scope is not None and (not isinstance(self.expected_scope, str) or not self.expected_scope.strip()):
            raise ValueError("expected_scope must be a non-empty string when supplied")
        source_refs = tuple(self.output_source_refs)
        if any(not isinstance(x, str) or not x.strip() for x in source_refs):
            raise ValueError("output_source_refs must contain non-empty strings")
        if len(set(source_refs)) != len(source_refs):
            raise ValueError("output_source_refs must be unique")
        object.__setattr__(self, "tool_observations", observations)
        object.__setattr__(self, "output_source_refs", source_refs)


@dataclass(frozen=True)
class EvaluationFinding:
    severity: FindingSeverity
    code: str
    message: str
    related_refs: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if not isinstance(self.severity, FindingSeverity):
            raise ValueError("severity must be a FindingSeverity")
        for name in ("code", "message"):
            value = getattr(self, name)
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"{name} must be a non-empty string")
        refs = tuple(self.related_refs)
        if any(not isinstance(x, str) or not x.strip() for x in refs):
            raise ValueError("related_refs must contain non-empty strings")
        object.__setattr__(self, "related_refs", refs)


@dataclass(frozen=True)
class EvaluationReport:
    run_id: str
    plan_id: str
    plan_version: int
    verdict: EvaluationVerdict
    findings: tuple[EvaluationFinding, ...]
    evaluated_at: datetime

    def __post_init__(self) -> None:
        for name in ("run_id", "plan_id"):
            value = getattr(self, name)
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"{name} must be a non-empty string")
        if isinstance(self.plan_version, bool) or not isinstance(self.plan_version, int) or self.plan_version < 1:
            raise ValueError("plan_version must be a positive integer")
        if not isinstance(self.verdict, EvaluationVerdict):
            raise ValueError("verdict must be an EvaluationVerdict")
        findings = tuple(self.findings)
        if any(not isinstance(x, EvaluationFinding) for x in findings):
            raise ValueError("findings must contain EvaluationFinding objects")
        object.__setattr__(self, "findings", findings)
        if not isinstance(self.evaluated_at, datetime) or self.evaluated_at.tzinfo is None or self.evaluated_at.utcoffset() is None:
            raise ValueError("evaluated_at must be timezone-aware")


@dataclass(frozen=True)
class RecoveryPlan:
    action: RecoveryAction
    reason_code: str
    related_refs: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if not isinstance(self.action, RecoveryAction):
            raise ValueError("action must be a RecoveryAction")
        if not isinstance(self.reason_code, str) or not self.reason_code.strip():
            raise ValueError("reason_code must be a non-empty string")
        refs = tuple(self.related_refs)
        if any(not isinstance(x, str) or not x.strip() for x in refs):
            raise ValueError("related_refs must contain non-empty strings")
        object.__setattr__(self, "related_refs", refs)


class DeterministicEvaluator:
    """Evaluates run integrity, output contract, KEE provenance, and tool outcomes."""

    def evaluate(
        self,
        evaluation_input: EvaluationInput,
        profile: EvaluationProfile | None = None,
        *,
        at: datetime | None = None,
    ) -> EvaluationReport:
        if not isinstance(evaluation_input, EvaluationInput):
            raise ValueError("evaluation_input must be an EvaluationInput")
        policy = profile or EvaluationProfile()
        if not isinstance(policy, EvaluationProfile):
            raise ValueError("profile must be an EvaluationProfile")
        now = at or datetime.now(timezone.utc)
        if not isinstance(now, datetime) or now.tzinfo is None or now.utcoffset() is None:
            raise ValueError("at must be timezone-aware")

        checkpoint = evaluation_input.checkpoint
        findings: list[EvaluationFinding] = []

        def add(severity: FindingSeverity, code: str, message: str, refs: tuple[str, ...] = ()) -> None:
            findings.append(EvaluationFinding(severity, code, message, refs))

        if policy.require_successful_run and checkpoint.run.state is not RunState.SUCCEEDED:
            severity = FindingSeverity.WARNING if checkpoint.run.state is RunState.PAUSED else FindingSeverity.FAILURE
            add(severity, "RUN_NOT_SUCCEEDED", f"run state is {checkpoint.run.state.value}", (checkpoint.run.run_id,))
        if checkpoint.run.state is RunState.PAUSED:
            incomplete = tuple(
                record.step_id for record in checkpoint.steps
                if record.state not in {StepState.SUCCEEDED, StepState.PENDING, StepState.READY}
            )
        else:
            incomplete = tuple(
                record.step_id for record in checkpoint.steps if record.state is not StepState.SUCCEEDED
            )
        if incomplete:
            add(FindingSeverity.FAILURE, "INCOMPLETE_STEPS", "one or more plan steps are not successful", incomplete)

        usage = checkpoint.usage
        budget = checkpoint.budget
        if (
            usage.steps_started > budget.max_steps
            or usage.model_turns > budget.max_model_turns
            or usage.tool_calls > budget.max_tool_calls
            or usage.context_tokens > budget.max_context_tokens
            or usage.artifacts > budget.max_artifacts
            or usage.artifact_bytes > budget.max_artifact_bytes
            or usage.elapsed_seconds > budget.max_wall_clock_seconds
        ):
            add(FindingSeverity.FAILURE, "BUDGET_EXCEEDED", "recorded execution usage exceeds its persisted budget")

        output = evaluation_input.output
        if policy.require_output_non_empty:
            if output is None or output == "" or output == {} or output == []:
                add(FindingSeverity.FAILURE, "EMPTY_OUTPUT", "task output is empty")
        if policy.required_output_fields:
            if not isinstance(output, Mapping):
                add(FindingSeverity.FAILURE, "OUTPUT_SCHEMA_TYPE", "output must be an object for required fields")
            else:
                missing = tuple(field for field in policy.required_output_fields if field not in output)
                if missing:
                    add(FindingSeverity.FAILURE, "OUTPUT_FIELDS_MISSING", "required output fields are missing", missing)

        context = evaluation_input.context
        if context is None:
            if policy.require_context or policy.minimum_verified_items or policy.required_statuses_present or policy.require_citations:
                add(FindingSeverity.FAILURE, "CONTEXT_REQUIRED", "evaluation profile requires KEE context")
        else:
            if evaluation_input.expected_scope is not None and context.scope != evaluation_input.expected_scope:
                add(FindingSeverity.FAILURE, "CONTEXT_SCOPE_MISMATCH", "context envelope is outside the expected authorization scope")
            if (
                context.task_id != checkpoint.plan.task_id
                or context.plan_id != checkpoint.plan.plan_id
                or context.plan_version != checkpoint.plan.version
            ):
                add(FindingSeverity.FAILURE, "CONTEXT_PLAN_BINDING_MISMATCH", "context envelope does not bind to this task and plan version")
            verified = tuple(item for item in context.items if item.epistemic_status is EvidenceStatus.VERIFIED)
            if len(verified) < policy.minimum_verified_items:
                add(FindingSeverity.FAILURE, "VERIFIED_EVIDENCE_INSUFFICIENT", "verified knowledge item count is below the required minimum")
            present = {item.epistemic_status for item in context.items}
            missing_statuses = tuple(
                status.value for status in policy.required_statuses_present if status not in present
            )
            if missing_statuses:
                add(FindingSeverity.FAILURE, "EPISTEMIC_STATES_MISSING", "required epistemic states are absent", missing_statuses)
            if policy.reject_conflicted_knowledge and any(
                item.epistemic_status is EvidenceStatus.CONFLICTED for item in context.items
            ):
                add(FindingSeverity.FAILURE, "CONFLICTED_KNOWLEDGE_PRESENT", "conflicted knowledge is disallowed by this profile")
            available_sources = {
                source.source_ref for item in context.items for source in item.source_refs
            }
            used_sources = set(evaluation_input.output_source_refs)
            if not used_sources.issubset(available_sources):
                add(FindingSeverity.FAILURE, "UNKNOWN_OUTPUT_CITATION", "output cites sources absent from the scoped KEE context", tuple(sorted(used_sources - available_sources)))
            if policy.require_citations and len(used_sources) < policy.minimum_citations:
                add(FindingSeverity.FAILURE, "CITATIONS_INSUFFICIENT", "output does not cite enough scoped sources")

        unknown_side_effects = tuple(
            observation.call_id for observation in evaluation_input.tool_observations
            if observation.side_effect_class is not SideEffectClass.NONE
            and observation.outcome in {ToolOutcome.UNKNOWN, ToolOutcome.PARTIAL}
        )
        if len(unknown_side_effects) > policy.max_unknown_side_effects:
            add(FindingSeverity.WARNING, "UNKNOWN_SIDE_EFFECT_OUTCOME", "side-effect outcome requires reconciliation before further execution", unknown_side_effects)

        failed_readonly = tuple(
            observation.call_id for observation in evaluation_input.tool_observations
            if observation.side_effect_class is SideEffectClass.NONE
            and observation.outcome is ToolOutcome.FAILED
        )
        if len(failed_readonly) > policy.max_failed_readonly_tools:
            retryable = all(
                observation.retryable
                for observation in evaluation_input.tool_observations
                if observation.call_id in failed_readonly
            )
            severity = FindingSeverity.WARNING if retryable else FindingSeverity.FAILURE
            add(severity, "READONLY_TOOL_FAILURE", "read-only tool failures remain unresolved", failed_readonly)

        if any(
            observation.side_effect_class is not SideEffectClass.NONE and observation.retryable
            for observation in evaluation_input.tool_observations
        ):
            add(FindingSeverity.FAILURE, "UNSAFE_SIDE_EFFECT_RETRY", "side-effecting tool outcome must never be marked retryable")

        if any(f.severity is FindingSeverity.FAILURE for f in findings):
            verdict = EvaluationVerdict.REJECT
        elif any(f.severity is FindingSeverity.WARNING for f in findings):
            verdict = EvaluationVerdict.REVIEW
        else:
            verdict = EvaluationVerdict.ACCEPT
            add(FindingSeverity.INFO, "ACCEPTED", "execution and output satisfy the selected evaluation profile")

        return EvaluationReport(
            run_id=checkpoint.run.run_id,
            plan_id=checkpoint.plan.plan_id,
            plan_version=checkpoint.plan.version,
            verdict=verdict,
            findings=tuple(findings),
            evaluated_at=now,
        )


class RecoveryPlanner:
    """Produces a safe next-action recommendation; it never executes recovery."""

    def plan(
        self,
        checkpoint: ExecutionCheckpoint,
        observations: tuple[ToolExecutionObservation, ...],
        report: EvaluationReport,
    ) -> RecoveryPlan:
        if not isinstance(checkpoint, ExecutionCheckpoint):
            raise ValueError("checkpoint must be an ExecutionCheckpoint")
        observations = tuple(observations)
        if any(not isinstance(x, ToolExecutionObservation) for x in observations):
            raise ValueError("observations must contain ToolExecutionObservation objects")
        if not isinstance(report, EvaluationReport):
            raise ValueError("report must be an EvaluationReport")

        uncertain = tuple(
            observation.call_id for observation in observations
            if observation.side_effect_class is not SideEffectClass.NONE
            and observation.outcome in {ToolOutcome.UNKNOWN, ToolOutcome.PARTIAL}
        )
        if uncertain:
            return RecoveryPlan(
                RecoveryAction.RECONCILE_SIDE_EFFECT,
                "UNKNOWN_SIDE_EFFECT_REQUIRES_RECONCILIATION",
                uncertain,
            )

        hard_failures = tuple(
            finding.code for finding in report.findings
            if finding.severity is FindingSeverity.FAILURE
            and finding.code not in {"RUN_NOT_SUCCEEDED", "INCOMPLETE_STEPS"}
        )
        if hard_failures:
            return RecoveryPlan(
                RecoveryAction.REQUEST_HUMAN_REVIEW,
                "EVALUATION_HAS_HARD_FAILURES",
                hard_failures,
            )
        if checkpoint.run.state is RunState.PAUSED and any(
            finding.code == "INCOMPLETE_STEPS" for finding in report.findings
        ):
            return RecoveryPlan(
                RecoveryAction.REQUEST_HUMAN_REVIEW,
                "PAUSED_RUN_HAS_FAILED_OR_UNSAFE_STEP_STATE",
                (checkpoint.run.run_id,),
            )

        failed_readonly = tuple(
            observation for observation in observations
            if observation.side_effect_class is SideEffectClass.NONE
            and observation.outcome is ToolOutcome.FAILED
        )
        retryable = tuple(
            observation.call_id for observation in failed_readonly
            if observation.retryable and observation.attempt_count < observation.max_attempts
        )
        if failed_readonly and len(retryable) == len(failed_readonly):
            return RecoveryPlan(
                RecoveryAction.RETRY_READ_ONLY,
                "BOUNDED_READONLY_RETRY_AVAILABLE",
                retryable,
            )

        if checkpoint.run.state is RunState.PAUSED:
            return RecoveryPlan(
                RecoveryAction.RESUME_PAUSED_RUN,
                "COOPERATIVE_PAUSE_CAN_RESUME",
                (checkpoint.run.run_id,),
            )
        if checkpoint.run.state is RunState.CANCELLED:
            return RecoveryPlan(RecoveryAction.NO_ACTION, "RUN_ALREADY_CANCELLED", (checkpoint.run.run_id,))
        if checkpoint.run.state is RunState.SUCCEEDED and report.verdict is EvaluationVerdict.ACCEPT:
            return RecoveryPlan(RecoveryAction.NO_ACTION, "NO_RECOVERY_REQUIRED")
        return RecoveryPlan(
            RecoveryAction.REQUEST_HUMAN_REVIEW,
            "NO_AUTOMATICALLY_SAFE_RECOVERY",
            (checkpoint.run.run_id,),
        )
