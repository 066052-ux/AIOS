"""Typed, validation-first contracts for the AIOS Agent Harness H001."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, Mapping


class ContractError(ValueError):
    """Raised when a harness contract is structurally invalid."""


class TaskClass(str, Enum):
    ANSWER = "ANSWER"
    RESEARCH = "RESEARCH"
    ANALYSIS = "ANALYSIS"
    DECISION = "DECISION"
    EXECUTION = "EXECUTION"
    LEARNING = "LEARNING"
    EVOLUTION = "EVOLUTION"


class RiskTier(str, Enum):
    LOW = "low"
    MODERATE = "moderate"
    HIGH = "high"
    CRITICAL = "critical"


class SideEffectClass(str, Enum):
    NONE = "none"
    REVERSIBLE = "reversible"
    CONSEQUENTIAL = "consequential"


class ToolOutcome(str, Enum):
    SUCCEEDED = "succeeded"
    REJECTED = "rejected"
    FAILED = "failed"
    UNKNOWN = "unknown"
    PARTIAL = "partial"


class EvidenceStatus(str, Enum):
    VERIFIED = "verified"
    PROVISIONAL = "provisional"
    HYPOTHESIS = "hypothesis"
    CONFLICTED = "conflicted"
    UNKNOWN = "unknown"
    DEPRECATED = "deprecated"


def _required_text(value: object, field_name: str) -> None:
    if not isinstance(value, str) or not value.strip():
        raise ContractError(f"{field_name} must be a non-empty string")


def _string_tuple(value: object, field_name: str) -> tuple[str, ...]:
    if not isinstance(value, (tuple, list)):
        raise ContractError(f"{field_name} must be a list or tuple of strings")
    result = tuple(value)
    if any(not isinstance(item, str) or not item.strip() for item in result):
        raise ContractError(f"{field_name} must contain only non-empty strings")
    if len(set(result)) != len(result):
        raise ContractError(f"{field_name} must not contain duplicates")
    return result


def _aware_datetime(value: object, field_name: str) -> None:
    if not isinstance(value, datetime) or value.tzinfo is None or value.utcoffset() is None:
        raise ContractError(f"{field_name} must be a timezone-aware datetime")


@dataclass(frozen=True)
class TaskEnvelope:
    task_id: str
    actor_ref: str
    scope: str
    objective: str
    task_class: TaskClass
    constraints: tuple[str, ...] = ()
    sensitivity: str = "internal"
    deadline: datetime | None = None
    requested_output: str = "text"

    def __post_init__(self) -> None:
        for name in ("task_id", "actor_ref", "scope", "objective", "sensitivity", "requested_output"):
            _required_text(getattr(self, name), name)
        if not isinstance(self.task_class, TaskClass):
            raise ContractError("task_class must be a TaskClass")
        object.__setattr__(self, "constraints", _string_tuple(self.constraints, "constraints"))
        if self.deadline is not None:
            _aware_datetime(self.deadline, "deadline")


@dataclass(frozen=True)
class PlanStep:
    step_id: str
    kind: str
    input_refs: tuple[str, ...] = ()
    dependencies: tuple[str, ...] = ()
    expected_output_schema: Mapping[str, Any] = field(default_factory=dict)
    required_capability: tuple[str, str] | None = None
    timeout_seconds: float = 30.0
    side_effect_class: SideEffectClass = SideEffectClass.NONE
    retry_policy_ref: str | None = None

    def __post_init__(self) -> None:
        _required_text(self.step_id, "step_id")
        _required_text(self.kind, "kind")
        object.__setattr__(self, "input_refs", _string_tuple(self.input_refs, "input_refs"))
        object.__setattr__(self, "dependencies", _string_tuple(self.dependencies, "dependencies"))
        if self.step_id in self.dependencies:
            raise ContractError("a plan step cannot depend on itself")
        if not isinstance(self.expected_output_schema, Mapping):
            raise ContractError("expected_output_schema must be an object")
        if self.required_capability is not None:
            capability = _string_tuple(self.required_capability, "required_capability")
            if len(capability) != 2:
                raise ContractError("required_capability must contain tool and action")
            object.__setattr__(self, "required_capability", capability)
        if isinstance(self.timeout_seconds, bool) or not isinstance(self.timeout_seconds, (int, float)) or self.timeout_seconds <= 0:
            raise ContractError("timeout_seconds must be a positive number")
        if not isinstance(self.side_effect_class, SideEffectClass):
            raise ContractError("side_effect_class must be a SideEffectClass")
        if self.retry_policy_ref is not None:
            _required_text(self.retry_policy_ref, "retry_policy_ref")


@dataclass(frozen=True)
class Plan:
    plan_id: str
    task_id: str
    version: int
    steps: tuple[PlanStep, ...]
    risk_tier: RiskTier
    required_capabilities: tuple[tuple[str, str], ...] = ()
    acceptance_criteria: tuple[str, ...] = ()
    planner_version: str = "1"

    def __post_init__(self) -> None:
        for name in ("plan_id", "task_id", "planner_version"):
            _required_text(getattr(self, name), name)
        if isinstance(self.version, bool) or not isinstance(self.version, int) or self.version < 1:
            raise ContractError("version must be an integer greater than or equal to 1")
        if not isinstance(self.steps, (tuple, list)) or any(not isinstance(step, PlanStep) for step in self.steps):
            raise ContractError("steps must contain PlanStep objects")
        steps = tuple(self.steps)
        ids = [step.step_id for step in steps]
        if len(set(ids)) != len(ids):
            raise ContractError("plan step IDs must be unique")
        known = set(ids)
        for step in steps:
            unknown = set(step.dependencies) - known
            if unknown:
                raise ContractError(f"step {step.step_id} has unknown dependencies: {sorted(unknown)}")
        object.__setattr__(self, "steps", steps)
        if not isinstance(self.risk_tier, RiskTier):
            raise ContractError("risk_tier must be a RiskTier")
        normalized_caps = []
        for capability in self.required_capabilities:
            pair = _string_tuple(capability, "required_capabilities item")
            if len(pair) != 2:
                raise ContractError("each required capability must contain tool and action")
            normalized_caps.append(pair)
        object.__setattr__(self, "required_capabilities", tuple(normalized_caps))
        object.__setattr__(self, "acceptance_criteria", _string_tuple(self.acceptance_criteria, "acceptance_criteria"))


@dataclass(frozen=True)
class ToolCall:
    call_id: str
    task_id: str
    step_id: str
    tool_name: str
    tool_version: str
    action: str
    arguments: Mapping[str, Any]
    permission_decision_ref: str
    idempotency_key: str | None = None
    approval_ref: str | None = None

    def __post_init__(self) -> None:
        for name in ("call_id", "task_id", "step_id", "tool_name", "tool_version", "action", "permission_decision_ref"):
            _required_text(getattr(self, name), name)
        if not isinstance(self.arguments, Mapping):
            raise ContractError("arguments must be an object")
        if self.idempotency_key is not None:
            _required_text(self.idempotency_key, "idempotency_key")
        if self.approval_ref is not None:
            _required_text(self.approval_ref, "approval_ref")


@dataclass(frozen=True)
class ToolResult:
    call_id: str
    outcome: ToolOutcome
    started_at: datetime
    completed_at: datetime
    retryable: bool
    error_code: str | None = None
    normalized_output_ref: str | None = None
    provider_operation_ref: str | None = None

    def __post_init__(self) -> None:
        _required_text(self.call_id, "call_id")
        if not isinstance(self.outcome, ToolOutcome):
            raise ContractError("outcome must be a ToolOutcome")
        _aware_datetime(self.started_at, "started_at")
        _aware_datetime(self.completed_at, "completed_at")
        if self.completed_at < self.started_at:
            raise ContractError("completed_at cannot precede started_at")
        if not isinstance(self.retryable, bool):
            raise ContractError("retryable must be a boolean")
        for name in ("error_code", "normalized_output_ref", "provider_operation_ref"):
            value = getattr(self, name)
            if value is not None:
                _required_text(value, name)
        if self.outcome in {ToolOutcome.UNKNOWN, ToolOutcome.PARTIAL} and self.retryable:
            raise ContractError("unknown or partial outcomes cannot be marked retryable without reconciliation")


@dataclass(frozen=True)
class EvidenceItem:
    evidence_id: str
    source_ref: str
    retrieved_at: datetime
    claim_or_observation: str
    provenance_chain: tuple[str, ...]
    status: EvidenceStatus
    limitations: tuple[str, ...] = ()
    permitted_use: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        for name in ("evidence_id", "source_ref", "claim_or_observation"):
            _required_text(getattr(self, name), name)
        _aware_datetime(self.retrieved_at, "retrieved_at")
        for name in ("provenance_chain", "limitations", "permitted_use"):
            object.__setattr__(self, name, _string_tuple(getattr(self, name), name))
        if not isinstance(self.status, EvidenceStatus):
            raise ContractError("status must be an EvidenceStatus")
