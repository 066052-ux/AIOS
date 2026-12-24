"""Small deterministic orchestration core; domain reasoning stays in replaceable modules."""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any
import re


class KEEError(ValueError):
    """Raised when a request or knowledge record violates the runtime contract."""


class TaskType(str, Enum):
    ANSWER = "ANSWER"
    RESEARCH = "RESEARCH"
    ANALYSIS = "ANALYSIS"
    DECISION = "DECISION"
    EXECUTION = "EXECUTION"
    LEARNING = "LEARNING"
    EVOLUTION = "EVOLUTION"


@dataclass(frozen=True)
class KEERequest:
    query: str
    task_type: TaskType | None = None
    context: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not isinstance(self.query, str) or not self.query.strip():
            raise KEEError("query must be a non-empty string")
        if not isinstance(self.context, dict):
            raise KEEError("context must be an object")


@dataclass(frozen=True)
class Problem:
    query: str
    task_type: TaskType
    domain_hints: tuple[str, ...]
    constraints: dict[str, Any]


@dataclass(frozen=True)
class PipelineResult:
    status: str
    task_type: str
    problem: dict[str, Any]
    next_actions: tuple[str, ...]
    limitations: tuple[str, ...]


_TASK_PATTERNS: tuple[tuple[TaskType, tuple[str, ...]], ...] = (
    # Intent-specific verbs take precedence over generic retrieval words.
    (TaskType.EVOLUTION, ("evolve", "improve", "优化", "进化", "迭代")),
    (TaskType.DECISION, ("decide", "decision", "决策", "应该选择", "是否值得")),
    (TaskType.EXECUTION, ("execute", "implement", "build", "执行", "开发", "实现", "安装")),
    (TaskType.ANALYSIS, ("analy", "分析", "比较", "拆解")),
    (TaskType.RESEARCH, ("research", "研究", "查资料", "检索")),
    (TaskType.LEARNING, ("learn", "学习", "解释", "教我")),
)


def classify_task(query: str) -> TaskType:
    """Deterministic baseline classifier; explicit task type always takes precedence."""
    q = query.casefold()
    for task, markers in _TASK_PATTERNS:
        if any(marker in q for marker in markers):
            return task
    return TaskType.ANSWER


def structure_problem(request: KEERequest) -> Problem:
    task = request.task_type or classify_task(request.query)
    domains = request.context.get("domains", [])
    if not isinstance(domains, list) or not all(isinstance(x, str) for x in domains):
        raise KEEError("context.domains must be a list of strings")
    constraints = request.context.get("constraints", {})
    if not isinstance(constraints, dict):
        raise KEEError("context.constraints must be an object")
    return Problem(
        query=request.query.strip(),
        task_type=task,
        domain_hints=tuple(dict.fromkeys(x.strip() for x in domains if x.strip())),
        constraints=constraints,
    )


def validate_knowledge_record(record: dict[str, Any]) -> list[str]:
    """Validate the runtime's essential subset of schemas/knowledge.schema.json."""
    errors: list[str] = []
    required = ("id", "type", "content", "status", "provenance", "created_at", "schema_version")
    for key in required:
        if key not in record:
            errors.append(f"missing required field: {key}")
    allowed_types = {"fact", "formula", "model", "law", "hypothesis", "inference", "decision_rule", "source"}
    allowed_status = {"verified", "provisional", "hypothesis", "conflicted", "unknown", "deprecated"}
    if "type" in record and record["type"] not in allowed_types:
        errors.append("type is not a supported knowledge type")
    if "status" in record and record["status"] not in allowed_status:
        errors.append("status is not a supported knowledge status")
    if "id" in record and (not isinstance(record["id"], str) or not record["id"].strip()):
        errors.append("id must be a non-empty string")
    if "provenance" in record:
        provenance = record["provenance"]
        if not isinstance(provenance, list) or not provenance:
            errors.append("provenance must be a non-empty list")
        elif any(not isinstance(x, dict) or not x.get("source_id") or not x.get("claim_or_support") for x in provenance):
            errors.append("each provenance item requires source_id and claim_or_support")
    return errors


class KEEEngine:
    """MVP orchestrator. It structures and routes; it does not fabricate research."""

    def run(self, request: KEERequest) -> PipelineResult:
        problem = structure_problem(request)
        action_map = {
            TaskType.ANSWER: ("retrieve_relevant_knowledge", "validate_claims", "compose_answer"),
            TaskType.RESEARCH: ("plan_sources", "retrieve_evidence", "assess_provenance", "synthesize_findings"),
            TaskType.ANALYSIS: ("structure_variables", "retrieve_models", "compare_explanations", "validate_inferences"),
            TaskType.DECISION: ("define_objective", "identify_constraints", "compare_options", "test_sensitivity"),
            TaskType.EXECUTION: ("resolve_requirements", "create_execution_plan", "check_permissions", "execute_with_audit"),
            TaskType.LEARNING: ("identify_learning_objectives", "retrieve_material", "test_understanding", "record_feedback"),
            TaskType.EVOLUTION: ("identify_measured_failure", "propose_change", "run_regression_suite", "require_approval"),
        }
        return PipelineResult(
            status="structured",
            task_type=problem.task_type.value,
            problem={
                "query": problem.query,
                "domain_hints": list(problem.domain_hints),
                "constraints": problem.constraints,
            },
            next_actions=action_map[problem.task_type],
            limitations=(
                "MVP only structures and routes tasks; it does not yet perform external retrieval or scientific discovery.",
                "Task classification is a deterministic baseline and may be overridden with an explicit task_type.",
            ),
        )
