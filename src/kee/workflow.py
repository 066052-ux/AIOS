"""Unified, plan-only knowledge-evolution workflow (M037)."""
from __future__ import annotations

from hashlib import sha256
import json
from typing import Any, Iterable

from .discovery_engine import discover_knowledge
from .discovery_evaluation import evaluate_discovery_run
from .task_planner import plan_next_tasks

ALGORITHM_VERSION = "0.37.0"

_ACTION_POLICY = {
    "investigate_stage_failure": ("research", "read_only"),
    "collect_stage_report": ("report_collection", "read_only"),
    "expand_knowledge_retrieval": ("knowledge_read", "read_only"),
    "repair_run_provenance": ("provenance_read", "read_only"),
    "review_evidence_conflicts": ("human_review", "human_only"),
    "investigate_research_gap": ("research", "read_only"),
    "review_evaluation_failure": ("human_review", "human_only"),
}


def _digest(value: Any) -> str:
    raw = json.dumps(value, ensure_ascii=False, sort_keys=True,
                     separators=(",", ":"), allow_nan=False)
    return sha256(raw.encode("utf-8")).hexdigest()


def run_knowledge_evolution_workflow(
    query: str,
    records: Iterable[dict[str, Any]],
    *,
    domains: Iterable[str] = (),
    limit: int = 10,
    max_tasks: int = 20,
) -> dict[str, Any]:
    """Run discovery, evaluate its artifact, and produce non-executable plans.

    No handlers, external tools, network calls, writes, or task execution are
    performed. The returned execution plans are proposals for a host to review.
    """
    record_list = list(records)
    domain_list = list(domains)
    discovery = discover_knowledge(
        query, record_list, domains=domain_list, limit=limit
    )
    evaluation = evaluate_discovery_run(discovery)
    planning = plan_next_tasks(evaluation, discovery, max_tasks=max_tasks)

    plans = []
    for task in planning["tasks"]:
        capability, permission = _ACTION_POLICY.get(
            task["action"], ("manual_review", "human_only")
        )
        plan = {
            "plan_id": "plan-" + _digest(task)[:16],
            "task_id": task["task_id"],
            "action": task["action"],
            "required_capability": capability,
            "permission_class": permission,
            "preconditions": [
                "宿主重新验证任务及输入指纹",
                "宿主确认当前用户和资源权限",
            ],
            "approval_required": True,
            "execution_mode": "plan_only",
            "idempotency_key": _digest({
                "task_id": task["task_id"],
                "task_sha256": _digest(task),
            }),
            "task_sha256": _digest(task),
            "verification_required": True,
            "rollback": "执行前由宿主定义；本计划不执行任何副作用",
            "status": "proposed",
        }
        plans.append(plan)

    return {
        "status": "workflow_completed" if discovery["status"] == "completed" else "workflow_qualified",
        "algorithm_version": ALGORITHM_VERSION,
        "query": query.strip(),
        "discovery": discovery,
        "evaluation": evaluation,
        "planning": planning,
        "execution_plans": plans,
        "execution": {
            "status": "not_executed",
            "mode": "plan_only",
            "handler_invocations": 0,
            "external_side_effects_requested": False,
        },
        "trace": {
            "input_sha256": _digest({
                "query": query.strip(), "domains": domain_list,
                "records": record_list, "limit": limit, "max_tasks": max_tasks,
            }),
            "discovery_sha256": _digest(discovery),
            "evaluation_sha256": _digest(evaluation),
            "planning_sha256": _digest(planning),
        },
        "limitations": [
            "本工作流只编排本地确定性模块，不是自主智能体，不联网、不调用外部工具。",
            "执行计划仅供宿主审查；本版本绝不调用M036执行器或任何handler。",
            "required_capability是宿主能力标签，不构成权限授予。",
            "所有计划均需宿主重新校验输入、权限、审批、幂等性、结果验证和回滚策略。",
            "评估报告缺失的阶段仍标记not_provided，不得解释为成功。",
            "本工作流不修改知识记录、不解决证据冲突、不升级verified状态。",
        ],
    }
