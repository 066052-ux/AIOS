"""Deterministic, review-gated next-task planning from KEE evaluation artifacts (M035)."""
from __future__ import annotations
from hashlib import sha256
import json
from typing import Any

ALGORITHM_VERSION = "0.35.0"
_PRIORITY = {"critical": 0, "high": 1, "normal": 2, "low": 3}

def _digest(value: Any) -> str:
    raw = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)
    return sha256(raw.encode("utf-8")).hexdigest()

def _task(action: str, title: str, reason: str, priority: str, source: str, *, human: bool = True) -> dict[str, Any]:
    payload = {"action": action, "title": title, "reason": reason, "priority": priority, "source": source}
    return {
        "task_id": "task-" + _digest(payload)[:16],
        **payload,
        "status": "proposed",
        "requires_human_review": human,
        "execution": "not_executed",
    }

def plan_next_tasks(evaluation_report: dict[str, Any], discovery_report: dict[str, Any], *, max_tasks: int = 20) -> dict[str, Any]:
    """Create deterministic proposed tasks; this planner never executes or mutates KEE state."""
    if not isinstance(evaluation_report, dict):
        raise ValueError("evaluation_report must be an object")
    if not isinstance(discovery_report, dict):
        raise ValueError("discovery_report must be an object")
    if not isinstance(max_tasks, int) or isinstance(max_tasks, bool) or not 1 <= max_tasks <= 100:
        raise ValueError("max_tasks must be an integer between 1 and 100")

    candidates: list[dict[str, Any]] = []
    sections = evaluation_report.get("sections", [])
    if not isinstance(sections, list):
        raise ValueError("evaluation_report.sections must be a list")
    for section in sections:
        if not isinstance(section, dict):
            continue
        name, status = str(section.get("name", "unknown")), section.get("status")
        if status in {"failed", "error", "integrity_failure", "invalid_input"}:
            candidates.append(_task("investigate_stage_failure", f"排查阶段失败：{name}",
                                    f"阶段状态为 {status}；先检查错误与输入，不自动重跑。", "critical", name))
        elif status == "not_provided":
            candidates.append(_task("collect_stage_report", f"补齐阶段报告：{name}",
                                    "该阶段报告缺失，当前无法判断是否成功或适用。", "normal", name))
    metrics = evaluation_report.get("metrics", {})
    if isinstance(metrics, dict):
        if metrics.get("retrieved_record_count") == 0:
            candidates.append(_task("expand_knowledge_retrieval", "扩展知识检索覆盖",
                                    "本次检索没有返回记录；检查查询表达、领域过滤及知识目录覆盖。", "high", "retrieval"))
        if metrics.get("trace_input_fingerprint_present") is False:
            candidates.append(_task("repair_run_provenance", "补齐运行溯源指纹",
                                    "缺少有效输入指纹，需恢复可复现的输入快照。", "high", "trace"))
        if isinstance(metrics.get("conflict_count"), int) and metrics["conflict_count"] > 0:
            candidates.append(_task("review_evidence_conflicts", "人工复核证据冲突",
                                    f"检测到 {metrics['conflict_count']} 项显式冲突；不得自动裁决。", "critical", "conflicts"))
    gaps = discovery_report.get("research_gaps", [])
    if isinstance(gaps, list):
        for index, gap in enumerate(gaps):
            if isinstance(gap, str) and gap.strip():
                candidates.append(_task("investigate_research_gap", f"调查研究缺口 {index + 1}",
                                        gap.strip(), "normal", f"gap:{_digest(gap)[:12]}"))
    if evaluation_report.get("status") == "evaluation_failed" and not candidates:
        candidates.append(_task("review_evaluation_failure", "复核评估失败原因",
                                "评估报告整体失败，但没有可定位的阶段任务。", "high", "evaluation"))
    # Deduplicate by stable task identity and prioritize deterministically.
    unique = {item["task_id"]: item for item in candidates}
    ordered = sorted(unique.values(), key=lambda item: (_PRIORITY[item["priority"]], item["action"], item["task_id"]))
    selected = ordered[:max_tasks]
    return {
        "status": "tasks_proposed" if selected else "no_action_indicated",
        "algorithm_version": ALGORITHM_VERSION,
        "task_count": len(selected),
        "omitted_task_count": max(0, len(ordered) - len(selected)),
        "tasks": selected,
        "source_fingerprints": {
            "evaluation_report_sha256": _digest(evaluation_report),
            "discovery_report_sha256": _digest(discovery_report),
        },
        "limitations": [
            "任务由显式报告字段和固定规则生成，不是自主智能体执行结果。",
            "所有任务仅为proposed；本模块不执行工具、网络搜索、代码修改或知识更新。",
            "优先级是规则排序，不代表概率、损失估计或业务价值评分。",
            "研究缺口文本原样保留为调查理由，不推断缺口背后的事实。",
            "任务完成、审批、依赖关系和调度由宿主工作流负责。",
        ],
    }
