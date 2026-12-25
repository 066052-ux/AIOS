"""Approval-gated task dispatch with host-supplied handlers (M036)."""
from __future__ import annotations
from hashlib import sha256
import json
from typing import Any, Callable

ALGORITHM_VERSION = "0.36.0"

def _canonical(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)

def task_fingerprint(task: dict[str, Any]) -> str:
    if not isinstance(task, dict):
        raise ValueError("task must be an object")
    return sha256(_canonical(task).encode("utf-8")).hexdigest()

def execute_approved_tasks(
    tasks: list[dict[str, Any]],
    approvals: dict[str, dict[str, Any]],
    handlers: dict[str, Callable[[dict[str, Any]], Any]],
    *,
    executor_id: str,
    executed_at: str,
    max_executions: int = 10,
) -> dict[str, Any]:
    """Dispatch only explicitly approved, unchanged proposed tasks.

    The host owns handler implementations, authorization, durable audit storage,
    idempotency across processes, and external side-effect compensation.
    """
    if not isinstance(tasks, list):
        raise ValueError("tasks must be a list")
    if not isinstance(approvals, dict):
        raise ValueError("approvals must be an object")
    if not isinstance(handlers, dict):
        raise ValueError("handlers must be an object")
    if not isinstance(executor_id, str) or not executor_id.strip():
        raise ValueError("executor_id must be a non-empty string")
    if not isinstance(executed_at, str) or not executed_at.strip():
        raise ValueError("executed_at must be a non-empty string")
    if not isinstance(max_executions, int) or isinstance(max_executions, bool) or not 1 <= max_executions <= 100:
        raise ValueError("max_executions must be an integer between 1 and 100")

    seen: set[str] = set()
    results: list[dict[str, Any]] = []
    dispatched = 0
    for task in tasks:
        if not isinstance(task, dict):
            raise ValueError("each task must be an object")
        task_id = task.get("task_id")
        if not isinstance(task_id, str) or not task_id:
            raise ValueError("each task requires task_id")
        if task_id in seen:
            results.append({"task_id": task_id, "status": "rejected", "reason": "duplicate_task_id"})
            continue
        seen.add(task_id)
        if task.get("status") != "proposed" or task.get("execution") != "not_executed":
            results.append({"task_id": task_id, "status": "rejected", "reason": "task_not_pending"})
            continue
        approval = approvals.get(task_id)
        if not isinstance(approval, dict) or approval.get("approved") is not True:
            results.append({"task_id": task_id, "status": "blocked", "reason": "explicit_approval_missing"})
            continue
        approver = approval.get("approver")
        approved_at = approval.get("approved_at")
        if not isinstance(approver, str) or not approver.strip() or not isinstance(approved_at, str) or not approved_at.strip():
            results.append({"task_id": task_id, "status": "blocked", "reason": "approval_audit_fields_missing"})
            continue
        fingerprint = task_fingerprint(task)
        if approval.get("task_sha256") != fingerprint:
            results.append({"task_id": task_id, "status": "blocked", "reason": "approval_fingerprint_mismatch"})
            continue
        action = task.get("action")
        handler = handlers.get(action) if isinstance(action, str) else None
        if not callable(handler):
            results.append({"task_id": task_id, "status": "blocked", "reason": "no_host_handler_registered"})
            continue
        if dispatched >= max_executions:
            results.append({"task_id": task_id, "status": "deferred", "reason": "execution_limit_reached"})
            continue
        dispatched += 1
        try:
            output = handler(dict(task))
            # Require JSON-safe results for reproducible audit records.
            encoded_output = _canonical(output)
            result = {"task_id": task_id, "status": "executed", "action": action,
                      "task_sha256": fingerprint, "approval": {"approver": approver, "approved_at": approved_at},
                      "executor_id": executor_id, "executed_at": executed_at,
                      "output": json.loads(encoded_output)}
        except Exception as exc:  # record failure; never auto-retry
            result = {"task_id": task_id, "status": "execution_failed", "action": action,
                      "task_sha256": fingerprint, "approval": {"approver": approver, "approved_at": approved_at},
                      "executor_id": executor_id, "executed_at": executed_at,
                      "error_type": type(exc).__name__, "error": str(exc)}
        results.append(result)
    counts = {status: sum(1 for item in results if item["status"] == status)
              for status in ("executed", "execution_failed", "blocked", "rejected", "deferred")}
    return {"status": "completed" if not counts["execution_failed"] else "completed_with_failures",
            "algorithm_version": ALGORITHM_VERSION, "executor_id": executor_id,
            "executed_at": executed_at, "counts": counts, "results": results,
            "limitations": [
                "仅执行经显式审批且指纹完全匹配的任务；审批不等于授权某个具体外部系统，宿主仍须实施权限校验。",
                "仅调用宿主传入的handlers，不执行任务文本、动态代码、shell命令或任意插件。",
                "本次调用内拒绝重复task_id；跨进程幂等、持久化审计、重试和补偿由宿主负责。",
                "handler可能产生外部副作用；调用方必须限制handler能力并自行提供事务或补偿策略。",
                "执行结果不自动标记原任务完成，也不修改知识状态。",
            ]}
