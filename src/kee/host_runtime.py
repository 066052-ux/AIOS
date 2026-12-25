"""Host-controlled Agent runtime boundary for KEE (M044).

This module coordinates planning, authorization, lifecycle transitions and
verified feedback. It deliberately does not execute arbitrary tools or handlers.
The embedding host owns identity, policy, process isolation and side effects.
"""
from __future__ import annotations

from collections.abc import Callable, Iterable
from typing import Any

from .scheduler import KnowledgeEvolutionScheduler

Authorizer = Callable[[str, str, dict[str, Any] | None], bool]


class HostAuthorizationError(PermissionError):
    """Raised when the embedding host denies an operation."""


class AgentHostRuntime:
    """Policy-enforcing adapter over the existing M040 scheduler.

    Authorization is checked before every state-changing operation. A successful
    start only records the running state; the host must execute its own allowlisted
    handler separately and submit independently verified feedback afterwards.
    """

    def __init__(self, scheduler: KnowledgeEvolutionScheduler, *,
                 authorize: Authorizer):
        if not isinstance(scheduler, KnowledgeEvolutionScheduler):
            raise TypeError("scheduler must be a KnowledgeEvolutionScheduler")
        if not callable(authorize):
            raise TypeError("authorize must be callable")
        self.scheduler = scheduler
        self.authorize = authorize

    def _authorize(self, action: str, actor: str,
                   task: dict[str, Any] | None = None) -> None:
        if not isinstance(actor, str) or not actor.strip():
            raise ValueError("actor must be a non-empty string")
        if self.authorize(action, actor, task) is not True:
            raise HostAuthorizationError(f"host authorization denied: {action}")

    def plan_cycle(self, query: str, records: Iterable[dict[str, Any]], *,
                   actor: str, occurred_at: str, domains: Iterable[str] = (),
                   limit: int = 10, max_tasks: int = 20) -> dict[str, Any]:
        self._authorize("plan_cycle", actor)
        return self.scheduler.plan_cycle(
            query, records, actor=actor, occurred_at=occurred_at,
            domains=domains, limit=limit, max_tasks=max_tasks,
        )

    def approve_task(self, task_id: str, *, expected_task_sha256: str,
                     approver: str, approved_at: str) -> dict[str, Any]:
        item = self.scheduler.store.get_task(task_id)
        if item is None:
            raise KeyError(task_id)
        self._authorize("approve_task", approver, item["task"])
        return self.scheduler.approve_task(
            task_id, expected_task_sha256=expected_task_sha256,
            approver=approver, approved_at=approved_at,
        )

    def start_task(self, task_id: str, *, actor: str, started_at: str,
                   expected_task_sha256: str) -> dict[str, Any]:
        item = self.scheduler.store.get_task(task_id)
        if item is None:
            raise KeyError(task_id)
        self._authorize("start_task", actor, item["task"])
        return self.scheduler.start_task(
            task_id, actor=actor, started_at=started_at,
            expected_task_sha256=expected_task_sha256,
        )

    def record_feedback(self, task_id: str, *, result: Any,
                        verification: dict[str, Any], actor: str,
                        occurred_at: str,
                        knowledge_records: list[dict[str, Any]] | None = None
                        ) -> dict[str, Any]:
        item = self.scheduler.store.get_task(task_id)
        if item is None:
            raise KeyError(task_id)
        self._authorize("record_feedback", actor, item["task"])
        return self.scheduler.record_feedback(
            task_id, result=result, verification=verification,
            actor=actor, occurred_at=occurred_at,
            knowledge_records=knowledge_records,
        )

    def queue(self, *, states: tuple[str, ...] =
              ("proposed", "approved", "running", "interrupted")) -> dict[str, Any]:
        return self.scheduler.queue(states=states)

    def verify_task(self, task_id: str) -> dict[str, Any]:
        return self.scheduler.verify_task(task_id)


__all__ = ["AgentHostRuntime", "HostAuthorizationError", "Authorizer"]
