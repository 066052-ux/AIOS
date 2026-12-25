"""Durable orchestration facade for KEE plan, approval, execution and feedback (M040)."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Iterable

from .feedback import record_task_feedback
from .task_executor import task_fingerprint
from .workflow import run_knowledge_evolution_workflow

ALGORITHM_VERSION = "0.40.0"


class KnowledgeEvolutionScheduler:
    """Coordinate deterministic plans with durable task lifecycle state.

    This scheduler does not execute handlers or grant permissions. The host
    must perform authorization and external execution, then submit independent
    verification through record_feedback.
    """

    def __init__(self, store: Any):
        required = ("submit_task", "get_task", "list_tasks", "transition_task")
        if any(not callable(getattr(store, name, None)) for name in required):
            raise TypeError("store does not implement the TaskLifecycleStore interface")
        self.store = store

    def plan_cycle(
        self, query: str, records: Iterable[dict[str, Any]], *,
        actor: str, occurred_at: str, domains: Iterable[str] = (),
        limit: int = 10, max_tasks: int = 20,
    ) -> dict[str, Any]:
        """Run M037 plan-only workflow and durably register proposed tasks."""
        report = run_knowledge_evolution_workflow(
            query, records, domains=domains, limit=limit, max_tasks=max_tasks
        )
        registered = []
        for task in report["planning"]["tasks"]:
            registered.append(self.store.submit_task(
                task, actor=actor, occurred_at=occurred_at
            ))
        return {
            "status": "cycle_planned",
            "algorithm_version": ALGORITHM_VERSION,
            "workflow": report,
            "registered_tasks": registered,
            "registered_count": len(registered),
            "execution": "not_executed",
            "limitations": [
                "The M037 workflow and this scheduler only create plans and persist proposed tasks.",
                "Repeated deterministic tasks are idempotent only when task ID and full task fingerprint match.",
                "No approval, authorization, handler invocation or external side effect occurs during planning.",
            ],
        }

    def approve_task(self, task_id: str, *, expected_task_sha256: str,
                     approver: str, approved_at: str, expires_at: str,
                     policy_version: str, idempotency_key: str) -> dict[str, Any]:
        """Approve the exact immutable task payload, never a mutable task ID alone."""
        item = self.store.get_task(task_id)
        if item is None:
            raise KeyError(task_id)
        if item["state"] != "proposed":
            raise ValueError("only proposed tasks can be approved")
        if item["task_sha256"] != expected_task_sha256:
            raise ValueError("approval fingerprint does not match stored task")
        if not isinstance(approver, str) or not approver.strip():
            raise ValueError("approver is required")
        if not isinstance(approved_at, str) or not approved_at.strip():
            raise ValueError("approved_at is required")
        if not isinstance(expires_at, str) or not expires_at.strip():
            raise ValueError("expires_at is required")
        if not isinstance(policy_version, str) or not policy_version.strip():
            raise ValueError("policy_version is required")
        if not isinstance(idempotency_key, str) or not idempotency_key.strip():
            raise ValueError("idempotency_key is required")
        try:
            approved_time = datetime.fromisoformat(approved_at.replace("Z", "+00:00"))
            expiry_time = datetime.fromisoformat(expires_at.replace("Z", "+00:00"))
        except ValueError as exc:
            raise ValueError("approval timestamps must be ISO-8601") from exc
        if approved_time.tzinfo is None or expiry_time.tzinfo is None:
            raise ValueError("approval timestamps must include timezone")
        if expiry_time.astimezone(timezone.utc) <= approved_time.astimezone(timezone.utc):
            raise ValueError("expires_at must be later than approved_at")
        return self.store.transition_task(
            task_id, expected_state="proposed", new_state="approved",
            actor=approver, occurred_at=approved_at,
            expected_version=item["version"],
            payload={"approved": True, "approver": approver,
                     "approved_at": approved_at,
                     "expires_at": expires_at,
                     "policy_version": policy_version,
                     "idempotency_key": idempotency_key,
                     "task_sha256": expected_task_sha256},
        )

    def start_task(self, task_id: str, *, actor: str, started_at: str,
                   expected_task_sha256: str) -> dict[str, Any]:
        """Mark an approved task running after the host's own permission checks."""
        item = self.store.get_task(task_id)
        if item is None:
            raise KeyError(task_id)
        if item["state"] != "approved":
            raise ValueError("only approved tasks can be started")
        if item["task_sha256"] != expected_task_sha256:
            raise ValueError("task fingerprint changed after approval")
        return self.store.transition_task(
            task_id, expected_state="approved", new_state="running",
            actor=actor, occurred_at=started_at,
            expected_version=item["version"],
            payload={"task_sha256": expected_task_sha256,
                     "host_authorization_required": True},
        )

    def record_feedback(self, task_id: str, *, result: Any,
                        verification: dict[str, Any],
                        actor: str, occurred_at: str,
                        knowledge_records: list[dict[str, Any]] | None = None) -> dict[str, Any]:
        """Record independently verified outcome and optional review impact plan."""
        return record_task_feedback(
            self.store, task_id=task_id, result=result,
            verification=verification, actor=actor, occurred_at=occurred_at,
            knowledge_records=knowledge_records,
        )

    def queue(self, *, states: tuple[str, ...] = ("proposed", "approved", "running", "interrupted")) -> dict[str, Any]:
        """Return a durable operational queue without executing or changing tasks."""
        tasks = self.store.list_tasks(states=states)
        return {
            "status": "queue_loaded",
            "algorithm_version": ALGORITHM_VERSION,
            "task_count": len(tasks),
            "state_counts": {state: sum(1 for task in tasks if task["state"] == state)
                             for state in states},
            "tasks": tasks,
        }

    def verify_task(self, task_id: str) -> dict[str, Any]:
        """Verify the M038 append-only event fingerprints for one task."""
        verifier = getattr(self.store, "verify_event_chain", None)
        if not callable(verifier):
            raise TypeError("store does not expose verify_event_chain")
        return verifier(task_id)


__all__ = ["KnowledgeEvolutionScheduler", "ALGORITHM_VERSION", "task_fingerprint"]
