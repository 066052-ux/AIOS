from __future__ import annotations

import pytest

from kee.host_runtime import AgentHostRuntime, HostAuthorizationError
from kee.scheduler import KnowledgeEvolutionScheduler
from kee.task_lifecycle import TaskLifecycleStore


def make_runtime(tmp_path, allowed=True):
    store = TaskLifecycleStore(tmp_path / "host.db")
    scheduler = KnowledgeEvolutionScheduler(store)
    calls = []

    def authorize(action, actor, task):
        calls.append((action, actor, task))
        return allowed

    return AgentHostRuntime(scheduler, authorize=authorize), store, calls


def test_runtime_requires_authorizer(tmp_path):
    scheduler = KnowledgeEvolutionScheduler(TaskLifecycleStore(tmp_path / "x.db"))
    with pytest.raises(TypeError, match="authorize"):
        AgentHostRuntime(scheduler, authorize=None)


def test_denied_plan_does_not_create_tasks(tmp_path):
    runtime, store, _ = make_runtime(tmp_path, allowed=False)
    with pytest.raises(HostAuthorizationError):
        runtime.plan_cycle("question", [], actor="agent", occurred_at="t0")
    assert store.list_tasks() == []


def test_queue_and_verify_are_read_only(tmp_path):
    runtime, store, _ = make_runtime(tmp_path)
    task = {
        "task_id": "task-queue", "status": "proposed",
        "execution": "not_executed", "action": "review",
    }
    store.submit_task(task, actor="system", occurred_at="t0")
    result = runtime.queue()
    assert result["task_count"] == 1
    assert result["tasks"][0]["state"] == "proposed"
    assert runtime.verify_task("task-queue")["status"] == "chain_valid"
    assert store.get_task("task-queue")["state"] == "proposed"


def test_authorization_callback_receives_action_and_actor(tmp_path):
    runtime, _, calls = make_runtime(tmp_path)
    runtime.plan_cycle("question", [], actor="agent", occurred_at="t0")
    assert calls[0][0:2] == ("plan_cycle", "agent")


def test_denied_approval_does_not_change_task(tmp_path):
    runtime, store, _ = make_runtime(tmp_path, allowed=False)
    task = {
        "task_id": "task-1", "status": "proposed", "execution": "not_executed",
        "action": "review", "description": "review only",
    }
    created = store.submit_task(task, actor="system", occurred_at="t0")
    with pytest.raises(HostAuthorizationError):
        runtime.approve_task(
            "task-1", expected_task_sha256=created["task_sha256"],
            approver="reviewer", approved_at="t1",
        )
    assert store.get_task("task-1")["state"] == "proposed"


def test_missing_task_fails_closed(tmp_path):
    runtime, _, _ = make_runtime(tmp_path)
    with pytest.raises(KeyError):
        runtime.start_task(
            "missing", actor="agent", started_at="t1",
            expected_task_sha256="0" * 64,
        )
