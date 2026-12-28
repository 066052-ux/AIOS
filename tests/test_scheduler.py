import pytest

from kee.scheduler import KnowledgeEvolutionScheduler
from kee.task_lifecycle import TaskLifecycleStore


def fake_workflow(*args, **kwargs):
    task = {"task_id": "task-a", "action": "investigate_research_gap",
            "title": "review gap", "reason": "missing evidence", "priority": "normal",
            "source": "gap:1", "status": "proposed", "requires_human_review": True,
            "execution": "not_executed"}
    return {"status": "workflow_completed", "planning": {"tasks": [task]},
            "execution": {"status": "not_executed"}}


def test_plan_cycle_persists_proposals_without_execution(tmp_path, monkeypatch):
    import kee.scheduler as scheduler_module
    monkeypatch.setattr(scheduler_module, "run_knowledge_evolution_workflow", fake_workflow)
    store = TaskLifecycleStore(tmp_path / "scheduler.db")
    scheduler = KnowledgeEvolutionScheduler(store)
    result = scheduler.plan_cycle("test query", [], actor="system", occurred_at="t0")
    assert result["registered_count"] == 1
    assert result["registered_tasks"][0]["state"] == "proposed"
    assert result["execution"] == "not_executed"
    repeated = scheduler.plan_cycle("test query", [], actor="system", occurred_at="t1")
    assert repeated["registered_tasks"][0]["status"] == "already_exists"
    assert store.get_task("task-a")["state"] == "proposed"


def test_approval_is_bound_to_exact_task_fingerprint(tmp_path, monkeypatch):
    import kee.scheduler as scheduler_module
    monkeypatch.setattr(scheduler_module, "run_knowledge_evolution_workflow", fake_workflow)
    scheduler = KnowledgeEvolutionScheduler(TaskLifecycleStore(tmp_path / "scheduler.db"))
    scheduler.plan_cycle("q", [], actor="system", occurred_at="t0")
    item = scheduler.store.get_task("task-a")
    with pytest.raises(ValueError, match="fingerprint"):
        scheduler.approve_task("task-a", expected_task_sha256="0" * 64,
                               approver="reviewer", approved_at="2026-12-25T00:00:00Z", expires_at="2026-12-26T00:00:00Z", policy_version="policy-v1", idempotency_key="idem-1")
    approved = scheduler.approve_task("task-a", expected_task_sha256=item["task_sha256"],
                                      approver="reviewer", approved_at="2026-12-25T00:00:00Z", expires_at="2026-12-26T00:00:00Z", policy_version="policy-v1", idempotency_key="idem-1")
    assert approved["state"] == "approved"
    assert scheduler.verify_task("task-a")["status"] == "chain_valid"


def test_start_requires_approval_and_exact_fingerprint(tmp_path, monkeypatch):
    import kee.scheduler as scheduler_module
    monkeypatch.setattr(scheduler_module, "run_knowledge_evolution_workflow", fake_workflow)
    scheduler = KnowledgeEvolutionScheduler(TaskLifecycleStore(tmp_path / "scheduler.db"))
    scheduler.plan_cycle("q", [], actor="system", occurred_at="t0")
    item = scheduler.store.get_task("task-a")
    with pytest.raises(ValueError, match="only approved"):
        scheduler.start_task("task-a", actor="host", started_at="t1",
                             expected_task_sha256=item["task_sha256"])
    scheduler.approve_task("task-a", expected_task_sha256=item["task_sha256"],
                           approver="reviewer", approved_at="2026-12-25T00:00:00Z", expires_at="2026-12-26T00:00:00Z", policy_version="policy-v1", idempotency_key="idem-1")
    with pytest.raises(ValueError, match="fingerprint"):
        scheduler.start_task("task-a", actor="host", started_at="t2",
                             expected_task_sha256="f" * 64)
    started = scheduler.start_task("task-a", actor="host", started_at="t2",
                                   expected_task_sha256=item["task_sha256"])
    assert started["state"] == "running"


def test_queue_is_read_only_and_reports_state_counts(tmp_path, monkeypatch):
    import kee.scheduler as scheduler_module
    monkeypatch.setattr(scheduler_module, "run_knowledge_evolution_workflow", fake_workflow)
    scheduler = KnowledgeEvolutionScheduler(TaskLifecycleStore(tmp_path / "scheduler.db"))
    scheduler.plan_cycle("q", [], actor="system", occurred_at="t0")
    before = scheduler.store.get_task("task-a")["version"]
    queue = scheduler.queue()
    assert queue["task_count"] == 1
    assert queue["state_counts"]["proposed"] == 1
    assert scheduler.store.get_task("task-a")["version"] == before


def test_invalid_store_interface_rejected():
    with pytest.raises(TypeError, match="TaskLifecycleStore"):
        KnowledgeEvolutionScheduler(object())

def test_approval_requires_timezone_expiry_and_persists_policy_evidence(tmp_path, monkeypatch):
    import kee.scheduler as scheduler_module
    monkeypatch.setattr(scheduler_module, "run_knowledge_evolution_workflow", fake_workflow)
    store = TaskLifecycleStore(tmp_path / "approval.db")
    scheduler = KnowledgeEvolutionScheduler(store)
    scheduler.plan_cycle("q", [], actor="system", occurred_at="t0")
    item = store.get_task("task-a")
    with pytest.raises(ValueError, match="timezone"):
        scheduler.approve_task(
            "task-a", expected_task_sha256=item["task_sha256"],
            approver="reviewer", approved_at="2026-12-25T00:00:00",
            expires_at="2026-12-26T00:00:00Z",
            policy_version="policy-v1", idempotency_key="approval-key",
        )
    approved = scheduler.approve_task(
        "task-a", expected_task_sha256=item["task_sha256"],
        approver="reviewer", approved_at="2026-12-25T00:00:00Z",
        expires_at="2026-12-26T00:00:00Z",
        policy_version="policy-v1", idempotency_key="approval-key",
    )
    event = store.get_task("task-a")["events"][-1]
    assert approved["state"] == "approved"
    assert event["payload"]["expires_at"] == "2026-12-26T00:00:00Z"
    assert event["payload"]["policy_version"] == "policy-v1"
    assert event["payload"]["idempotency_key"] == "approval-key"
