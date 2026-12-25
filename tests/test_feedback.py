import pytest

from kee.feedback import record_task_feedback, validate_task_outcome
from kee.task_lifecycle import TaskLifecycleStore


def proposed_task():
    return {"task_id": "job-1", "action": "validate_claim", "status": "proposed",
            "execution": "not_executed", "reason": "test"}


def setup_running(tmp_path):
    store = TaskLifecycleStore(tmp_path / "tasks.db")
    store.submit_task(proposed_task(), actor="user", occurred_at="t0")
    store.transition_task("job-1", expected_state="proposed", new_state="approved",
                          actor="reviewer", occurred_at="t1")
    store.transition_task("job-1", expected_state="approved", new_state="running",
                          actor="host", occurred_at="t2")
    task = store.get_task("job-1")
    return store, task


def verification(task, result, status="passed", **extra):
    from kee.feedback import _digest
    return {"task_id": task["task_id"], "task_sha256": task["task_sha256"],
            "result_sha256": _digest(result), "status": status,
            "verifier_id": "reviewer-1", "verified_at": "t3",
            "method": "independent_test", **extra}


def test_outcome_fingerprint_binding_rejects_changed_result(tmp_path):
    store, task = setup_running(tmp_path)
    result = {"checks": ["ok"]}
    report = verification(task, result)
    report["result_sha256"] = "0" * 64
    with pytest.raises(ValueError, match="does not match"):
        validate_task_outcome(task={"task_id": task["task_id"],
                                    "task_sha256": task["task_sha256"]},
                              result=result, verification=report)
    assert store.get_task("job-1")["state"] == "running"


def test_passed_feedback_completes_task_and_plans_explicit_impact(tmp_path):
    store, task = setup_running(tmp_path)
    result = {"measurement": 42}
    report = verification(task, result, affected_knowledge_ids=["k1"])
    records = [{"id": "k1", "depends_on": []},
               {"id": "k2", "depends_on": ["k1"]},
               {"id": "k3", "depends_on": []}]
    outcome = record_task_feedback(store, task_id="job-1", result=result,
                                   verification=report, knowledge_records=records,
                                   actor="host", occurred_at="t3")
    assert outcome["task_transition"]["state"] == "completed"
    assert outcome["knowledge_impact"]["transitively_affected_record_ids"] == ["k2"]
    assert store.verify_event_chain("job-1")["status"] == "chain_valid"
    assert store.get_task("job-1")["events"][-1]["payload"]["result"] == result


def test_failed_or_review_required_verification_never_creates_impact_plan(tmp_path):
    for status, expected in (("failed", "failed"), ("review_required", "interrupted")):
        case_path = tmp_path / status
        case_path.mkdir()
        store, task = setup_running(case_path)
        result = {"check": status}
        report = verification(task, result, status=status, affected_knowledge_ids=["k1"])
        outcome = record_task_feedback(store, task_id="job-1", result=result,
                                       verification=report, knowledge_records=[{"id": "k1", "depends_on": []}],
                                       actor="host", occurred_at="t3")
        assert outcome["task_transition"]["state"] == expected
        assert outcome["knowledge_impact"]["status"] == "deferred_until_verification_passes"


def test_wrong_task_fingerprint_rejected_without_state_change(tmp_path):
    store, task = setup_running(tmp_path)
    result = {"x": 1}
    report = verification(task, result)
    report["task_sha256"] = "f" * 64
    with pytest.raises(ValueError, match="task_sha256"):
        record_task_feedback(store, task_id="job-1", result=result, verification=report,
                             actor="host", occurred_at="t3")
    assert store.get_task("job-1")["state"] == "running"


def test_only_running_tasks_accept_feedback(tmp_path):
    store = TaskLifecycleStore(tmp_path / "tasks.db")
    store.submit_task(proposed_task(), actor="user", occurred_at="t0")
    with pytest.raises(ValueError, match="only running"):
        record_task_feedback(store, task_id="job-1", result={}, verification={},
                             actor="host", occurred_at="t1")
