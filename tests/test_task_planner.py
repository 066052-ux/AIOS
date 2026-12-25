from kee.task_planner import plan_next_tasks
import pytest

def evaluation():
    return {"status":"qualified","sections":[{"name":"discovery","status":"completed"},{"name":"retrieval_quality","status":"not_provided"},{"name":"specialist:validation","status":"failed"}],"metrics":{"retrieved_record_count":0,"trace_input_fingerprint_present":False,"conflict_count":2}}

def discovery():
    return {"research_gaps":["缺少独立来源","需要补充边界条件"]}

def test_plans_reviewable_tasks_with_priorities():
    r=plan_next_tasks(evaluation(),discovery())
    actions=[x["action"] for x in r["tasks"]]
    assert "investigate_stage_failure" in actions
    assert "collect_stage_report" in actions
    assert "review_evidence_conflicts" in actions
    assert "expand_knowledge_retrieval" in actions
    assert all(x["status"]=="proposed" and x["execution"]=="not_executed" for x in r["tasks"])
    assert r["tasks"][0]["priority"]=="critical"

def test_deterministic_ids_and_order():
    a=plan_next_tasks(evaluation(),discovery())
    b=plan_next_tasks(evaluation(),discovery())
    assert a==b

def test_gap_tasks_are_preserved():
    r=plan_next_tasks({"status":"evaluated","sections":[],"metrics":{}},discovery())
    assert sum(x["action"]=="investigate_research_gap" for x in r["tasks"])==2

def test_no_work_reported():
    r=plan_next_tasks({"status":"evaluated","sections":[],"metrics":{}},{"research_gaps":[]})
    assert r["status"]=="no_action_indicated" and r["task_count"]==0

def test_max_tasks_bound_and_validation():
    with pytest.raises(ValueError,match="max_tasks"):
        plan_next_tasks(evaluation(),discovery(),max_tasks=0)
    assert plan_next_tasks(evaluation(),discovery(),max_tasks=2)["task_count"]==2

def test_invalid_input_rejected():
    with pytest.raises(ValueError,match="evaluation_report"):
        plan_next_tasks([],discovery())
