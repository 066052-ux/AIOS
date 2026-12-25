from kee.task_executor import execute_approved_tasks, task_fingerprint

def task():
    return {"task_id":"task-123","action":"inspect","title":"检查","reason":"缺少证据","priority":"high","source":"test","status":"proposed","requires_human_review":True,"execution":"not_executed"}

def approval(t):
    return {"approved":True,"approver":"reviewer-1","approved_at":"2026-12-25T00:00:00Z","task_sha256":task_fingerprint(t)}

def test_executes_only_explicitly_approved_task():
    t=task(); calls=[]
    r=execute_approved_tasks([t],{t["task_id"]:approval(t)},{"inspect":lambda x:calls.append(x) or {"checked":True}},executor_id="host",executed_at="2026-12-25T00:01:00Z")
    assert r["counts"]["executed"]==1 and calls==[t]
    assert r["results"][0]["output"]=={"checked":True}

def test_missing_approval_blocks_without_call():
    calls=[]
    r=execute_approved_tasks([task()],{},{"inspect":lambda x:calls.append(x)},executor_id="host",executed_at="now")
    assert r["counts"]["blocked"]==1 and not calls

def test_changed_task_invalidates_approval():
    t=task(); a=approval(t); t["reason"]="tampered"
    r=execute_approved_tasks([t],{t["task_id"]:a},{"inspect":lambda x:None},executor_id="host",executed_at="now")
    assert r["results"][0]["reason"]=="approval_fingerprint_mismatch"

def test_unknown_handler_blocks():
    t=task()
    r=execute_approved_tasks([t],{t["task_id"]:approval(t)},{},executor_id="host",executed_at="now")
    assert r["results"][0]["reason"]=="no_host_handler_registered"

def test_handler_failure_is_recorded_without_retry():
    t=task(); calls=[]
    def fail(x):
        calls.append(x); raise RuntimeError("handler failed")
    r=execute_approved_tasks([t],{t["task_id"]:approval(t)},{"inspect":fail},executor_id="host",executed_at="now")
    assert r["counts"]["execution_failed"]==1 and len(calls)==1

def test_duplicate_ids_rejected_and_limit_deferred():
    t=task(); t2={**task(),"task_id":"task-456"}
    approvals={t["task_id"]:approval(t),t2["task_id"]:approval(t2)}
    r=execute_approved_tasks([t,t,t2],approvals,{"inspect":lambda x:{"ok":1}},executor_id="host",executed_at="now",max_executions=1)
    assert r["counts"]["executed"]==1 and r["counts"]["rejected"]==1 and r["counts"]["deferred"]==1

def test_invalid_limit_rejected():
    import pytest
    with pytest.raises(ValueError,match="max_executions"):
        execute_approved_tasks([],{}, {},executor_id="host",executed_at="now",max_executions=0)
