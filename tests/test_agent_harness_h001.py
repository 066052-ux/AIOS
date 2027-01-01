from datetime import datetime, timezone

import pytest

from aios_harness.contracts import (
    ContractError, EvidenceItem, EvidenceStatus, Plan, PlanStep, RiskTier,
    SideEffectClass, TaskClass, TaskEnvelope, ToolCall, ToolOutcome, ToolResult,
)
from aios_harness.state import (
    RunRecord, RunState, StateTransitionError, StateVersionConflict,
    StepRecord, StepState, transition_run, transition_step,
)


NOW = datetime(2026, 12, 28, tzinfo=timezone.utc)


def test_task_envelope_validates_required_fields_and_task_class():
    task = TaskEnvelope("t1", "actor:1", "project:1", "Research AI agents", TaskClass.RESEARCH,
                        constraints=("read-only",))
    assert task.task_class is TaskClass.RESEARCH
    assert task.constraints == ("read-only",)


@pytest.mark.parametrize("kwargs", [
    {"task_id": "", "actor_ref": "a", "scope": "s", "objective": "o", "task_class": TaskClass.ANSWER},
    {"task_id": "t", "actor_ref": "a", "scope": "s", "objective": "o", "task_class": "ANSWER"},
    {"task_id": "t", "actor_ref": "a", "scope": "s", "objective": "o", "task_class": TaskClass.ANSWER,
     "constraints": ("duplicate", "duplicate")},
])
def test_task_envelope_rejects_invalid_values(kwargs):
    with pytest.raises(ContractError):
        TaskEnvelope(**kwargs)


def test_plan_validates_dependency_graph_references_and_unique_ids():
    plan = Plan("p1", "t1", 1, (
        PlanStep("s1", "retrieve"),
        PlanStep("s2", "synthesize", dependencies=("s1",)),
    ), RiskTier.LOW, required_capabilities=(("knowledge", "read"),))
    assert [step.step_id for step in plan.steps] == ["s1", "s2"]


@pytest.mark.parametrize("case", ["duplicate", "unknown", "self"])
def test_plan_rejects_duplicate_unknown_or_self_dependencies(case):
    with pytest.raises(ContractError):
        if case == "duplicate":
            steps = (PlanStep("s1", "run"), PlanStep("s1", "again"))
        elif case == "unknown":
            steps = (PlanStep("s1", "run", dependencies=("missing",)),)
        else:
            steps = (PlanStep("s1", "run", dependencies=("s1",)),)
        Plan("p", "t", 1, steps, RiskTier.LOW)


def test_plan_step_validates_tool_capability_and_timeout():
    step = PlanStep("s1", "tool", required_capability=("crm", "read"),
                    timeout_seconds=5, side_effect_class=SideEffectClass.NONE)
    assert step.required_capability == ("crm", "read")
    with pytest.raises(ContractError):
        PlanStep("s2", "tool", timeout_seconds=0)


def test_tool_call_requires_permission_decision_reference():
    call = ToolCall("c1", "t1", "s1", "crm", "v1", "read", {}, "decision:1")
    assert call.permission_decision_ref == "decision:1"
    with pytest.raises(ContractError):
        ToolCall("c2", "t1", "s1", "crm", "v1", "read", {}, "")


def test_tool_result_rejects_naive_or_reversed_timestamps_and_unsafe_retry():
    valid = ToolResult("c1", ToolOutcome.SUCCEEDED, NOW, NOW, retryable=False)
    assert valid.outcome is ToolOutcome.SUCCEEDED
    with pytest.raises(ContractError):
        ToolResult("c2", ToolOutcome.FAILED, datetime(2026, 1, 1), NOW, retryable=False)
    with pytest.raises(ContractError):
        ToolResult("c3", ToolOutcome.UNKNOWN, NOW, NOW, retryable=True)


def test_evidence_item_preserves_epistemic_status_and_provenance():
    item = EvidenceItem("e1", "source:1", NOW, "A test observation",
                        ("source:1", "extract:1"), EvidenceStatus.PROVISIONAL,
                        limitations=("single-source",))
    assert item.status is EvidenceStatus.PROVISIONAL
    assert item.provenance_chain == ("source:1", "extract:1")


def test_run_state_transitions_increment_version_and_record_actor():
    record = RunRecord("r1", "t1")
    record = transition_run(record, RunState.CLASSIFYING, actor="system", reason="intake", expected_version=0, at=NOW)
    record = transition_run(record, RunState.PLANNING, actor="system", reason="classified", expected_version=1, at=NOW)
    assert (record.state, record.version, record.actor) == (RunState.PLANNING, 2, "system")


def test_run_rejects_invalid_transition_and_terminal_reopen():
    record = RunRecord("r1", "t1")
    with pytest.raises(StateTransitionError):
        transition_run(record, RunState.SUCCEEDED, actor="system", reason="skip", expected_version=0)
    ready = RunRecord("r2", "t2", state=RunState.READY)
    running = transition_run(ready, RunState.RUNNING, actor="worker", reason="start", expected_version=0)
    succeeded = transition_run(running, RunState.SUCCEEDED, actor="worker", reason="done", expected_version=1)
    with pytest.raises(StateTransitionError):
        transition_run(succeeded, RunState.READY, actor="worker", reason="reopen", expected_version=2)


def test_run_detects_stale_version_without_overwriting_record():
    record = RunRecord("r1", "t1")
    updated = transition_run(record, RunState.CLASSIFYING, actor="system", reason="start", expected_version=0)
    with pytest.raises(StateVersionConflict):
        transition_run(updated, RunState.PLANNING, actor="system", reason="stale", expected_version=0)
    assert updated.version == 1


def test_step_state_machine_supports_bounded_retry_path_and_unknown_terminal():
    step = StepRecord("s1", "r1")
    step = transition_step(step, StepState.READY, actor="executor", reason="dependencies_met", expected_version=0, at=NOW)
    step = transition_step(step, StepState.RUNNING, actor="executor", reason="invoke", expected_version=1, at=NOW)
    step = transition_step(step, StepState.RETRY_WAIT, actor="executor", reason="transient", expected_version=2, at=NOW)
    step = transition_step(step, StepState.READY, actor="executor", reason="retry_budget_available", expected_version=3, at=NOW)
    step = transition_step(step, StepState.RUNNING, actor="executor", reason="retry", expected_version=4, at=NOW)
    step = transition_step(step, StepState.UNKNOWN, actor="executor", reason="effect_outcome_unknown", expected_version=5, at=NOW)
    with pytest.raises(StateTransitionError):
        transition_step(step, StepState.READY, actor="executor", reason="blind_retry", expected_version=6)


def test_step_detects_stale_version():
    step = StepRecord("s1", "r1")
    updated = transition_step(step, StepState.READY, actor="executor", reason="ready", expected_version=0)
    with pytest.raises(StateVersionConflict):
        transition_step(updated, StepState.RUNNING, actor="executor", reason="stale", expected_version=0)


def test_transition_requires_timezone_aware_timestamp():
    with pytest.raises(StateTransitionError):
        transition_run(RunRecord("r1", "t1"), RunState.CLASSIFYING,
                       actor="system", reason="start", expected_version=0,
                       at=datetime(2026, 1, 1))
