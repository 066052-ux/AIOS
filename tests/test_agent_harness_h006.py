from dataclasses import replace
from datetime import datetime, timezone

import pytest

from aios_harness.contracts import (
    EvidenceStatus, Plan, PlanStep, RiskTier, SideEffectClass, ToolOutcome,
)
from aios_harness.context import ContextEnvelope, EvidenceReference, KnowledgeItem
from aios_harness.evaluator import (
    DeterministicEvaluator, EvaluationInput, EvaluationProfile,
    EvaluationVerdict, FindingSeverity, RecoveryAction, RecoveryPlanner,
    ToolExecutionObservation,
)
from aios_harness.kernel import (
    ExecutionBudget, ExecutionCheckpoint, ExecutionUsage,
)
from aios_harness.state import RunRecord, RunState, StepRecord, StepState


NOW = datetime(2026, 12, 28, 5, 0, tzinfo=timezone.utc)


def make_checkpoint(state=RunState.SUCCEEDED, step_state=StepState.SUCCEEDED, usage=None):
    plan = Plan("plan:1", "task:1", 2, (PlanStep("step:1", "local"),), RiskTier.LOW)
    run = RunRecord("run:1", "task:1", state=state, version=3, updated_at=NOW, actor="kernel", reason="test")
    step = StepRecord("step:1", "run:1", state=step_state, version=3, updated_at=NOW, actor="kernel", reason="test")
    return ExecutionCheckpoint(
        run=run, plan=plan, steps=(step,), outputs={"step:1": "done"},
        usage=usage or ExecutionUsage(), budget=ExecutionBudget(),
    )


def make_context(*, scope="project:1", plan_id="plan:1", plan_version=2, items=None):
    source = EvidenceReference(
        source_ref="source:1", locator="doc/page/1", source_type="primary",
        content_digest="a" * 64, observed_at=NOW,
    )
    item = KnowledgeItem(
        knowledge_id="k1", scope=scope, domain="economics",
        content="Supply and demand determine equilibrium.",
        epistemic_status=EvidenceStatus.VERIFIED, source_refs=(source,),
        token_count=8,
    )
    items = tuple(items if items is not None else (item,))
    return ContextEnvelope(
        task_id="task:1", plan_id=plan_id, plan_version=plan_version,
        step_id="step:1", scope=scope, request_digest="d" * 64,
        adapter_ref="kee:v1", retrieved_at=NOW, items=items,
        total_token_count=sum(x.token_count for x in items),
        truncated=False, context_digest="e" * 64,
    )


def make_input(checkpoint=None, context=None, output=None, observations=(), source_refs=("source:1",)):
    return EvaluationInput(
        checkpoint=checkpoint or make_checkpoint(),
        output=output if output is not None else {"answer": "Equilibrium is where supply meets demand."},
        context=context if context is not None else make_context(),
        tool_observations=tuple(observations),
        output_source_refs=tuple(source_refs),
        expected_scope="project:1",
    )


def test_accepts_successful_run_with_verified_context_and_scoped_citation():
    report = DeterministicEvaluator().evaluate(
        make_input(),
        EvaluationProfile(
            required_output_fields=("answer",),
            require_context=True,
            minimum_verified_items=1,
            require_citations=True,
            minimum_citations=1,
        ),
        at=NOW,
    )
    assert report.verdict is EvaluationVerdict.ACCEPT
    assert report.findings[-1].code == "ACCEPTED"


def test_rejects_run_that_did_not_succeed():
    report = DeterministicEvaluator().evaluate(
        make_input(checkpoint=make_checkpoint(state=RunState.FAILED)),
        EvaluationProfile(),
        at=NOW,
    )
    assert report.verdict is EvaluationVerdict.REJECT
    assert any(f.code == "RUN_NOT_SUCCEEDED" for f in report.findings)


def test_rejects_incomplete_steps_even_if_run_state_is_succeeded():
    report = DeterministicEvaluator().evaluate(
        make_input(checkpoint=make_checkpoint(step_state=StepState.FAILED)),
        EvaluationProfile(),
        at=NOW,
    )
    assert report.verdict is EvaluationVerdict.REJECT
    assert any(f.code == "INCOMPLETE_STEPS" for f in report.findings)


def test_rejects_missing_required_output_fields():
    report = DeterministicEvaluator().evaluate(
        make_input(output={"summary": "text"}),
        EvaluationProfile(required_output_fields=("answer",)),
        at=NOW,
    )
    assert report.verdict is EvaluationVerdict.REJECT
    assert any(f.code == "OUTPUT_FIELDS_MISSING" for f in report.findings)


def test_rejects_empty_output():
    report = DeterministicEvaluator().evaluate(
        make_input(output={}), EvaluationProfile(), at=NOW
    )
    assert report.verdict is EvaluationVerdict.REJECT


def test_requires_context_and_minimum_verified_evidence():
    evaluation_input = EvaluationInput(
        checkpoint=make_checkpoint(),
        output={"answer": "No context attached."},
        context=None,
        expected_scope=None,
    )
    report = DeterministicEvaluator().evaluate(
        evaluation_input,
        EvaluationProfile(require_context=True, minimum_verified_items=1),
        at=NOW,
    )
    assert report.verdict is EvaluationVerdict.REJECT
    assert any(f.code == "CONTEXT_REQUIRED" for f in report.findings)


def test_rejects_context_bound_to_another_plan_version():
    report = DeterministicEvaluator().evaluate(
        make_input(context=make_context(plan_version=1)),
        EvaluationProfile(require_context=True),
        at=NOW,
    )
    assert report.verdict is EvaluationVerdict.REJECT
    assert any(f.code == "CONTEXT_PLAN_BINDING_MISMATCH" for f in report.findings)


def test_rejects_output_citation_not_present_in_context():
    report = DeterministicEvaluator().evaluate(
        make_input(source_refs=("source:unknown",)),
        EvaluationProfile(require_citations=True, minimum_citations=1),
        at=NOW,
    )
    assert report.verdict is EvaluationVerdict.REJECT
    assert any(f.code == "UNKNOWN_OUTPUT_CITATION" for f in report.findings)


def test_requires_minimum_citation_count():
    report = DeterministicEvaluator().evaluate(
        make_input(source_refs=()),
        EvaluationProfile(require_citations=True, minimum_citations=1),
        at=NOW,
    )
    assert report.verdict is EvaluationVerdict.REJECT
    assert any(f.code == "CITATIONS_INSUFFICIENT" for f in report.findings)


def test_requires_minimum_verified_items():
    hypothesis = KnowledgeItem(
        knowledge_id="k-h", scope="project:1", domain="economics",
        content="Possible mechanism.", epistemic_status=EvidenceStatus.HYPOTHESIS,
        source_refs=(), token_count=3,
    )
    report = DeterministicEvaluator().evaluate(
        make_input(context=make_context(items=(hypothesis,)), source_refs=()),
        EvaluationProfile(minimum_verified_items=1),
        at=NOW,
    )
    assert report.verdict is EvaluationVerdict.REJECT
    assert any(f.code == "VERIFIED_EVIDENCE_INSUFFICIENT" for f in report.findings)


def test_conflicted_knowledge_can_be_rejected_by_profile():
    conflicted = KnowledgeItem(
        knowledge_id="k-c", scope="project:1", domain="economics",
        content="Conflicting interpretation.", epistemic_status=EvidenceStatus.CONFLICTED,
        source_refs=(), token_count=3,
    )
    report = DeterministicEvaluator().evaluate(
        make_input(context=make_context(items=(conflicted,)), source_refs=()),
        EvaluationProfile(reject_conflicted_knowledge=True),
        at=NOW,
    )
    assert report.verdict is EvaluationVerdict.REJECT
    assert any(f.code == "CONFLICTED_KNOWLEDGE_PRESENT" for f in report.findings)


def test_unknown_side_effect_outcome_requires_review_not_acceptance():
    observation = ToolExecutionObservation(
        "call:unknown", SideEffectClass.CONSEQUENTIAL, ToolOutcome.UNKNOWN
    )
    report = DeterministicEvaluator().evaluate(
        make_input(observations=(observation,)), EvaluationProfile(), at=NOW
    )
    assert report.verdict is EvaluationVerdict.REVIEW
    assert any(f.severity is FindingSeverity.WARNING for f in report.findings)


def test_readonly_retryable_failure_requires_review():
    observation = ToolExecutionObservation(
        "call:read", SideEffectClass.NONE, ToolOutcome.FAILED,
        retryable=True, attempt_count=1, max_attempts=2,
    )
    report = DeterministicEvaluator().evaluate(
        make_input(observations=(observation,)), EvaluationProfile(), at=NOW
    )
    assert report.verdict is EvaluationVerdict.REVIEW


def test_budget_overrun_is_rejected():
    usage = ExecutionUsage(steps_started=1, model_turns=0, tool_calls=0,
                           retries=0, context_tokens=999999, artifacts=0,
                           artifact_bytes=0, elapsed_seconds=0)
    report = DeterministicEvaluator().evaluate(
        make_input(checkpoint=make_checkpoint(usage=usage)),
        EvaluationProfile(), at=NOW,
    )
    assert report.verdict is EvaluationVerdict.REJECT
    assert any(f.code == "BUDGET_EXCEEDED" for f in report.findings)


def test_recovery_reconciles_unknown_side_effect_before_any_retry():
    checkpoint = make_checkpoint(state=RunState.FAILED)
    observation = ToolExecutionObservation(
        "call:effect", SideEffectClass.REVERSIBLE, ToolOutcome.UNKNOWN
    )
    report = DeterministicEvaluator().evaluate(
        make_input(checkpoint=checkpoint, observations=(observation,)),
        EvaluationProfile(), at=NOW,
    )
    recovery = RecoveryPlanner().plan(checkpoint, (observation,), report)
    assert recovery.action is RecoveryAction.RECONCILE_SIDE_EFFECT
    assert recovery.related_refs == ("call:effect",)


def test_recovery_retries_only_bounded_readonly_failures():
    checkpoint = make_checkpoint(state=RunState.FAILED)
    observation = ToolExecutionObservation(
        "call:read", SideEffectClass.NONE, ToolOutcome.FAILED,
        retryable=True, attempt_count=1, max_attempts=2,
    )
    report = DeterministicEvaluator().evaluate(
        make_input(checkpoint=checkpoint, observations=(observation,)),
        EvaluationProfile(), at=NOW,
    )
    recovery = RecoveryPlanner().plan(checkpoint, (observation,), report)
    assert recovery.action is RecoveryAction.RETRY_READ_ONLY


def test_recovery_never_retries_side_effecting_failure_even_if_flagged():
    checkpoint = make_checkpoint(state=RunState.FAILED)
    observation = ToolExecutionObservation(
        "call:effect", SideEffectClass.REVERSIBLE, ToolOutcome.FAILED,
        retryable=False,
    )
    report = DeterministicEvaluator().evaluate(
        make_input(checkpoint=checkpoint, observations=(observation,)),
        EvaluationProfile(), at=NOW,
    )
    recovery = RecoveryPlanner().plan(checkpoint, (observation,), report)
    assert recovery.action is RecoveryAction.REQUEST_HUMAN_REVIEW


def test_recovery_resumes_cooperatively_paused_run():
    checkpoint = make_checkpoint(state=RunState.PAUSED, step_state=StepState.PENDING)
    report = DeterministicEvaluator().evaluate(
        make_input(checkpoint=checkpoint), EvaluationProfile(), at=NOW
    )
    assert report.verdict is EvaluationVerdict.REVIEW
    recovery = RecoveryPlanner().plan(checkpoint, (), report)
    assert recovery.action is RecoveryAction.RESUME_PAUSED_RUN


def test_cancelled_run_has_no_automatic_recovery():
    checkpoint = make_checkpoint(state=RunState.CANCELLED)
    report = DeterministicEvaluator().evaluate(
        make_input(checkpoint=checkpoint), EvaluationProfile(), at=NOW
    )
    recovery = RecoveryPlanner().plan(checkpoint, (), report)
    assert recovery.action is RecoveryAction.NO_ACTION


def test_recovery_does_not_retry_when_attempt_budget_is_exhausted():
    checkpoint = make_checkpoint(state=RunState.FAILED)
    observation = ToolExecutionObservation(
        "call:read", SideEffectClass.NONE, ToolOutcome.FAILED,
        retryable=True, attempt_count=2, max_attempts=2,
    )
    report = DeterministicEvaluator().evaluate(
        make_input(checkpoint=checkpoint, observations=(observation,)),
        EvaluationProfile(), at=NOW,
    )
    recovery = RecoveryPlanner().plan(checkpoint, (observation,), report)
    assert recovery.action is RecoveryAction.REQUEST_HUMAN_REVIEW


def test_observation_contract_rejects_retryable_unknown_and_side_effects():
    with pytest.raises(ValueError):
        ToolExecutionObservation(
            "call:unknown", SideEffectClass.NONE, ToolOutcome.UNKNOWN, retryable=True
        )
    with pytest.raises(ValueError):
        ToolExecutionObservation(
            "call:effect", SideEffectClass.CONSEQUENTIAL, ToolOutcome.FAILED, retryable=True
        )

def test_rejects_context_outside_expected_authorization_scope():
    report = DeterministicEvaluator().evaluate(
        make_input(context=make_context(scope="another-project")),
        EvaluationProfile(require_context=True),
        at=NOW,
    )
    assert report.verdict is EvaluationVerdict.REJECT
    assert any(f.code == "CONTEXT_SCOPE_MISMATCH" for f in report.findings)


def test_cancelled_run_is_terminal_even_when_evaluation_is_rejected():
    checkpoint = make_checkpoint(state=RunState.CANCELLED)
    report = DeterministicEvaluator().evaluate(
        make_input(checkpoint=checkpoint), EvaluationProfile(), at=NOW
    )
    recovery = RecoveryPlanner().plan(checkpoint, (), report)
    assert recovery.action is RecoveryAction.NO_ACTION
    assert recovery.reason_code == "RUN_ALREADY_CANCELLED"


def test_paused_run_with_failed_step_requires_human_review():
    checkpoint = make_checkpoint(state=RunState.PAUSED, step_state=StepState.FAILED)
    report = DeterministicEvaluator().evaluate(
        make_input(checkpoint=checkpoint), EvaluationProfile(), at=NOW
    )
    recovery = RecoveryPlanner().plan(checkpoint, (), report)
    assert report.verdict is EvaluationVerdict.REJECT
    assert recovery.action is RecoveryAction.REQUEST_HUMAN_REVIEW
    assert recovery.reason_code == "PAUSED_RUN_HAS_FAILED_OR_UNSAFE_STEP_STATE"


def test_recovery_does_not_retry_if_any_readonly_failure_is_not_retryable():
    checkpoint = make_checkpoint(state=RunState.FAILED)
    observations = (
        ToolExecutionObservation(
            "call:retryable", SideEffectClass.NONE, ToolOutcome.FAILED,
            retryable=True, attempt_count=1, max_attempts=2,
        ),
        ToolExecutionObservation(
            "call:permanent", SideEffectClass.NONE, ToolOutcome.FAILED,
            retryable=False, attempt_count=1, max_attempts=2,
        ),
    )
    report = DeterministicEvaluator().evaluate(
        make_input(checkpoint=checkpoint, observations=observations),
        EvaluationProfile(), at=NOW,
    )
    recovery = RecoveryPlanner().plan(checkpoint, observations, report)
    assert recovery.action is RecoveryAction.REQUEST_HUMAN_REVIEW
    assert recovery.reason_code == "EVALUATION_HAS_HARD_FAILURES"


def test_recovery_does_not_retry_when_a_hard_evaluation_failure_exists():
    usage = ExecutionUsage(
        steps_started=1, model_turns=0, tool_calls=0, retries=0,
        context_tokens=999999, artifacts=0, artifact_bytes=0, elapsed_seconds=0,
    )
    checkpoint = make_checkpoint(state=RunState.FAILED, usage=usage)
    observation = ToolExecutionObservation(
        "call:retryable", SideEffectClass.NONE, ToolOutcome.FAILED,
        retryable=True, attempt_count=1, max_attempts=2,
    )
    report = DeterministicEvaluator().evaluate(
        make_input(checkpoint=checkpoint, observations=(observation,)),
        EvaluationProfile(), at=NOW,
    )
    recovery = RecoveryPlanner().plan(checkpoint, (observation,), report)
    assert recovery.action is RecoveryAction.REQUEST_HUMAN_REVIEW
    assert recovery.reason_code == "EVALUATION_HAS_HARD_FAILURES"
