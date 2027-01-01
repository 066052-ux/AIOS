import hashlib
import json
from datetime import datetime, timezone

from aios_harness.approval import ApprovalService
from aios_harness.context import (
    ContextGateway, ContextRequest, DataSensitivity, EvidenceReference,
    KEEContextResponse, KnowledgeItem,
)
from aios_harness.contracts import (
    EvidenceStatus, Plan, PlanStep, RiskTier, SideEffectClass, ToolOutcome,
)
from aios_harness.evaluator import (
    DeterministicEvaluator, EvaluationInput, EvaluationProfile,
    EvaluationVerdict, ToolExecutionObservation,
)
from aios_harness.gateway import (
    AdapterResult, PermissionDecision, PermissionEffect, PermissionRequest,
    ToolGateway, ToolRegistry, ToolRequest, ToolSpec,
)
from aios_harness.kernel import (
    ExecutionBudget, ExecutionCheckpoint, ExecutionUsage,
)
from aios_harness.ops import (
    AcceptanceCase, AuditReviewer, HealthCheck, HealthStatus,
    InMemoryMetricRecorder, MetricEvent, OperationalAcceptanceSuite,
    OperationalTelemetry, ReadinessGate, RetentionDisposition,
    RetentionPlanner, RetentionPolicy, RetentionRecord,
)
from aios_harness.state import RunRecord, RunState, StepRecord, StepState


class ApproverAuthorizer:
    def can_approve(self, actor_ref, record):
        return actor_ref == "manager:1"

    def can_revoke(self, actor_ref, record):
        return actor_ref == "admin:1"


class FixedApprovalPolicy:
    def evaluate(self, request):
        return PermissionDecision(
            decision_ref="decision:integration",
            effect=PermissionEffect.REQUIRE_APPROVAL,
            reason_code="APPROVAL_REQUIRED",
            request_digest=request.request_digest,
            plan_id=request.plan_id,
            plan_version=request.plan_version,
            actor_ref=request.actor_ref,
            scope=request.scope,
            tool_name=request.tool_name,
            action=request.action,
            resource_ref=request.resource_ref,
        )


class CRMAdapter:
    def invoke(self, call, *, timeout_seconds):
        assert call.action == "update_customer"
        assert timeout_seconds == 5
        return AdapterResult(
            ToolOutcome.SUCCEEDED,
            normalized_output_ref="artifact:customer-updated",
            provider_operation_ref="crm-op:42",
        )


class AllowContext:
    def authorize(self, request):
        return True


class FakeKEE:
    def __init__(self, item, retrieved_at):
        self.item = item
        self.retrieved_at = retrieved_at

    def retrieve(self, request):
        return KEEContextResponse(
            scope=request.scope,
            request_digest=request.request_digest,
            adapter_ref="kee:test:v1",
            retrieved_at=self.retrieved_at,
            items=(self.item,),
            total_token_count=self.item.token_count,
        )


def test_governed_tool_context_evaluation_and_operational_acceptance_flow():
    now = datetime.now(timezone.utc)
    arguments = {"customer_id": "customer:42", "status": "active"}
    arguments_digest = hashlib.sha256(
        json.dumps(
            arguments, sort_keys=True, separators=(",", ":"),
            ensure_ascii=False, allow_nan=False,
        ).encode("utf-8")
    ).hexdigest()

    permission_request = PermissionRequest(
        task_id="task:integration",
        plan_id="plan:integration",
        plan_version=1,
        step_id="step:crm-update",
        actor_ref="user:requester",
        scope="project:integration",
        tool_name="crm",
        tool_version="v1",
        action="update_customer",
        resource_ref="customer:42",
        side_effect_class=SideEffectClass.CONSEQUENTIAL,
        arguments_digest=arguments_digest,
    )
    permission_decision = PermissionDecision(
        decision_ref="decision:integration",
        effect=PermissionEffect.REQUIRE_APPROVAL,
        reason_code="APPROVAL_REQUIRED",
        request_digest=permission_request.request_digest,
        plan_id=permission_request.plan_id,
        plan_version=permission_request.plan_version,
        actor_ref=permission_request.actor_ref,
        scope=permission_request.scope,
        tool_name=permission_request.tool_name,
        action=permission_request.action,
        resource_ref=permission_request.resource_ref,
    )

    approvals = ApprovalService(ApproverAuthorizer())
    approval = approvals.create_request(
        permission_request, permission_decision,
        requested_by=permission_request.actor_ref, at=now,
    )
    approvals.approve(approval.approval_ref, approver_ref="manager:1", at=now)

    registry = ToolRegistry()
    registry.register(
        ToolSpec(
            "crm", "v1", "update_customer",
            {
                "type": "object",
                "properties": {
                    "customer_id": {"type": "string"},
                    "status": {"type": "string", "enum": ["active", "inactive"]},
                },
                "required": ["customer_id", "status"],
                "additionalProperties": False,
            },
            side_effect_class=SideEffectClass.CONSEQUENTIAL,
            timeout_seconds=5,
            idempotency_supported=True,
        ),
        CRMAdapter(),
    )
    gateway = ToolGateway(registry, FixedApprovalPolicy(), approval_verifier=approvals)
    tool_result = gateway.invoke(ToolRequest(
        task_id="task:integration",
        plan_id="plan:integration",
        plan_version=1,
        step_id="step:crm-update",
        actor_ref="user:requester",
        scope="project:integration",
        tool_name="crm",
        tool_version="v1",
        action="update_customer",
        arguments=arguments,
        resource_ref="customer:42",
        idempotency_key="idempotency:customer-42-update",
        approval_ref=approval.approval_ref,
    ))
    assert tool_result.result.outcome is ToolOutcome.SUCCEEDED
    assert approvals.get(approval.approval_ref).status.value == "consumed"

    evidence = EvidenceReference(
        source_ref="source:customer-policy",
        locator="policy/customer-updates/section-2",
        source_type="approved_policy",
        content_digest="a" * 64,
        observed_at=now,
    )
    knowledge = KnowledgeItem(
        knowledge_id="knowledge:customer-policy",
        scope="project:integration",
        domain="operations",
        content="Customer updates require explicit approval.",
        epistemic_status=EvidenceStatus.VERIFIED,
        source_refs=(evidence,),
        token_count=8,
        sensitivity=DataSensitivity.INTERNAL,
    )
    context_request = ContextRequest(
        task_id="task:integration",
        plan_id="plan:integration",
        plan_version=1,
        step_id="step:crm-update",
        actor_ref="user:requester",
        scope="project:integration",
        query="What policy governs this customer update?",
        domains=("operations",),
        allowed_statuses=(EvidenceStatus.VERIFIED,),
        max_sensitivity=DataSensitivity.INTERNAL,
        max_items=5,
        max_tokens=100,
    )
    context = ContextGateway(
        FakeKEE(knowledge, now), AllowContext()
    ).retrieve(context_request)

    plan = Plan(
        "plan:integration",
        "task:integration",
        1,
        (PlanStep(
            "step:crm-update", "tool",
            required_capability=("crm", "update_customer"),
            side_effect_class=SideEffectClass.CONSEQUENTIAL,
        ),),
        RiskTier.HIGH,
        required_capabilities=(("crm", "update_customer"),),
        acceptance_criteria=("answer_present",),
    )
    run = RunRecord(
        "run:integration", "task:integration", state=RunState.SUCCEEDED,
        version=3, updated_at=now, actor="kernel", reason="tool_completed",
    )
    step = StepRecord(
        "step:crm-update", "run:integration", state=StepState.SUCCEEDED,
        version=3, updated_at=now, actor="kernel", reason="tool_completed",
    )
    checkpoint = ExecutionCheckpoint(
        run=run,
        plan=plan,
        steps=(step,),
        outputs={"step:crm-update": tool_result.result.normalized_output_ref},
        usage=ExecutionUsage(
            steps_started=1, model_turns=0, tool_calls=1, retries=0,
            context_tokens=8, artifacts=0, artifact_bytes=0, elapsed_seconds=0.1,
        ),
        budget=ExecutionBudget(
            max_steps=1, max_model_turns=0, max_tool_calls=1,
            max_context_tokens=100, max_wall_clock_seconds=10,
        ),
    )
    evaluation = DeterministicEvaluator().evaluate(
        EvaluationInput(
            checkpoint=checkpoint,
            output={"answer": "The update was approved and completed."},
            context=context,
            tool_observations=(ToolExecutionObservation(
                tool_result.call.call_id,
                SideEffectClass.CONSEQUENTIAL,
                tool_result.result.outcome,
            ),),
            output_source_refs=("source:customer-policy",),
            expected_scope="project:integration",
        ),
        EvaluationProfile(
            required_output_fields=("answer",),
            require_context=True,
            minimum_verified_items=1,
            require_citations=True,
            minimum_citations=1,
        ),
        at=now,
    )
    assert evaluation.verdict is EvaluationVerdict.ACCEPT

    audit = AuditReviewer().review(approvals.events(approval.approval_ref), at=now)
    assert audit.verdict.value == "pass"

    recorder = InMemoryMetricRecorder(max_events=10)
    telemetry = OperationalTelemetry(recorder)
    telemetry.emit(
        "tool.outcome", labels={"component": "tool_gateway", "outcome": "succeeded"},
        at=now,
    )
    assert len(recorder.snapshot()) == 1

    readiness = ReadinessGate(
        {
            "harness": lambda: HealthCheck("harness", HealthStatus.HEALTHY, "ok", now),
            "kee": lambda: HealthCheck("kee", HealthStatus.HEALTHY, "ok", now),
            "approval": lambda: HealthCheck("approval", HealthStatus.HEALTHY, "ok", now),
        },
        required_components=("harness", "kee", "approval"),
    ).evaluate(at=now)
    assert readiness.ready is True

    retention = RetentionPlanner().assess(
        (RetentionRecord("approval-audit:1", "approval_audit", now),),
        RetentionPolicy({"approval_audit": 3600}, default_retention_seconds=600),
        at=now,
    )
    assert retention[0].disposition is RetentionDisposition.KEEP

    acceptance = OperationalAcceptanceSuite().run(
        (AcceptanceCase(
            "governed-e2e",
            lambda: (
                evaluation.verdict is EvaluationVerdict.ACCEPT
                and audit.verdict.value == "pass"
                and readiness.ready
                and retention[0].disposition is RetentionDisposition.KEEP
            ),
        ),),
        at=now,
    )
    assert acceptance.passed is True
