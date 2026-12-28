import asyncio
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import json

from kee import (
    AgentRuntime, API_VERSION, Capability, KnowledgeEvolutionScheduler,
    SQLiteRuntimeAuditStore, TaskLifecycleApprovalStore,
    TaskLifecycleStore, ToolDefinition, ToolRegistry, execute_request,
)
from kee.registry import KnowledgeRegistry


def _result_digest(value):
    encoded = json.dumps(value, ensure_ascii=False, sort_keys=True,
                         separators=(",", ":"), allow_nan=False)
    return sha256(encoded.encode("utf-8")).hexdigest()


class _HostPolicy:
    version = "e2e-policy-v1"

    def authorize(self, *, actor, tool_name, capability, task):
        return actor == "trusted-host" and capability is Capability.READ


def test_offline_end_to_end_research_to_verified_feedback_and_restart(tmp_path):
    # 1–6: versioned API, classification, retrieval/provenance, conflict
    # preservation, falsifiable hypothesis/counterexample, dimensional check.
    registry = KnowledgeRegistry.default()
    response = execute_request({
        "api_version": API_VERSION,
        "request_id": "e2e-request-001",
        "payload": {
            "query": "Research Ohm law voltage current resistance",
            "task_type": "RESEARCH",
            "domains": ["physics"],
            "retrieval": {"enabled": True, "limit": 5},
            "validation": {
                "equation": "F = m * a",
                "symbol_dimensions": {
                    "F": {"M": 1, "L": 1, "T": -2},
                    "m": {"M": 1},
                    "a": {"L": 1, "T": -2},
                },
            },
            "synthesis": {
                "claims": [{"claim_id": "c1", "text": "The claim is supported."}],
                "evidence": [
                    {"evidence_id": "e1", "source_id": "s1", "claim_id": "c1", "stance": "supports"},
                    {"evidence_id": "e2", "source_id": "s2", "claim_id": "c1", "stance": "refutes"},
                ],
            },
            "hypothesis": {
                "record": {
                    "hypothesis_id": "h1",
                    "claim": "A proposed relationship may hold.",
                    "predictions": ["At x=2, y is approximately 4."],
                    "falsification_conditions": ["Reject if absolute error exceeds 0.2."],
                    "evidence_required": ["Independent measurement."],
                },
                "numeric_tests": [
                    {"test_id": "counterexample-1", "observed": 8, "predicted": 4, "tolerance": 0.2}
                ],
            },
        },
    }, registry=registry)

    result = response["result"]
    assert result["task_type"] == "RESEARCH"
    steps = {item["name"]: item for item in result["steps"]}
    assert any(x["id"] == "formula.ohms_law" for x in steps["retrieval"]["output"]["candidates"])
    assert steps["validation"]["output"]["status"] == "passed"
    assert steps["synthesis"]["output"]["status"] == "conflicted"
    assert steps["hypothesis"]["output"]["status"] == "rejected"
    assert steps["hypothesis"]["output"]["counterexamples"]

    # 7: create a genuine M037 plan and persist it through the M038/M040 store.
    database = tmp_path / "e2e-tasks.sqlite"
    store = TaskLifecycleStore(database)
    scheduler = KnowledgeEvolutionScheduler(store)
    cycle = scheduler.plan_cycle(
        "unmatched topic requires additional evidence",
        [],
        actor="e2e-system",
        occurred_at="2026-12-25T10:00:00Z",
        max_tasks=5,
    )
    assert cycle["registered_count"] > 0
    assert cycle["execution"] == "not_executed"
    task_id = cycle["registered_tasks"][0]["task_id"]
    stored = store.get_task(task_id)
    task = stored["task"]
    assert task["status"] == "proposed"
    assert task["execution"] == "not_executed"

    # 8: persist approval metadata, recover it through the trusted read-only
    # adapter, and dispatch only after host authorization.
    now = datetime.now(timezone.utc)
    approved_at = now.isoformat()
    expires_at = (now + timedelta(minutes=5)).isoformat()
    scheduler.approve_task(
        task_id,
        expected_task_sha256=stored["task_sha256"],
        approver="human-reviewer",
        approved_at=approved_at,
        expires_at=expires_at,
        policy_version="e2e-policy-v1",
        idempotency_key=f"e2e-{task_id}",
    )
    approval_store = TaskLifecycleApprovalStore(store)
    approval = approval_store.get_approval(task_id)
    assert approval["task_sha256"] == stored["task_sha256"]
    assert approval["expires_at"] == expires_at
    scheduler.start_task(
        task_id, actor="trusted-host", started_at=now.isoformat(),
        expected_task_sha256=stored["task_sha256"],
    )

    calls = []
    async def handler(task_payload):
        calls.append(task_payload["task_id"])
        return {"finding": "reviewed", "evidence_ids": ["fixture-evidence-1"]}

    tools = ToolRegistry()
    tools.register(ToolDefinition(
        name=task["action"],
        input_schema={"type": "object", "properties": {}, "additionalProperties": True},
        capability=Capability.READ,
        handler=handler,
        timeout_seconds=2,
    ))
    audit = SQLiteRuntimeAuditStore(tmp_path / "runtime-audit.sqlite")
    runtime = AgentRuntime(
        registry=tools,
        approval_store=approval_store,
        policy=_HostPolicy(),
        audit_store=audit,
    )
    execution = asyncio.run(runtime.execute(
        task, actor="trusted-host", request_id="e2e-runtime-001",
        now=datetime.now(timezone.utc).isoformat(),
    ))
    assert execution["status"] == "executed"
    assert calls == [task_id]
    assert audit.verify_chain()["valid"] is True

    # 9: bind independently supplied verification to the exact task/result.
    verification = {
        "task_id": task_id,
        "task_sha256": stored["task_sha256"],
        "result_sha256": _result_digest(execution),
        "status": "passed",
        "verifier_id": "independent-test-verifier",
        "verified_at": datetime.now(timezone.utc).isoformat(),
        "method": "deterministic-offline-acceptance-fixture",
        "evidence_ids": ["fixture-evidence-1"],
        "affected_knowledge_ids": [],
    }
    feedback = scheduler.record_feedback(
        task_id,
        result=execution,
        verification=verification,
        actor="trusted-host",
        occurred_at=datetime.now(timezone.utc).isoformat(),
    )
    assert feedback["task_transition"]["state"] == "completed"
    assert scheduler.verify_task(task_id)["status"] == "chain_valid"

    # 10: reopen the database and prove completed state survives restart;
    # a separate running task is marked interrupted and is never auto-resumed.
    reopened = TaskLifecycleStore(database)
    assert reopened.get_task(task_id)["state"] == "completed"
    assert reopened.verify_event_chain(task_id)["status"] == "chain_valid"

    interrupted_task = {
        "task_id": "recovery-fixture",
        "action": "investigate_research_gap",
        "title": "recovery fixture",
        "reason": "simulate interrupted process",
        "priority": "normal",
        "source": "e2e",
        "status": "proposed",
        "requires_human_review": True,
        "execution": "not_executed",
    }
    reopened.submit_task(interrupted_task, actor="e2e-system", occurred_at="2026-12-25T10:01:00Z")
    reopened.transition_task(
        "recovery-fixture", expected_state="proposed", new_state="approved",
        actor="reviewer", occurred_at="2026-12-25T10:02:00Z",
    )
    reopened.transition_task(
        "recovery-fixture", expected_state="approved", new_state="running",
        actor="trusted-host", occurred_at="2026-12-25T10:03:00Z",
    )
    after_restart = TaskLifecycleStore(database)
    recovery = after_restart.recover_interrupted(
        actor="recovery-agent", occurred_at="2026-12-25T10:04:00Z"
    )
    assert recovery["interrupted_count"] == 1
    assert recovery["execution_resumed"] is False
    assert after_restart.get_task("recovery-fixture")["state"] == "interrupted"
    assert after_restart.verify_event_chain("recovery-fixture")["status"] == "chain_valid"
