from kee.workflow import run_knowledge_evolution_workflow


def _record():
    return {
        "id": "formula-1",
        "type": "formula",
        "content": "F = m * a",
        "status": "verified",
        "provenance": {"source_id": "source-1"},
        "created_at": "2026-12-25T00:00:00Z",
        "schema_version": "1.0",
        "domain": "physics",
        "symbols": [
            {"symbol": "F", "meaning": "force", "unit": "N"},
            {"symbol": "m", "meaning": "mass", "unit": "kg"},
            {"symbol": "a", "meaning": "acceleration", "unit": "m/s^2"},
        ],
    }


def test_workflow_returns_plan_only_without_handlers():
    result = run_knowledge_evolution_workflow("Newton force mass acceleration", [_record()])
    assert result["execution"] == {
        "status": "not_executed",
        "mode": "plan_only",
        "handler_invocations": 0,
        "external_side_effects_requested": False,
    }
    assert result["algorithm_version"] == "0.37.0"
    assert result["discovery"]["trace"]["input_sha256"]
    assert result["evaluation"]["discovery_report_sha256"]
    assert all(plan["execution_mode"] == "plan_only" for plan in result["execution_plans"])
    assert all(plan["approval_required"] is True for plan in result["execution_plans"])


def test_workflow_is_deterministic_for_same_inputs():
    first = run_knowledge_evolution_workflow("Newton force mass acceleration", [_record()])
    second = run_knowledge_evolution_workflow("Newton force mass acceleration", [_record()])
    assert first["trace"] == second["trace"]
    assert first["planning"]["tasks"] == second["planning"]["tasks"]


def test_workflow_reports_missing_knowledge_as_qualified():
    result = run_knowledge_evolution_workflow("unmatched topic", [])
    assert result["status"] == "workflow_qualified"
    assert result["discovery"]["research_gaps"]
    assert result["execution"]["status"] == "not_executed"


def test_workflow_rejects_invalid_query():
    import pytest
    with pytest.raises(ValueError):
        run_knowledge_evolution_workflow("", [_record()])
