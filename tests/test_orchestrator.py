import pytest

from kee.orchestrator import run_pipeline


def test_minimal_pipeline_only_structures():
    result = run_pipeline({"query": "Explain compound growth"})
    assert result["status"] == "completed"
    assert result["task_type"] == "ANSWER"
    assert result["summary"]["executed_steps"] == ["structure"]


def test_pipeline_runs_requested_retrieval():
    result = run_pipeline({"query": "Newton force acceleration", "retrieval": {"enabled": True}})
    assert "retrieval" in result["summary"]["executed_steps"]
    assert result["steps"][1]["output"]["registry_size"] >= 1


def test_pipeline_runs_validation_and_preserves_result():
    result = run_pipeline({
        "query": "Check equation",
        "validation": {
            "equation": "F = m * a",
            "symbol_dimensions": {
                "F": {"M": 1, "L": 1, "T": -2},
                "m": {"M": 1},
                "a": {"L": 1, "T": -2},
            },
        },
    })
    assert result["steps"][1]["output"]["status"] == "passed"


def test_pipeline_captures_stage_error_and_continues():
    result = run_pipeline({
        "query": "Analyze observations",
        "discovery": {"observations": []},
        "knowledge_graph": {"nodes": [], "edges": [], "action": "report"},
    })
    assert result["status"] == "partial_failure"
    assert result["steps"][1]["status"] == "failed"
    assert result["steps"][2]["name"] == "knowledge_graph"


def test_pipeline_rejects_invalid_top_level_payload():
    with pytest.raises(ValueError, match="non-empty query"):
        run_pipeline({"query": " "})


def test_pipeline_synthesis_keeps_provisional_not_verified():
    result = run_pipeline({
        "query": "Assess claim",
        "synthesis": {
            "claims": [{"claim_id": "c1", "text": "Claim"}],
            "evidence": [{
                "evidence_id": "e1", "source_id": "s1", "claim_id": "c1",
                "stance": "supports", "quality": 0.8, "directness": 0.8,
                "evidence_type": "observational"
            }],
        },
    })
    assessment = result["steps"][1]["output"]["assessments"][0]
    assert assessment["status"] == "provisional"
    assert "causation" in assessment["limitations"][0]


def test_pipeline_runs_labeled_retrieval_evaluation():
    result = run_pipeline({
        "query": "Evaluate local retrieval",
        "retrieval_evaluation": {
            "k": 3,
            "cases": [{
                "query": "欧姆定律 电压 电流 电阻",
                "domains": ["物理"],
                "relevant_ids": ["formula.ohms_law"],
            }],
        },
    })
    stage = next(x for x in result["steps"] if x["name"] == "retrieval_evaluation")
    assert stage["output"]["metrics"]["recall_at_k"] == 1.0


def test_pipeline_runs_read_only_knowledge_lifecycle_audit():
    result = run_pipeline({
        "query": "Audit knowledge catalog lifecycle",
        "knowledge_lifecycle": {"records": [{
            "id": "formula.test", "type": "formula", "expression": "y=x",
            "status": "provisional", "provenance": [{"source_id": "s1"}]
        }]}
    })
    stage = next(x for x in result["steps"] if x["name"] == "knowledge_lifecycle")
    assert stage["output"]["catalog_version"] == 1
    assert stage["output"]["audit"]["source_freshness_unknown"] == ["formula.test"]
