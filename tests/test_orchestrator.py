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


def test_pipeline_runs_cross_domain_knowledge_fusion():
    result = run_pipeline({
        "query": "Discover structural analogies across domains",
        "knowledge_fusion": {"records": [
            {"id": "physics.force", "type": "formula", "domain": ["physics"],
             "expression": "F = m * a", "symbols": [
                 {"symbol": "F", "meaning": "force", "unit": "N"},
                 {"symbol": "m", "meaning": "mass", "unit": "kg"},
                 {"symbol": "a", "meaning": "acceleration", "unit": "m/s^2"}],
             "provenance": [{"source_id": "physics-source"}]},
            {"id": "engineering.load", "type": "formula", "domain": ["engineering"],
             "expression": "L = x * y", "symbols": [
                 {"symbol": "L", "meaning": "force", "unit": "N"},
                 {"symbol": "x", "meaning": "net force", "unit": "N"},
                 {"symbol": "y", "meaning": "load force", "unit": "N"}],
             "provenance": [{"source_id": "engineering-source"}]}
        ]}
    })
    stage = next(x for x in result["steps"] if x["name"] == "knowledge_fusion")
    assert stage["output"]["relation_count"] == 1
    assert stage["output"]["relations"][0]["status"] == "candidate"


def test_pipeline_generates_hypotheses_from_explicit_relations():
    result = run_pipeline({
        "query": "Generate falsifiable hypotheses",
        "hypothesis": {"relations": [{
            "relation_id": "analogy:a:b", "left_record": "a", "right_record": "b",
            "status": "candidate", "left_domains": ["physics"],
            "right_domains": ["engineering"], "source_refs": ["s1"]
        }]}
    })
    stage = next(x for x in result["steps"] if x["name"] == "hypothesis")
    assert stage["output"]["status"] == "hypotheses_generated"
    assert stage["output"]["hypotheses"][0]["predictions"] == []


def test_pipeline_runs_bounded_research_cycle():
    result = run_pipeline({
        "query": "compound growth rate formula",
        "research_cycle": {"limit": 5}
    })
    stage = next(x for x in result["steps"] if x["name"] == "research_cycle")
    assert stage["status"] in {"insufficient_local_knowledge", "knowledge_retrieved_no_hypothesis", "hypotheses_ready"}
    assert stage["output"]["algorithm_version"] == "0.16.0"
    assert "input_sha256" in stage["output"]


def test_pipeline_runs_holdout_evaluation_without_training_leakage():
    result = run_pipeline({
        "query": "Evaluate a fitted numeric relationship",
        "holdout_evaluation": {
            "training": [
                {"observation_id": "tr1", "x": 1, "y": 3},
                {"observation_id": "tr2", "x": 2, "y": 5},
                {"observation_id": "tr3", "x": 3, "y": 7},
                {"observation_id": "tr4", "x": 4, "y": 9}
            ],
            "holdout": [
                {"observation_id": "ho1", "x": 5, "y": 11},
                {"observation_id": "ho2", "x": 6, "y": 13}
            ]
        }
    })
    stage = next(x for x in result["steps"] if x["name"] == "holdout_evaluation")
    assert stage["output"]["algorithm_version"] == "0.17.0"
    assert set(stage["output"]["training_ids"]).isdisjoint(stage["output"]["holdout_ids"])
    assert stage["output"]["status"] == "holdout_passed_not_verified"
