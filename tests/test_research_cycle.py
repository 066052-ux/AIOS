from kee.registry import KnowledgeRegistry
from kee.research_cycle import run_research_cycle


def make_registry():
    return KnowledgeRegistry([
        {
            "id": "physics.force", "type": "formula", "title": "Force law",
            "expression": "F = m * a", "domain": ["physics"],
            "keywords": ["force", "mass", "acceleration"],
            "status": "verified", "assumptions": ["classical regime"],
            "validity": {"scope": "classical mechanics"},
            "symbols": [
                {"symbol": "F", "meaning": "force", "unit": "N"},
                {"symbol": "m", "meaning": "mass", "unit": "kg"},
                {"symbol": "a", "meaning": "acceleration", "unit": "m/s^2"},
            ],
            "provenance": [{"source_id": "physics-text"}],
        },
        {
            "id": "engineering.load", "type": "formula", "title": "Load relation",
            "expression": "L = x * y", "domain": ["engineering"],
            "keywords": ["force", "mass", "acceleration"],
            "status": "verified", "assumptions": ["idealized model"],
            "validity": {"scope": "engineering model"},
            "symbols": [
                {"symbol": "L", "meaning": "force", "unit": "N"},
                {"symbol": "x", "meaning": "mass", "unit": "kg"},
                {"symbol": "y", "meaning": "acceleration", "unit": "m/s^2"},
            ],
            "provenance": [{"source_id": "engineering-manual"}],
        },
    ], version="test-catalog-v1")


def test_cycle_retrieves_fuses_and_generates_hypotheses():
    report = run_research_cycle("force mass acceleration", registry=make_registry())
    assert report["status"] == "hypotheses_ready"
    assert report["retrieval"]["returned_count"] == 2
    assert report["fusion"]["relation_count"] == 1
    assert len(report["hypothesis_generation"]["hypotheses"]) == 1
    assert report["assessments"] == []
    assert any("predictions" in item for item in report["research_gaps"])


def test_cycle_assesses_only_explicit_caller_supplied_tests():
    hypothesis_id = "hypothesis:analogy:engineering.load:physics.force"
    report = run_research_cycle(
        "force mass acceleration",
        registry=make_registry(),
        assessments={hypothesis_id: {
            "record": {
                "hypothesis_id": hypothesis_id,
                "claim": "The relation transfers under specified conditions.",
                "predictions": ["observed value matches prediction"],
                "falsification_conditions": ["error exceeds tolerance"],
                "evidence_required": ["independent measurement"],
            },
            "numeric_tests": [{
                "test_id": "independent-check-1",
                "observed": 10,
                "predicted": 10,
                "tolerance": 0.1,
            }],
        }},
    )
    assert report["status"] == "assessments_completed"
    assert report["assessments"][0]["status"] == "hypothesis"
    assert report["assessments"][0]["prediction_tests"][0]["status"] == "passed"


def test_cycle_reports_no_local_match_without_inventing_records():
    registry = KnowledgeRegistry([], version="empty")
    report = run_research_cycle("unknown subject", registry=registry)
    assert report["status"] == "insufficient_local_knowledge"
    assert report["retrieval"]["returned_count"] == 0
    assert report["fusion"]["relation_count"] == 0
    assert report["hypothesis_generation"]["hypotheses"] == []


def test_cycle_rejects_unbounded_limit_and_unknown_assessment_id():
    import pytest
    with pytest.raises(ValueError, match="between 1 and 50"):
        run_research_cycle("query", limit=100)
    report = run_research_cycle(
        "force mass acceleration", registry=make_registry(),
        assessments={"not-a-real-hypothesis": {}},
    )
    assert report["unknown_assessment_ids"] == ["not-a-real-hypothesis"]
