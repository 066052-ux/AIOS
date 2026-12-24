from kee.registry import KnowledgeRegistry
from kee.retrieval_eval import evaluate_retrieval
import pytest


def test_evaluation_reports_standard_ranking_metrics():
    registry = KnowledgeRegistry.default()
    report = evaluate_retrieval(registry, [{
        "query": "欧姆定律 电压 电流 电阻",
        "domains": ["物理"],
        "relevant_ids": ["formula.ohms_law"],
    }], k=3)
    assert report["status"] == "evaluated"
    assert report["query_count"] == 1
    assert report["metrics"]["recall_at_k"] == 1.0
    assert report["metrics"]["reciprocal_rank"] == 1.0


def test_evaluation_is_deterministic():
    registry = KnowledgeRegistry.default()
    cases = [{"query": "break even fixed cost price", "domains": ["business"],
              "relevant_ids": ["formula.break_even_units"]}]
    assert evaluate_retrieval(registry, cases) == evaluate_retrieval(registry, cases)


def test_evaluation_rejects_empty_cases_and_bad_k():
    registry = KnowledgeRegistry.default()
    with pytest.raises(ValueError):
        evaluate_retrieval(registry, [])
    with pytest.raises(ValueError):
        evaluate_retrieval(registry, [{"query": "x", "relevant_ids": ["a"]}], k=0)


def test_evaluation_requires_explicit_relevance_labels():
    with pytest.raises(ValueError, match="relevant_ids"):
        evaluate_retrieval(KnowledgeRegistry.default(), [{"query": "physics", "relevant_ids": []}])
