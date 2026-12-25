import pytest

from kee.canonical_evaluation import evaluate_canonical_retrieval


def record(rid, expression, keywords):
    return {
        "id": rid, "type": "formula",
        "content": {"expression": expression, "keywords": keywords},
        "status": "verified",
        "provenance": [{"source_id": "src-" + rid, "claim_or_support": "labeled source"}],
        "created_at": "2026-12-25T00:00:00Z", "schema_version": "1.0",
        "domain": ["physics"], "symbols": [], "relations": [],
    }


def test_canonical_evaluation_reports_metrics_and_domain_breakdown():
    records = [
        record("ohm", "V = I * R", ["Ohm law", "voltage", "current"]),
        record("force", "F = m * a", ["Newton force", "acceleration"]),
    ]
    result = evaluate_canonical_retrieval(records, [
        {"query": "Ohm law voltage current", "domains": ["physics"], "relevant_ids": ["ohm"]},
        {"query": "Newton force acceleration", "domains": ["physics"], "relevant_ids": ["force"]},
    ], k=2)
    assert result["status"] == "evaluated"
    assert result["metrics"]["recall_at_k"] == 1.0
    assert result["hit_rate"] == 1.0
    assert result["domain_metrics"]["physics"]["query_count"] == 2
    assert len(result["benchmark_sha256"]) == 64


def test_canonical_evaluation_is_deterministic():
    records = [record("ohm", "V = I * R", ["Ohm law", "voltage"])]
    cases = [{"query": "Ohm law voltage", "relevant_ids": ["ohm"]}]
    assert evaluate_canonical_retrieval(records, cases) == evaluate_canonical_retrieval(records, cases)


def test_canonical_evaluation_rejects_unknown_labels_and_empty_cases():
    records = [record("ohm", "V = I * R", ["Ohm law"])]
    with pytest.raises(ValueError, match="at least one"):
        evaluate_canonical_retrieval(records, [])
    with pytest.raises(ValueError, match="unknown record ids"):
        evaluate_canonical_retrieval(records, [
            {"query": "Ohm law", "relevant_ids": ["missing"]}
        ])


def test_canonical_evaluation_rejects_labels_excluded_by_policy():
    item = record("candidate", "V = I * R", ["Ohm law"])
    item["status"] = "provisional"
    with pytest.raises(ValueError, match="no eligible relevant"):
        evaluate_canonical_retrieval([item], [
            {"query": "Ohm law", "relevant_ids": ["candidate"]}
        ], include_provisional=False)
