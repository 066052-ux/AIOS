import pytest

from kee.hypothesis import assess_hypothesis, generate_hypotheses


def relation(**overrides):
    item = {
        "relation_id": "analogy:a:b", "left_record": "a", "right_record": "b",
        "left_domains": ["physics"], "right_domains": ["engineering"],
        "status": "candidate", "assumptions": ["linear regime"],
        "source_refs": ["s1", "s2"],
    }
    item.update(overrides)
    return item


def hypothesis(**overrides):
    item = {
        "hypothesis_id": "h1", "claim": "A may transfer under stated conditions.",
        "predictions": ["At x=2, y is approximately 4."],
        "falsification_conditions": ["Reject if absolute error exceeds 0.2."],
        "evidence_required": ["Independent measurement."],
    }
    item.update(overrides)
    return item


def test_generates_falsifiable_review_scaffold_without_inventing_predictions():
    report = generate_hypotheses([relation()])
    assert report["status"] == "hypotheses_generated"
    item = report["hypotheses"][0]
    assert item["status"] == "hypothesis"
    assert item["predictions"] == []
    assert item["testability"] == "not_testable_until_predictions_are_specified"
    assert item["source_refs"] == ["s1", "s2"]


def test_rejects_ineligible_or_duplicate_relations():
    report = generate_hypotheses([relation(status="verified"), relation()])
    assert len(report["hypotheses"]) == 1
    assert report["rejected"][0]["reason"] == "relation is not an eligible candidate"


def test_numeric_counterexample_rejects_hypothesis():
    result = assess_hypothesis(hypothesis(), numeric_tests=[
        {"test_id": "t1", "observed": 8, "predicted": 4, "tolerance": 0.2}
    ])
    assert result["status"] == "rejected"
    assert len(result["counterexamples"]) == 1


def test_numeric_test_within_tolerance_does_not_verify():
    result = assess_hypothesis(hypothesis(), numeric_tests=[
        {"test_id": "t1", "observed": 4.1, "predicted": 4, "tolerance": 0.2}
    ])
    assert result["status"] == "hypothesis"
    assert result["testability"] == "testable"


def test_conflicting_evidence_is_preserved():
    result = assess_hypothesis(hypothesis(), evidence=[
        {"evidence_id": "e1", "source_id": "source", "stance": "supports", "quality": 0.8, "directness": 0.8},
        {"evidence_id": "e2", "source_id": "other", "stance": "refutes", "quality": 0.8, "directness": 0.8},
    ])
    assert result["status"] == "conflicted"
    assert result["evidence_assessment"]["status"] == "conflicted"


def test_missing_prediction_specification_is_not_testable():
    result = assess_hypothesis(hypothesis(predictions=[]))
    assert result["testability"] == "incomplete_specification"
    assert result["status"] == "hypothesis"


def test_rejects_non_finite_numeric_inputs():
    with pytest.raises(ValueError):
        assess_hypothesis(hypothesis(), numeric_tests=[
            {"test_id": "t1", "observed": float("nan"), "predicted": 1, "tolerance": 0}
        ])
