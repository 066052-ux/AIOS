import pytest

from kee.holdout import evaluate_holdout


def points(prefix, xs, fn):
    return [
        {"observation_id": f"{prefix}{x}", "x": x, "y": fn(x)}
        for x in xs
    ]


def test_linear_model_is_evaluated_on_untouched_holdout():
    report = evaluate_holdout(
        points("train-", [1, 2, 3, 4], lambda x: 2 * x + 1),
        points("test-", [5, 6], lambda x: 2 * x + 1),
    )
    linear = next(x for x in report["evaluations"] if x["model"] == "linear")
    assert report["status"] == "holdout_passed_not_verified"
    assert linear["holdout_mae"] == 0
    assert linear["counterexamples"] == []
    assert set(report["training_ids"]).isdisjoint(report["holdout_ids"])


def test_holdout_counterexample_is_reported():
    report = evaluate_holdout(
        points("train-", [1, 2, 3, 4], lambda x: 2 * x + 1),
        [{"observation_id": "test-5", "x": 5, "y": 30}],
    )
    linear = next(x for x in report["evaluations"] if x["model"] == "linear")
    assert linear["status"] == "counterexample_found"
    assert report["status"] == "holdout_counterexample_found"


def test_training_and_holdout_overlap_is_rejected():
    training = points("id-", [1, 2, 3, 4], lambda x: 2 * x + 1)
    with pytest.raises(ValueError, match="disjoint"):
        evaluate_holdout(training, [training[-1]])


def test_duplicate_holdout_ids_are_rejected():
    training = points("train-", [1, 2, 3, 4], lambda x: 2 * x + 1)
    holdout = [
        {"observation_id": "same", "x": 5, "y": 11},
        {"observation_id": "same", "x": 6, "y": 13},
    ]
    with pytest.raises(ValueError, match="unique"):
        evaluate_holdout(training, holdout)


def test_holdout_requires_at_least_one_row():
    with pytest.raises(ValueError, match="at least one holdout"):
        evaluate_holdout(points("train-", [1, 2, 3, 4], lambda x: x), [])


def test_holdout_never_labels_a_model_verified():
    report = evaluate_holdout(
        points("train-", [1, 2, 3, 4], lambda x: 2 * x + 1),
        points("test-", [5], lambda x: 2 * x + 1),
    )
    assert all(item["status"] != "verified" for item in report["evaluations"])\n    assert report["status"] == "holdout_passed_not_verified"
