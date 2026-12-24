import pytest

from kee.cross_validation import evaluate_cross_validation


def points(xs, fn):
    return [{"observation_id": f"id-{x}", "x": x, "y": fn(x)} for x in xs]


def test_repeated_kfold_reports_empirical_metrics_and_parameter_stability():
    report = evaluate_cross_validation(
        points(range(1, 16), lambda x: 3 * x + 2),
        folds=5, repeats=2, seed=7,
    )
    assert report["status"] == "completed"
    assert report["folds"] == 5
    assert report["repeats"] == 2
    assert report["evaluations"]["linear"]["split_count"] == 10
    assert report["evaluations"]["linear"]["mae"]["mean"] < 1e-8
    assert "a" in report["evaluations"]["linear"]["parameter_stability"]
    assert report["evaluations"]["linear"]["r_squared"]["p10"] <= 1.0


def test_cross_validation_is_deterministic_for_same_seed():
    data = points(range(1, 12), lambda x: 2 * x + 1)
    first = evaluate_cross_validation(data, folds=3, repeats=2, seed=11)
    second = evaluate_cross_validation(data, folds=3, repeats=2, seed=11)
    assert first == second


def test_small_dataset_returns_insufficient_data():
    report = evaluate_cross_validation(points(range(1, 5), lambda x: x))
    assert report["status"] == "insufficient_data"
    assert report["evaluations"] == {}


def test_duplicate_ids_are_rejected():
    data = points(range(1, 7), lambda x: x)
    data[-1]["observation_id"] = data[0]["observation_id"]
    with pytest.raises(ValueError, match="unique"):
        evaluate_cross_validation(data)


def test_invalid_fold_and_repeat_settings_are_rejected():
    data = points(range(1, 8), lambda x: x)
    with pytest.raises(ValueError, match="folds"):
        evaluate_cross_validation(data, folds=1)
    with pytest.raises(ValueError, match="repeats"):
        evaluate_cross_validation(data, repeats=0)


def test_fold_count_cannot_leave_too_few_training_rows():
    data = points(range(1, 6), lambda x: x)
    report = evaluate_cross_validation(data, folds=4, repeats=1)
    assert report["status"] == "insufficient_data"
