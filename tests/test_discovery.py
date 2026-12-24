import pytest

from kee.discovery import Observation, discover_patterns


def points(values):
    return [Observation(f"p{i}", x, y) for i, (x, y) in enumerate(values)]


def test_discovers_linear_relationship_as_hypothesis():
    report = discover_patterns(points([(1, 3), (2, 5), (3, 7), (4, 9)]))
    assert report.status == "hypothesis_generated"
    best = report.candidates[0]
    assert best.model == "linear"
    assert best.parameters == {"a": 2.0, "b": 1.0}
    assert best.r_squared == 1.0
    assert best.status == "hypothesis"


def test_proportional_pattern_is_candidate():
    report = discover_patterns(points([(1, 2), (2, 4), (3, 6), (4, 8)]))
    assert any(x.model == "proportional" and x.r_squared == 1.0 for x in report.candidates)


def test_large_residual_is_reported_as_counterexample():
    report = discover_patterns(points([(1, 2), (2, 4), (3, 6), (4, 40)]))
    linear = next(x for x in report.candidates if x.model == "linear")
    assert any(x.observation_id == "p3" for x in linear.counterexamples)


def test_flat_x_values_return_insufficient_variation():
    report = discover_patterns(points([(0, 1), (0, 2), (0, 3), (0, 4)]))
    assert report.status == "insufficient_variation"


def test_requires_four_observations():
    with pytest.raises(ValueError, match="four"):
        discover_patterns(points([(1, 1), (2, 2), (3, 3)]))


def test_duplicate_ids_rejected():
    with pytest.raises(ValueError, match="duplicate"):
        discover_patterns([
            Observation("same", 1, 2), Observation("same", 2, 4),
            Observation("p3", 3, 6), Observation("p4", 4, 8)
        ])


def test_non_finite_values_rejected():
    with pytest.raises(ValueError, match="finite"):
        discover_patterns([
            Observation("p1", 1, 1), Observation("p2", 2, 2),
            Observation("p3", 3, 3), Observation("p4", float("nan"), 4)
        ])


def test_invalid_threshold_rejected():
    with pytest.raises(ValueError, match="min_r_squared"):
        discover_patterns(points([(1, 2), (2, 4), (3, 6), (4, 8)]), min_r_squared=1.1)
