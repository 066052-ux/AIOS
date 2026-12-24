import pytest

from kee.applicability import assess_model_applicability


def sample_model():
    return {
        "model_id": "model.energy",
        "status": "provisional",
        "required_inputs": ["mass", "velocity"],
        "input_bounds": {"mass": {"min": 1, "max": 100}, "velocity": {"min": 0, "max": 50}},
        "assumptions": [{"name": "closed_system", "status": "satisfied"}],
    }


def test_inputs_inside_declared_scope_are_qualified_not_verified():
    result = assess_model_applicability(sample_model(), {"mass": 10, "velocity": 20})
    assert result["status"] == "within_declared_scope_not_verified"
    assert result["stop_use"] is False


def test_out_of_bounds_triggers_stop_use():
    result = assess_model_applicability(sample_model(), {"mass": 10, "velocity": 80})
    assert result["status"] == "stop_use"
    assert result["violations"][0]["type"] == "out_of_declared_bounds"


def test_missing_input_or_unknown_assumption_requires_review():
    model = sample_model()
    model["assumptions"][0]["status"] = "unknown"
    result = assess_model_applicability(model, {"mass": 10})
    assert result["status"] == "insufficient_context"
    assert result["stop_use"] is False
    assert len(result["unknowns"]) == 2


def test_violated_assumption_and_counterexample_stop_use():
    model = sample_model()
    model["assumptions"][0]["status"] = "violated"
    result = assess_model_applicability(
        model, {"mass": 10, "velocity": 20},
        observed_counterexamples=[{"id": "ce-1", "description": "Observed failure"}],
    )
    assert result["status"] == "stop_use"
    assert {x["type"] for x in result["violations"]} == {"assumption_violated", "observed_counterexample"}


def test_deprecated_model_is_blocked():
    model = sample_model()
    model["status"] = "deprecated"
    result = assess_model_applicability(model, {"mass": 10, "velocity": 20})
    assert result["stop_use"] is True


def test_invalid_numeric_inputs_trigger_stop_use_and_invalid_bounds_are_rejected():
    invalid = assess_model_applicability(sample_model(), {"mass": True, "velocity": 10})
    assert invalid["status"] == "stop_use"
    assert invalid["violations"][0]["type"] == "invalid_input"
    model = sample_model()
    model["input_bounds"]["mass"] = {"min": 10, "max": 1}
    with pytest.raises(ValueError, match="finite min"):
        assess_model_applicability(model, {"mass": 10, "velocity": 10})


def test_same_inputs_have_stable_fingerprint():
    args = (sample_model(), {"mass": 10, "velocity": 20})
    assert assess_model_applicability(*args) == assess_model_applicability(*args)
