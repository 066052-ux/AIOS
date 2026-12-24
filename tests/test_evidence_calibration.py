import pytest

from kee.evidence_calibration import calibrate_source_performance


def row(i, outcome="correct", source="s1", domain="physics", method="measurement"):
    return {"adjudication_id": f"a{i}", "source_id": source, "domain": domain,
            "method": method, "outcome": outcome}


def test_calibrates_only_after_minimum_sample_count():
    records = [row(i) for i in range(19)]
    result = calibrate_source_performance(records, min_samples=20)
    assert result["status"] == "insufficient_calibration_data"
    assert result["groups"][0]["conservative_weight"] is None
    records.append(row(19, "incorrect"))
    result = calibrate_source_performance(records, min_samples=20)
    group = result["groups"][0]
    assert group["status"] == "calibrated_scoped_estimate"
    assert 0 < group["conservative_weight"] < group["observed_accuracy"]


def test_calibration_is_scoped_by_source_domain_and_method():
    records = [row(i, source="s1") for i in range(20)]
    records += [row(i + 20, source="s1", domain="economics") for i in range(20)]
    result = calibrate_source_performance(records, min_samples=20)
    assert len(result["groups"]) == 2
    assert {x["domain"] for x in result["groups"]} == {"physics", "economics"}


def test_all_incorrect_and_all_correct_have_bounded_intervals():
    records = [row(i, "incorrect") for i in range(20)]
    records += [row(i + 20, "correct", source="s2") for i in range(20)]
    groups = calibrate_source_performance(records, min_samples=20)["groups"]
    assert groups[0]["wilson_interval"]["upper"] < 1
    assert groups[1]["wilson_interval"]["lower"] > 0


def test_duplicate_adjudication_ids_rejected():
    with pytest.raises(ValueError, match="duplicate"):
        calibrate_source_performance([row(1), row(1)])


@pytest.mark.parametrize("kwargs", [
    {"min_samples": 0}, {"min_samples": True}, {"confidence_z": 0},
    {"confidence_z": float("nan")}
])
def test_invalid_policy_rejected(kwargs):
    with pytest.raises(ValueError):
        calibrate_source_performance([], **kwargs)


def test_invalid_records_rejected():
    with pytest.raises(ValueError, match="requires non-empty"):
        calibrate_source_performance([{"adjudication_id": "a1"}])
    with pytest.raises(ValueError, match="unsupported outcome"):
        calibrate_source_performance([row(1, "maybe")])
