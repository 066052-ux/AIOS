import pytest

from kee.composition import compose_models


M1 = {"id": "producer", "outputs": [{"name": "power", "dimension": {"M": 1, "L": 2, "T": -3}}],
      "inputs": [], "assumptions": ["steady state"]}
M2 = {"id": "consumer", "inputs": [{"name": "input_power", "dimension": {"M": 1, "L": 2, "T": -3}}],
      "outputs": [{"name": "useful_power", "dimension": {"M": 1, "L": 2, "T": -3}}]}


def edge():
    return {"from_model": "producer", "from_output": "power",
            "to_model": "consumer", "to_input": "input_power"}


def test_valid_serial_composition():
    report = compose_models([M1, M2], [edge()])
    assert report.status == "structurally_consistent"
    assert report.model_order == ("producer", "consumer")


def test_dimension_conflict_is_reported_not_hidden():
    bad = {**M2, "inputs": [{"name": "input_power", "dimension": {"M": 1}}]}
    report = compose_models([M1, bad], [edge()])
    assert report.status == "conflicted"
    assert len(report.dimension_conflicts) == 1


def test_missing_dimensions_remain_provisional():
    a = {**M1, "outputs": [{"name": "power"}]}
    report = compose_models([a, M2], [edge()])
    assert report.status == "provisional"
    assert report.unresolved_variables


def test_unknown_port_rejected():
    bad = {**edge(), "from_output": "missing"}
    with pytest.raises(ValueError, match="unknown or ambiguous output"):
        compose_models([M1, M2], [bad])


def test_cycle_rejected():
    a = {"id": "a", "inputs": [{"name": "in", "dimension": {"M": 1}}],
         "outputs": [{"name": "out", "dimension": {"M": 1}}]}
    b = {"id": "b", "inputs": [{"name": "in", "dimension": {"M": 1}}],
         "outputs": [{"name": "out", "dimension": {"M": 1}}]}
    edges = [
        {"from_model": "a", "from_output": "out", "to_model": "b", "to_input": "in"},
        {"from_model": "b", "from_output": "out", "to_model": "a", "to_input": "in"},
    ]
    with pytest.raises(ValueError, match="cycle"):
        compose_models([a, b], edges)


def test_duplicate_model_id_rejected():
    with pytest.raises(ValueError, match="duplicate model id"):
        compose_models([M1, M1], [])


def test_same_port_name_is_not_auto_merged():
    a = {"id": "a", "inputs": [], "outputs": [{"name": "x", "dimension": {"M": 1}}]}
    b = {"id": "b", "inputs": [{"name": "x", "dimension": {"M": 1}}], "outputs": []}
    report = compose_models([a, b], [])
    assert report.shared_variables
    assert all(not item["merged"] for item in report.shared_variables)


def test_input_cannot_have_multiple_sources():
    a = {"id": "a", "inputs": [], "outputs": [{"name": "o", "dimension": {"M": 1}}]}
    b = {"id": "b", "inputs": [], "outputs": [{"name": "o", "dimension": {"M": 1}}]}
    c = {"id": "c", "inputs": [{"name": "i", "dimension": {"M": 1}}], "outputs": []}
    edges = [
        {"from_model": "a", "from_output": "o", "to_model": "c", "to_input": "i"},
        {"from_model": "b", "from_output": "o", "to_model": "c", "to_input": "i"},
    ]
    with pytest.raises(ValueError, match="connected more than once"):
        compose_models([a, b, c], edges)
