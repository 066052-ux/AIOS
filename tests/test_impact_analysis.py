import pytest

from kee.impact_analysis import propagate_revalidation_impact


def test_propagates_direct_and_transitive_dependencies_in_safe_order():
    records = [
        {"id": "a"},
        {"id": "b", "depends_on": ["a"]},
        {"id": "c", "depends_on": ["b"]},
        {"id": "d", "depends_on": ["a"]},
        {"id": "z"},
    ]
    result = propagate_revalidation_impact(records, ["a"])
    assert result["status"] == "revalidation_impact_found"
    assert result["directly_affected_record_ids"] == ["a"]
    assert result["transitively_affected_record_ids"] == ["b", "c", "d"]
    order = [x["record_id"] for x in result["revalidation_order"]]
    assert order.index("a") < order.index("b") < order.index("c")
    assert order.index("a") < order.index("d")
    assert result["unaffected_count"] == 1


def test_multiple_seeds_and_stable_fingerprint():
    records = [{"id": "a"}, {"id": "b"}, {"id": "c", "depends_on": ["a", "b"]}]
    first = propagate_revalidation_impact(records, ["b", "a"])
    second = propagate_revalidation_impact(records, ["b", "a"])
    assert first["input_sha256"] == second["input_sha256"]
    assert first["transitively_affected_record_ids"] == ["c"]


def test_cycle_prevents_order_and_reports_residual_nodes():
    result = propagate_revalidation_impact(
        [{"id": "a", "depends_on": ["b"]}, {"id": "b", "depends_on": ["a"]}, {"id": "c"}],
        ["a"])
    assert result["status"] == "dependency_cycle_detected"
    assert result["revalidation_order"] == []
    assert result["cycle_affected_record_ids"] == ["a", "b"]


def test_unknown_seed_and_dependency_rejected():
    with pytest.raises(ValueError, match="unknown seed"):
        propagate_revalidation_impact([{"id": "a"}], ["missing"])
    with pytest.raises(ValueError, match="unknown dependencies"):
        propagate_revalidation_impact([{"id": "a", "depends_on": ["missing"]}], [])


def test_duplicate_and_invalid_dependencies_rejected():
    with pytest.raises(ValueError, match="duplicate knowledge record"):
        propagate_revalidation_impact([{"id": "a"}, {"id": "a"}], [])
    with pytest.raises(ValueError, match="must be unique"):
        propagate_revalidation_impact([{"id": "a", "depends_on": ["b", "b"]}, {"id": "b"}], [])


def test_empty_seeds_produce_empty_impact():
    result = propagate_revalidation_impact([{"id": "a"}, {"id": "b", "depends_on": ["a"]}], [])
    assert result["status"] == "no_revalidation_impact"
    assert result["affected_count"] == 0
