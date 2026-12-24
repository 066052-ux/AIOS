import pytest

from kee.knowledge_fusion import discover_knowledge_relations, relations_to_graph_edges


def formula(identifier, domain, expression, symbols, source):
    return {
        "id": identifier, "type": "formula", "domain": [domain],
        "expression": expression, "symbols": symbols,
        "assumptions": ["illustrative linear relation"],
        "provenance": [{"source_id": source}],
    }


def test_discovers_cross_domain_structural_analogy_with_units_and_meaning():
    a = formula("physics.force", "physics", "F = m * a", [
        {"symbol": "F", "meaning": "force", "unit": "N"},
        {"symbol": "m", "meaning": "mass", "unit": "kg"},
        {"symbol": "a", "meaning": "acceleration", "unit": "m/s^2"},
    ], "physics-source")
    b = formula("business.revenue", "business", "R = p * q", [
        {"symbol": "R", "meaning": "revenue", "unit": "USD"},
        {"symbol": "p", "meaning": "price", "unit": "USD/unit"},
        {"symbol": "q", "meaning": "quantity", "unit": "unit"},
    ], "business-source")
    report = discover_knowledge_relations([a, b])
    assert report["relation_count"] == 0  # no semantically and dimensionally justified symbol match


def test_candidate_requires_matching_semantics_and_dimension():
    a = formula("physics.force", "physics", "F = m * a", [
        {"symbol": "F", "meaning": "force", "unit": "N"},
        {"symbol": "m", "meaning": "mass", "unit": "kg"},
        {"symbol": "a", "meaning": "acceleration", "unit": "m/s^2"},
    ], "physics-source")
    b = formula("engineering.load", "engineering", "L = x * y", [
        {"symbol": "L", "meaning": "force", "unit": "N"},
        {"symbol": "x", "meaning": "net force", "unit": "N"},
        {"symbol": "y", "meaning": "load force", "unit": "N"},
    ], "engineering-source")
    report = discover_knowledge_relations([a, b], min_semantic_similarity=0.2)
    assert report["relation_count"] == 1
    relation = report["relations"][0]
    assert relation["status"] == "candidate"
    assert relation["exact_normalized_shape"] is True
    assert relation["source_refs"] == ["engineering-source", "physics-source"]
    assert relation["review_questions"]


def test_same_domain_and_dimension_conflicts_do_not_link():
    a = formula("a", "physics", "x = y * z", [
        {"symbol": "x", "meaning": "force", "unit": "N"}], "s1")
    b = formula("b", "physics", "u = v * w", [
        {"symbol": "u", "meaning": "force", "unit": "N"}], "s2")
    assert discover_knowledge_relations([a, b])["relation_count"] == 0

    c = formula("c", "engineering", "u = v * w", [
        {"symbol": "u", "meaning": "force", "unit": "kg"}], "s3")
    assert discover_knowledge_relations([a, c])["relation_count"] == 0


def test_unsupported_formula_is_reported_not_guessed():
    item = formula("unicode", "physics", "ΣF = m·a", [], "s1")
    report = discover_knowledge_relations([item])
    assert report["parsed_count"] == 0
    assert report["rejected"][0]["id"] == "unicode"


def test_duplicate_ids_are_reported():
    item = formula("same", "physics", "x=y", [
        {"symbol": "x", "meaning": "force", "unit": "N"},
        {"symbol": "y", "meaning": "force", "unit": "N"}], "s1")
    report = discover_knowledge_relations([item, item])
    assert any(x["reason"] == "duplicate record id" for x in report["rejected"])


def test_threshold_validation():
    with pytest.raises(ValueError):
        discover_knowledge_relations([], min_structure_similarity=0)


def test_candidate_relation_can_be_exported_as_graph_edge():
    report = {
        "relations": [{
            "relation_id": "analogy:a:b", "left_record": "a", "right_record": "b",
            "structural_similarity": 1.0, "source_refs": ["s1"],
            "assumptions": [], "symbol_matches": []
        }]
    }
    edge = relations_to_graph_edges(report)[0]
    assert edge["relation"] == "structurally_analogous"
    assert edge["status"] == "candidate"
