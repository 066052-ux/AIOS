from kee.formula_structure import parse_formula, discover_cross_domain_links


def record(identifier, domain, expression, symbols):
    return {"id": identifier, "domain": [domain], "expression": expression, "symbols": symbols,
            "assumptions": ["illustrative"]}


def test_canonicalization_ignores_commutative_order():
    a = record("a", "physics", "F = m * a", [
        {"symbol": "F", "meaning": "force", "unit": "N"},
        {"symbol": "m", "meaning": "mass", "unit": "kg"},
        {"symbol": "a", "meaning": "acceleration", "unit": "m/s^2"}])
    b = record("b", "physics", "F = a * m", a["symbols"])
    assert parse_formula(a).canonical == parse_formula(b).canonical


def test_missing_symbol_metadata_is_unknown():
    item = record("a", "physics", "F = m * a", [{"symbol": "F", "meaning": "force", "unit": "N"}])
    result = parse_formula(item)
    assert result.status == "unknown"
    assert "a, m" in result.limitations[0]


def test_unsupported_unicode_equation_is_unknown_not_guessed():
    item = record("a", "physics", "ΣF = m·a", [])
    assert parse_formula(item).status == "unknown"


def test_cross_domain_link_requires_meaning_and_unit_compatibility():
    a = record("a", "physics", "force = mass * acceleration", [
        {"symbol": "force", "meaning": "force", "unit": "N"},
        {"symbol": "mass", "meaning": "mass", "unit": "kg"},
        {"symbol": "acceleration", "meaning": "acceleration", "unit": "m/s^2"}])
    b = record("b", "engineering", "load = pressure * area", [
        {"symbol": "load", "meaning": "force", "unit": "N"},
        {"symbol": "pressure", "meaning": "pressure", "unit": "Pa"},
        {"symbol": "area", "meaning": "area", "unit": "m^2"}])
    result = discover_cross_domain_links([a, b], min_similarity=0.5)
    assert result["status"] == "provisional"
    assert len(result["links"]) == 1
    assert result["links"][0]["status"] == "candidate"


def test_no_link_when_units_conflict():
    a = record("a", "physics", "force = mass * acceleration", [
        {"symbol": "force", "meaning": "force", "unit": "N"}])
    b = record("b", "finance", "load = price * area", [
        {"symbol": "load", "meaning": "force", "unit": "USD"}])
    assert discover_cross_domain_links([a, b])["links"] == []


def test_same_domain_is_not_cross_domain():
    a = record("a", "physics", "force = mass * acceleration", [
        {"symbol": "force", "meaning": "force", "unit": "N"}])
    b = record("b", "physics", "load = pressure * area", [
        {"symbol": "load", "meaning": "force", "unit": "N"}])
    assert discover_cross_domain_links([a, b])["links"] == []


def test_similarity_threshold_validation():
    try:
        discover_cross_domain_links([], min_similarity=0)
    except ValueError:
        pass
    else:
        raise AssertionError("expected ValueError")
