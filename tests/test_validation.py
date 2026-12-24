from kee.validation import check_equation_dimensions, check_constraints, validate_formula


FORCE = {"M": 1, "L": 1, "T": -2}
MASS = {"M": 1}
ACCELERATION = {"L": 1, "T": -2}


def test_newton_second_law_dimensions_pass():
    report = check_equation_dimensions(
        "F = m * a",
        {"F": FORCE, "m": MASS, "a": ACCELERATION},
    )
    assert report.status == "passed"


def test_dimension_mismatch_fails():
    report = check_equation_dimensions(
        "V = I + R",
        {"V": {"M": 1}, "I": {"I": 1}, "R": {"M": 1}},
    )
    assert report.status == "failed"


def test_unknown_symbol_is_unknown_not_pass():
    report = check_equation_dimensions("F = m * a", {"F": FORCE})
    assert report.status == "unknown"


def test_constraint_checking():
    reports = check_constraints(["P > VC", "n > 0"], {"P": 100, "VC": 60, "n": 12})
    assert [item.status for item in reports] == ["passed", "passed"]


def test_constraint_missing_value_is_unknown():
    report = check_constraints(["P > VC"], {"P": 100})[0]
    assert report.status == "unknown"


def test_validation_report_aggregates_failure():
    result = validate_formula(
        "F = m * a",
        {"F": FORCE, "m": MASS, "a": {"T": -2}},
        constraints=["P > VC"],
        values={"P": 10, "VC": 20},
    )
    assert result["status"] == "failed"
    assert len(result["checks"]) == 2
