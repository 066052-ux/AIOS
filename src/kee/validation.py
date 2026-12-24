"""Safe symbolic checks for dimensions and numeric model constraints.

This module never evaluates arbitrary Python code. Expressions are parsed with
ast and only a small arithmetic grammar is accepted.
"""
from __future__ import annotations

import ast
from dataclasses import dataclass
from typing import Mapping


Dimension = dict[str, int]


@dataclass(frozen=True)
class ValidationReport:
    status: str
    check: str
    message: str
    left_dimension: tuple[tuple[str, int], ...] = ()
    right_dimension: tuple[tuple[str, int], ...] = ()


class ValidationError(ValueError):
    pass


class DimensionMismatch(ValidationError):
    """A known expression has incompatible dimensions."""


def _clean(dim: Mapping[str, int]) -> Dimension:
    return {key: value for key, value in dim.items() if value}


def _combine(left: Dimension, right: Dimension, sign: int = 1) -> Dimension:
    result = dict(left)
    for key, value in right.items():
        result[key] = result.get(key, 0) + sign * value
    return _clean(result)


def _dimension(node: ast.AST, symbols: Mapping[str, Dimension]) -> Dimension:
    if isinstance(node, ast.Name):
        if node.id not in symbols:
            raise ValidationError(f"unknown symbol: {node.id}")
        return dict(symbols[node.id])
    if isinstance(node, ast.Constant) and isinstance(node.value, (int, float)) and not isinstance(node.value, bool):
        return {}
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, (ast.UAdd, ast.USub)):
        return _dimension(node.operand, symbols)
    if isinstance(node, ast.BinOp):
        left = _dimension(node.left, symbols)
        right = _dimension(node.right, symbols)
        if isinstance(node.op, (ast.Add, ast.Sub)):
            if left != right:
                raise DimensionMismatch(f"addition/subtraction dimension mismatch: {left} vs {right}")
            return left
        if isinstance(node.op, ast.Mult):
            return _combine(left, right)
        if isinstance(node.op, ast.Div):
            return _combine(left, right, -1)
        if isinstance(node.op, ast.Pow):
            if right:
                raise ValidationError("exponent must be dimensionless")
            if not isinstance(node.right, ast.Constant) or not isinstance(node.right.value, (int, float)):
                raise ValidationError("exponent must be a numeric constant")
            exponent = node.right.value
            return _clean({key: int(value * exponent) for key, value in left.items()})
    raise ValidationError(f"unsupported expression element: {type(node).__name__}")


def _parse(expression: str) -> ast.AST:
    try:
        return ast.parse(expression.replace("^", "**"), mode="eval").body
    except SyntaxError as exc:
        raise ValidationError(f"invalid arithmetic expression: {exc.msg}") from exc


def check_equation_dimensions(
    equation: str, symbols: Mapping[str, Dimension]
) -> ValidationReport:
    """Check both sides of a single '=' equation using SI base dimensions."""
    if equation.count("=") != 1:
        return ValidationReport("unknown", "dimensional_analysis", "equation must contain exactly one '='")
    left_text, right_text = (part.strip() for part in equation.split("=", 1))
    try:
        left = _dimension(_parse(left_text), symbols)
        right = _dimension(_parse(right_text), symbols)
    except DimensionMismatch as exc:
        return ValidationReport("failed", "dimensional_analysis", str(exc))
    except ValidationError as exc:
        return ValidationReport("unknown", "dimensional_analysis", str(exc))
    if left != right:
        return ValidationReport(
            "failed", "dimensional_analysis",
            f"dimension mismatch: left={left}, right={right}",
            tuple(sorted(left.items())), tuple(sorted(right.items()))
        )
    return ValidationReport(
        "passed", "dimensional_analysis", "both sides have equivalent dimensions",
        tuple(sorted(left.items())), tuple(sorted(right.items()))
    )


def check_constraints(
    constraints: list[str], values: Mapping[str, float]
) -> list[ValidationReport]:
    """Evaluate a deliberately small comparison grammar against supplied values."""
    reports: list[ValidationReport] = []
    allowed = (ast.Gt, ast.GtE, ast.Lt, ast.LtE, ast.Eq, ast.NotEq)
    for condition in constraints:
        try:
            tree = ast.parse(condition, mode="eval").body
            if not isinstance(tree, ast.Compare) or len(tree.ops) != 1 or len(tree.comparators) != 1:
                raise ValidationError("condition must be one simple comparison")
            if type(tree.ops[0]) not in allowed:
                raise ValidationError("comparison operator is not supported")

            def value(node: ast.AST) -> float:
                if isinstance(node, ast.Name):
                    if node.id not in values:
                        raise ValidationError(f"missing value for {node.id}")
                    return float(values[node.id])
                if isinstance(node, ast.Constant) and isinstance(node.value, (int, float)) and not isinstance(node.value, bool):
                    return float(node.value)
                raise ValidationError("only variable names and numeric constants are supported")

            left, right = value(tree.left), value(tree.comparators[0])
            op = tree.ops[0]
            passed = {
                ast.Gt: left > right, ast.GtE: left >= right,
                ast.Lt: left < right, ast.LtE: left <= right,
                ast.Eq: left == right, ast.NotEq: left != right,
            }[type(op)]
            reports.append(ValidationReport(
                "passed" if passed else "failed", "constraint",
                f"{condition}: {'satisfied' if passed else 'violated'}"
            ))
        except (SyntaxError, ValidationError, ValueError) as exc:
            reports.append(ValidationReport("unknown", "constraint", str(exc)))
    return reports


def validate_formula(
    equation: str,
    symbols: Mapping[str, Dimension],
    constraints: list[str] | None = None,
    values: Mapping[str, float] | None = None,
) -> dict[str, object]:
    dimensional = check_equation_dimensions(equation, symbols)
    checks = [dimensional]
    if constraints:
        if values is None:
            checks.extend(ValidationReport("unknown", "constraint", f"values not supplied for: {item}") for item in constraints)
        else:
            checks.extend(check_constraints(constraints, values))
    statuses = {item.status for item in checks}
    overall = "failed" if "failed" in statuses else "unknown" if "unknown" in statuses else "passed"
    return {
        "status": overall,
        "checks": [
            {
                "status": item.status,
                "check": item.check,
                "message": item.message,
                "left_dimension": item.left_dimension,
                "right_dimension": item.right_dimension,
            }
            for item in checks
        ],
        "limitations": [
            "Dimensional consistency is necessary but does not prove a formula is scientifically correct.",
            "Only a restricted arithmetic expression grammar is supported.",
            "Constraint checks use supplied numeric values and do not infer missing values or units.",
        ],
    }
