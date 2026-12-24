"""Generate falsifiable relationship candidates from supplied numeric observations.

This module is deliberately conservative: fitted patterns are hypotheses, not
verified laws, and observational fit does not establish causality.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass
from math import isfinite
from typing import Iterable


@dataclass(frozen=True)
class Observation:
    observation_id: str
    x: float
    y: float


@dataclass(frozen=True)
class Counterexample:
    observation_id: str
    observed_y: float
    predicted_y: float
    residual: float


@dataclass(frozen=True)
class PatternCandidate:
    model: str
    expression: str
    parameters: dict[str, float]
    r_squared: float
    mean_absolute_error: float
    status: str
    counterexamples: tuple[Counterexample, ...]
    prediction: str
    limitations: tuple[str, ...]


@dataclass(frozen=True)
class DiscoveryReport:
    status: str
    sample_size: int
    candidates: tuple[PatternCandidate, ...]
    limitations: tuple[str, ...]


def _r_squared(actual: list[float], predicted: list[float]) -> float:
    mean = sum(actual) / len(actual)
    total = sum((value - mean) ** 2 for value in actual)
    residual = sum((a - p) ** 2 for a, p in zip(actual, predicted))
    if total == 0:
        return 1.0 if residual == 0 else 0.0
    return max(-1.0, min(1.0, 1.0 - residual / total))


def _fit_linear(points: list[Observation]) -> tuple[float, float] | None:
    xs = [p.x for p in points]
    ys = [p.y for p in points]
    x_mean, y_mean = sum(xs) / len(xs), sum(ys) / len(ys)
    denominator = sum((x - x_mean) ** 2 for x in xs)
    if denominator == 0:
        return None
    slope = sum((x - x_mean) * (y - y_mean) for x, y in zip(xs, ys)) / denominator
    return slope, y_mean - slope * x_mean


def discover_patterns(
    observations: Iterable[Observation],
    *,
    min_r_squared: float = 0.8,
    counterexample_tolerance: float = 0.05,
) -> DiscoveryReport:
    """Fit proportional and linear candidates and expose large residuals."""
    points = list(observations)
    if len(points) < 4:
        raise ValueError("at least four observations are required")
    if not 0.0 <= min_r_squared <= 1.0:
        raise ValueError("min_r_squared must be between 0 and 1")
    if not 0.0 <= counterexample_tolerance:
        raise ValueError("counterexample_tolerance must be non-negative")

    ids: set[str] = set()
    for point in points:
        if not point.observation_id.strip():
            raise ValueError("observation_id must be non-empty")
        if point.observation_id in ids:
            raise ValueError(f"duplicate observation_id: {point.observation_id}")
        ids.add(point.observation_id)
        if not isfinite(point.x) or not isfinite(point.y):
            raise ValueError("observation values must be finite")

    actual = [p.y for p in points]
    candidates: list[PatternCandidate] = []

    models: list[tuple[str, str, dict[str, float], list[float]]] = []
    denominator = sum(p.x * p.x for p in points)
    if denominator > 0:
        k = sum(p.x * p.y for p in points) / denominator
        models.append(("proportional", "y = k*x", {"k": k}, [k * p.x for p in points]))

    linear = _fit_linear(points)
    if linear is not None:
        slope, intercept = linear
        models.append(("linear", "y = a*x + b", {"a": slope, "b": intercept},
                       [slope * p.x + intercept for p in points]))

    if not models:
        return DiscoveryReport("insufficient_variation", len(points), (), (
            "All x values are zero or have no variation; supported models cannot be fitted.",
        ))

    for name, expression, params, predicted in models:
        r2 = _r_squared(actual, predicted)
        mae = sum(abs(a - p) for a, p in zip(actual, predicted)) / len(actual)
        scale = max(1.0, max(abs(v) for v in actual))
        tolerance = max(counterexample_tolerance * scale, 1e-12)
        counterexamples = tuple(
            Counterexample(point.observation_id, point.y, pred, point.y - pred)
            for point, pred in zip(points, predicted)
            if abs(point.y - pred) > tolerance
        )
        candidates.append(PatternCandidate(
            model=name, expression=expression,
            parameters={key: round(value, 10) for key, value in params.items()},
            r_squared=round(r2, 8), mean_absolute_error=round(mae, 8),
            status="hypothesis" if r2 >= min_r_squared else "weak_candidate",
            counterexamples=counterexamples,
            prediction="Use the fitted expression to generate testable predictions on new observations.",
            limitations=(
                "Fit quality is descriptive and is not a probability that the relationship is true.",
                "No causal conclusion follows from observational data or mathematical fit.",
                "No out-of-sample validation, uncertainty interval or confounder adjustment is performed.",
                "The candidate is limited to the supplied data range and measurement process.",
            ),
        ))

    candidates.sort(key=lambda item: (-item.r_squared, item.mean_absolute_error, item.model))
    status = "hypothesis_generated" if any(x.status == "hypothesis" for x in candidates) else "no_supported_pattern"
    return DiscoveryReport(status, len(points), tuple(candidates), (
        "Generated candidates are hypotheses only; independent validation is required.",
        "Counterexamples are observations whose absolute residual exceeds the configured scale-aware tolerance.",
        "Extrapolation beyond the observed x range is not validated.",
    ))


def report_to_dict(report: DiscoveryReport) -> dict:
    return asdict(report)
