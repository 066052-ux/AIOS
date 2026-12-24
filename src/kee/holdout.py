"""Leakage-resistant out-of-sample evaluation for numeric pattern candidates (M017)."""
from __future__ import annotations

from hashlib import sha256
import json
from math import isfinite
from typing import Any

from .discovery import Observation, discover_patterns

ALGORITHM_VERSION = "0.17.0"


def _digest(value: Any) -> str:
    raw = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)
    return sha256(raw.encode("utf-8")).hexdigest()


def evaluate_holdout(
    training: list[dict[str, Any]],
    holdout: list[dict[str, Any]],
    *,
    min_r_squared: float = 0.8,
    counterexample_tolerance: float = 0.05,
) -> dict[str, Any]:
    """Fit supported models on training rows only, then evaluate untouched holdout rows."""
    if not isinstance(training, list) or not isinstance(holdout, list):
        raise ValueError("training and holdout must be lists")
    train = [Observation(**item) for item in training]
    test = [Observation(**item) for item in holdout]
    if len(test) < 1:
        raise ValueError("at least one holdout observation is required")
    train_ids = {x.observation_id for x in train}
    test_ids = {x.observation_id for x in test}
    overlap = sorted(train_ids & test_ids)
    if overlap:
        raise ValueError(f"training and holdout IDs must be disjoint: {', '.join(overlap)}")
    if len(test_ids) != len(test):
        raise ValueError("holdout observation IDs must be unique")
    if any(not item.observation_id.strip() or not isfinite(item.x) or not isfinite(item.y) for item in test):
        raise ValueError("holdout observations require non-empty IDs and finite values")
    if isinstance(counterexample_tolerance, bool) or not isinstance(counterexample_tolerance, (int, float)) or not 0 <= counterexample_tolerance or not isfinite(counterexample_tolerance):
        raise ValueError("counterexample_tolerance must be finite and non-negative")

    fitted = discover_patterns(
        train, min_r_squared=min_r_squared,
        counterexample_tolerance=counterexample_tolerance,
    )
    actual = [item.y for item in test]
    scale = max(1.0, max(abs(value) for value in actual))
    threshold = max(counterexample_tolerance * scale, 1e-12)
    evaluations = []
    for candidate in fitted.candidates:
        if candidate.model == "proportional":
            predictions = [candidate.parameters["k"] * item.x for item in test]
        elif candidate.model == "linear":
            predictions = [candidate.parameters["a"] * item.x + candidate.parameters["b"] for item in test]
        else:
            continue
        residuals = [observed - predicted for observed, predicted in zip(actual, predictions)]
        mae = sum(abs(value) for value in residuals) / len(residuals)
        rmse = (sum(value * value for value in residuals) / len(residuals)) ** 0.5
        mean = sum(actual) / len(actual)
        total = sum((value - mean) ** 2 for value in actual)
        residual_sum = sum(value * value for value in residuals)
        r_squared = 1.0 if total == 0 and residual_sum == 0 else (
            0.0 if total == 0 else 1.0 - residual_sum / total
        )
        counterexamples = [
            {
                "observation_id": item.observation_id,
                "observed_y": item.y,
                "predicted_y": round(predicted, 10),
                "residual": round(residual, 10),
            }
            for item, predicted, residual in zip(test, predictions, residuals)
            if abs(residual) > threshold
        ]
        evaluations.append({
            "model": candidate.model,
            "expression": candidate.expression,
            "parameters_fitted_on_training_only": candidate.parameters,
            "training_r_squared": candidate.r_squared,
            "training_mae": candidate.mean_absolute_error,
            "holdout_size": len(test),
            "holdout_mae": round(mae, 10),
            "holdout_rmse": round(rmse, 10),
            "holdout_r_squared": round(r_squared, 10),
            "counterexample_threshold": round(threshold, 10),
            "counterexamples": counterexamples,
            "status": "counterexample_found" if counterexamples else "holdout_passed_not_verified",
        })

    # The primary status follows the best training-fit candidate; weaker alternatives remain visible.
    status = "insufficient_training_variation" if not evaluations else (
        "holdout_counterexample_found" if evaluations[0]["counterexamples"]
        else "holdout_passed_not_verified"
    )
    return {
        "status": status,
        "algorithm_version": ALGORITHM_VERSION,
        "training_size": len(train),
        "holdout_size": len(test),
        "training_ids": sorted(train_ids),
        "holdout_ids": sorted(test_ids),
        "evaluations": evaluations,
        "input_sha256": _digest({
            "training": training, "holdout": holdout,
            "min_r_squared": min_r_squared,
            "counterexample_tolerance": counterexample_tolerance,
        }),
        "limitations": [
            "Model parameters are fitted using training observations only; holdout rows are not used during fitting.",
            "The caller is responsible for selecting a representative, independent holdout set and avoiding temporal/entity leakage.",
            "A small holdout set gives unstable performance estimates; uncertainty intervals and repeated cross-validation are not computed.",
            "Tolerance is caller-supplied and scale-aware; it is not automatically inferred from measurement uncertainty.",
            "A passing holdout is not proof of a scientific law, causality or future generalization.",
            "Only proportional and linear candidates from the existing discovery module are evaluated.",
        ],
    }
