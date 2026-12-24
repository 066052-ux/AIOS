"""Repeated K-fold robustness and empirical uncertainty diagnostics (M018)."""
from __future__ import annotations

from hashlib import sha256
import json
from math import isfinite, sqrt
import random
from statistics import mean, median
from typing import Any

from .holdout import evaluate_holdout

ALGORITHM_VERSION = "0.18.0"


def _quantile(values: list[float], q: float) -> float:
    ordered = sorted(values)
    if len(ordered) == 1:
        return ordered[0]
    position = (len(ordered) - 1) * q
    lower = int(position)
    upper = min(lower + 1, len(ordered) - 1)
    fraction = position - lower
    return ordered[lower] * (1 - fraction) + ordered[upper] * fraction


def _summary(values: list[float]) -> dict[str, float]:
    avg = mean(values)
    variance = sum((value - avg) ** 2 for value in values) / len(values)
    return {
        "mean": round(avg, 10),
        "median": round(median(values), 10),
        "std_population": round(sqrt(variance), 10),
        "p10": round(_quantile(values, 0.10), 10),
        "p90": round(_quantile(values, 0.90), 10),
        "min": round(min(values), 10),
        "max": round(max(values), 10),
    }


def evaluate_cross_validation(
    observations: list[dict[str, Any]],
    *,
    folds: int = 5,
    repeats: int = 3,
    seed: int = 42,
    min_r_squared: float = 0.8,
    counterexample_tolerance: float = 0.05,
) -> dict[str, Any]:
    """Run deterministic repeated K-fold evaluation without treating fold spread as a CI."""
    if not isinstance(observations, list):
        raise ValueError("observations must be a list")
    if isinstance(folds, bool) or not isinstance(folds, int) or folds < 2:
        raise ValueError("folds must be an integer of at least 2")
    if isinstance(repeats, bool) or not isinstance(repeats, int) or repeats < 1:
        raise ValueError("repeats must be a positive integer")
    if isinstance(seed, bool) or not isinstance(seed, int):
        raise ValueError("seed must be an integer")
    if len(observations) < 5:
        return {
            "status": "insufficient_data", "algorithm_version": ALGORITHM_VERSION,
            "sample_size": len(observations), "folds": folds, "repeats": repeats,
            "evaluations": {},
            "limitations": ["At least five observations are required; each training fold must contain four or more rows."],
        }
    if any(not isinstance(item, dict) for item in observations):
        raise ValueError("each observation must be an object")
    ids = [item.get("observation_id") for item in observations]
    if any(not isinstance(value, str) or not value.strip() for value in ids):
        raise ValueError("every observation requires a non-empty observation_id")
    if len(set(ids)) != len(ids):
        raise ValueError("observation_id values must be unique")
    for item in observations:
        if not isinstance(item, dict) or not isinstance(item.get("x"), (int, float)) or isinstance(item.get("x"), bool) or not isinstance(item.get("y"), (int, float)) or isinstance(item.get("y"), bool):
            raise ValueError("each observation requires numeric x and y values")
        if not isfinite(item["x"]) or not isfinite(item["y"]):
            raise ValueError("observation values must be finite")
    folds = min(folds, len(observations) - 1)
    if len(observations) - (len(observations) + folds - 1) // folds < 4:
        return {
            "status": "insufficient_data", "algorithm_version": ALGORITHM_VERSION,
            "sample_size": len(observations), "folds": folds, "repeats": repeats,
            "evaluations": {},
            "limitations": ["The requested fold count would leave fewer than four training observations in a split."],
        }

    rng = random.Random(seed)
    rows: dict[str, list[dict[str, Any]]] = {}
    for repeat in range(repeats):
        shuffled = list(observations)
        rng.shuffle(shuffled)
        buckets = [shuffled[index::folds] for index in range(folds)]
        for fold_index, validation in enumerate(buckets):
            validation_ids = {item["observation_id"] for item in validation}
            training = [item for item in observations if item["observation_id"] not in validation_ids]
            report = evaluate_holdout(
                training, validation,
                min_r_squared=min_r_squared,
                counterexample_tolerance=counterexample_tolerance,
            )
            for item in report["evaluations"]:
                rows.setdefault(item["model"], []).append({
                    "repeat": repeat + 1, "fold": fold_index + 1,
                    "validation_size": len(validation),
                    "mae": item["holdout_mae"], "rmse": item["holdout_rmse"],
                    "r_squared": item["holdout_r_squared"],
                    "parameters": item["parameters_fitted_on_training_only"],
                    "counterexample_count": len(item["counterexamples"]),
                    "status": item["status"],
                })

    evaluations = {}
    for model, entries in sorted(rows.items()):
        parameter_names = sorted({key for entry in entries for key in entry["parameters"]})
        evaluations[model] = {
            "split_count": len(entries),
            "mae": _summary([entry["mae"] for entry in entries]),
            "rmse": _summary([entry["rmse"] for entry in entries]),
            "r_squared": _summary([entry["r_squared"] for entry in entries]),
            "parameter_stability": {
                name: _summary([entry["parameters"][name] for entry in entries if name in entry["parameters"]])
                for name in parameter_names
            },
            "splits_with_counterexamples": sum(entry["counterexample_count"] > 0 for entry in entries),
            "fold_results": entries,
        }

    status = "completed" if evaluations else "insufficient_data"
    return {
        "status": status, "algorithm_version": ALGORITHM_VERSION,
        "sample_size": len(observations), "folds": folds, "repeats": repeats,
        "seed": seed, "evaluations": evaluations,
        "input_sha256": sha256(json.dumps({
            "observations": observations, "folds": folds, "repeats": repeats,
            "seed": seed, "min_r_squared": min_r_squared,
            "counterexample_tolerance": counterexample_tolerance,
        }, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()).hexdigest(),
        "limitations": [
            "P10-P90 and standard deviation describe observed fold-to-fold variability; they are not confidence intervals or calibrated predictive intervals.",
            "Repeated folds are dependent because training sets overlap; split count is not an independent sample count.",
            "Random K-fold assumes observations are exchangeable; use time-ordered or group-aware validation for temporal, entity or clustered data.",
            "Only proportional and linear candidates supported by the discovery engine are evaluated.",
            "A completed evaluation does not verify a scientific law, causality or future performance.",
            "Results depend on sample size, fold count, seed, measurement quality and caller-supplied tolerance.",
        ],
    }
