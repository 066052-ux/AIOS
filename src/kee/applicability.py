"""Declared-scope applicability and failure-boundary checks (M019)."""
from __future__ import annotations

from hashlib import sha256
import json
from math import isfinite
from typing import Any

ALGORITHM_VERSION = "0.19.0"
_ALLOWED_ASSUMPTION_STATES = {"satisfied", "violated", "unknown"}


def _fingerprint(value: Any) -> str:
    raw = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)
    return sha256(raw.encode("utf-8")).hexdigest()


def assess_model_applicability(
    model: dict[str, Any],
    inputs: dict[str, Any],
    *,
    observed_counterexamples: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Check a model against caller-declared bounds, assumptions and counterexamples.

    This is a contract checker, not a truth detector: it does not infer missing
    assumptions, estimate domain boundaries or validate model equations.
    """
    if not isinstance(model, dict):
        raise ValueError("model must be an object")
    if not isinstance(inputs, dict):
        raise ValueError("inputs must be an object")
    model_id = model.get("model_id")
    if not isinstance(model_id, str) or not model_id.strip():
        raise ValueError("model requires a non-empty model_id")
    bounds = model.get("input_bounds", {})
    if not isinstance(bounds, dict):
        raise ValueError("input_bounds must be an object")
    required = model.get("required_inputs", list(bounds))
    if not isinstance(required, list) or any(not isinstance(x, str) or not x for x in required):
        raise ValueError("required_inputs must be a list of non-empty names")
    assumptions = model.get("assumptions", [])
    if not isinstance(assumptions, list) or any(not isinstance(x, dict) for x in assumptions):
        raise ValueError("assumptions must be a list of objects")
    examples = observed_counterexamples if observed_counterexamples is not None else []
    if not isinstance(examples, list) or any(not isinstance(x, dict) for x in examples):
        raise ValueError("observed_counterexamples must be a list of objects")

    violations: list[dict[str, Any]] = []
    unknowns: list[dict[str, Any]] = []
    missing: list[str] = []
    checked: list[dict[str, Any]] = []
    for name in required:
        if name not in inputs:
            missing.append(name)
            continue
        value = inputs[name]
        if isinstance(value, bool) or not isinstance(value, (int, float)) or not isfinite(value):
            violations.append({"type": "invalid_input", "input": name, "value": str(value)})
            continue
        if name in bounds:
            bound = bounds[name]
            if not isinstance(bound, dict) or set(bound) != {"min", "max"}:
                raise ValueError(f"bound for {name} must contain min and max")
            low, high = bound["min"], bound["max"]
            if any(isinstance(v, bool) or not isinstance(v, (int, float)) or not isfinite(v) for v in (low, high)) or low > high:
                raise ValueError(f"bound for {name} must have finite min <= max")
            in_range = low <= value <= high
            checked.append({"input": name, "value": value, "min": low, "max": high, "in_range": in_range})
            if not in_range:
                violations.append({"type": "out_of_declared_bounds", "input": name, "value": value, "min": low, "max": high})

    if missing:
        unknowns.append({"type": "missing_required_inputs", "inputs": missing})
    for item in assumptions:
        name = item.get("name")
        state = item.get("status", "unknown")
        if not isinstance(name, str) or not name:
            raise ValueError("each assumption requires a non-empty name")
        if state not in _ALLOWED_ASSUMPTION_STATES:
            raise ValueError(f"assumption {name} status must be satisfied, violated or unknown")
        if state == "violated":
            violations.append({"type": "assumption_violated", "assumption": name, "evidence": item.get("evidence")})
        elif state == "unknown":
            unknowns.append({"type": "assumption_unverified", "assumption": name})

    for index, item in enumerate(examples):
        violations.append({
            "type": "observed_counterexample",
            "counterexample_id": item.get("id", f"counterexample-{index + 1}"),
            "description": item.get("description", "Caller-supplied counterexample"),
        })

    lifecycle = model.get("status", "provisional")
    if lifecycle in {"deprecated", "rejected", "invalid"}:
        violations.append({"type": "model_lifecycle_block", "status": lifecycle})
    elif lifecycle not in {"verified", "provisional", "hypothesis", "candidate"}:
        unknowns.append({"type": "unknown_model_lifecycle", "status": lifecycle})

    if violations:
        status = "stop_use"
    elif missing or unknowns:
        status = "insufficient_context"
    else:
        status = "within_declared_scope_not_verified"
    return {
        "status": status,
        "model_id": model_id,
        "algorithm_version": ALGORITHM_VERSION,
        "stop_use": status == "stop_use",
        "checked_bounds": checked,
        "violations": violations,
        "unknowns": unknowns,
        "input_sha256": _fingerprint({"model": model, "inputs": inputs, "counterexamples": examples}),
        "limitations": [
            "Checks only caller-declared assumptions, bounds, lifecycle state and supplied counterexamples.",
            "Does not infer or learn domain boundaries, validate equations, establish causality or prove model truth.",
            "Within declared scope is not a verification or guarantee of predictive performance.",
            "Missing or unknown assumptions require human review before operational reliance.",
        ],
    }
