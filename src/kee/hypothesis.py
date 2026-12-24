"""Auditable, falsifiable hypothesis generation and assessment (M015)."""
from __future__ import annotations

import hashlib
import json
from math import isfinite
from typing import Any

from .synthesis import Claim, Evidence, synthesize, report_to_dict

ALGORITHM_VERSION = "0.15.0"


def _digest(value: Any) -> str:
    raw = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def generate_hypotheses(relations: list[dict[str, Any]]) -> dict[str, Any]:
    """Turn explicit structural-analogy candidates into reviewable, not-yet-testable hypotheses."""
    if not isinstance(relations, list):
        raise ValueError("relations must be a list")
    hypotheses = []
    seen: set[str] = set()
    rejected = []
    for index, relation in enumerate(relations):
        if not isinstance(relation, dict):
            rejected.append({"index": index, "reason": "relation must be an object"})
            continue
        relation_id = relation.get("relation_id")
        left, right = relation.get("left_record"), relation.get("right_record")
        if not all(isinstance(x, str) and x.strip() for x in (relation_id, left, right)):
            rejected.append({"index": index, "reason": "relation_id and record ids are required"})
            continue
        if relation.get("status") not in {"candidate", "provisional", "hypothesis"}:
            rejected.append({"relation_id": relation_id, "reason": "relation is not an eligible candidate"})
            continue
        if relation_id in seen:
            rejected.append({"relation_id": relation_id, "reason": "duplicate relation_id"})
            continue
        seen.add(relation_id)
        hypothesis_id = f"hypothesis:{relation_id}"
        hypotheses.append({
            "hypothesis_id": hypothesis_id,
            "claim": f"{left} and {right} may share a structural analogy; this does not imply equivalence or causal transfer.",
            "basis_relation_id": relation_id,
            "source_record_ids": [left, right],
            "scope": {
                "left_domains": relation.get("left_domains", []),
                "right_domains": relation.get("right_domains", []),
                "assumptions": relation.get("assumptions", []),
            },
            "predictions": [],
            "falsification_conditions": [
                "Reject the analogy if matched quantities are not semantically or dimensionally compatible.",
                "Reject transfer if boundary conditions or governing assumptions differ.",
                "Reject the analogy if a reproducible counterexample violates a stated prediction.",
            ],
            "evidence_required": [
                "Independent source confirming the meaning and units of matched variables.",
                "Domain-specific derivation or empirical test under stated boundary conditions.",
                "At least one attempt to find a counterexample.",
            ],
            "source_refs": relation.get("source_refs", []),
            "status": "hypothesis",
            "testability": "not_testable_until_predictions_are_specified",
        })
    return {
        "status": "hypotheses_generated" if hypotheses else "no_hypotheses",
        "algorithm_version": ALGORITHM_VERSION,
        "hypotheses": hypotheses,
        "rejected": rejected,
        "limitations": [
            "A structural analogy is only a hypothesis source, not proof of mathematical equivalence.",
            "Generated hypotheses intentionally contain no invented quantitative predictions.",
            "Human/domain review must specify measurable predictions, scope and falsification criteria.",
        ],
    }


def assess_hypothesis(hypothesis: dict[str, Any], *,
                      evidence: list[dict[str, Any]] | None = None,
                      numeric_tests: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    """Assess explicit evidence and numeric predictions; preserve uncertainty and counterexamples."""
    if not isinstance(hypothesis, dict):
        raise ValueError("hypothesis must be an object")
    hid, claim_text = hypothesis.get("hypothesis_id"), hypothesis.get("claim")
    if not isinstance(hid, str) or not hid.strip() or not isinstance(claim_text, str) or not claim_text.strip():
        raise ValueError("hypothesis_id and claim must be non-empty strings")
    predictions = hypothesis.get("predictions", [])
    falsification = hypothesis.get("falsification_conditions", [])
    required = hypothesis.get("evidence_required", [])
    for key, value in (("predictions", predictions), ("falsification_conditions", falsification), ("evidence_required", required)):
        if not isinstance(value, list) or any(not isinstance(x, str) or not x.strip() for x in value):
            raise ValueError(f"{key} must be a list of non-empty strings")
    tests = numeric_tests or []
    if not isinstance(tests, list):
        raise ValueError("numeric_tests must be a list")
    seen_tests: set[str] = set()
    counterexamples = []
    test_results = []
    for index, item in enumerate(tests):
        if not isinstance(item, dict):
            raise ValueError("each numeric test must be an object")
        test_id = item.get("test_id")
        observed, predicted, tolerance = item.get("observed"), item.get("predicted"), item.get("tolerance")
        if not isinstance(test_id, str) or not test_id.strip() or test_id in seen_tests:
            raise ValueError("numeric test ids must be unique non-empty strings")
        seen_tests.add(test_id)
        if any(isinstance(v, bool) or not isinstance(v, (int, float)) or not isfinite(v) for v in (observed, predicted, tolerance)) or tolerance < 0:
            raise ValueError("observed, predicted and non-negative tolerance must be finite numbers")
        residual = observed - predicted
        passed = abs(residual) <= tolerance
        result = {"test_id": test_id, "observed": observed, "predicted": predicted,
                  "residual": round(residual, 10), "tolerance": tolerance,
                  "status": "passed" if passed else "counterexample"}
        test_results.append(result)
        if not passed:
            counterexamples.append(result)

    raw_evidence = evidence or []
    if not isinstance(raw_evidence, list):
        raise ValueError("evidence must be a list")
    claim_id = hid
    evidence_objects = []
    for item in raw_evidence:
        if not isinstance(item, dict):
            raise ValueError("each evidence item must be an object")
        payload = dict(item)
        payload["claim_id"] = claim_id
        evidence_objects.append(Evidence(**payload))
    synthesis = report_to_dict(synthesize([Claim(claim_id, claim_text)], evidence_objects))
    assessment = synthesis["assessments"][0]
    if counterexamples:
        status = "rejected"
    elif assessment["status"] == "conflicted":
        status = "conflicted"
    elif assessment["status"] == "provisional":
        status = "provisional"
    else:
        status = "hypothesis"
    testable = bool(predictions and falsification and required)
    if counterexamples:
        status = "rejected"
    return {
        "hypothesis_id": hid,
        "status": status,
        "testability": "testable" if testable else "incomplete_specification",
        "prediction_tests": test_results,
        "counterexamples": counterexamples,
        "evidence_assessment": assessment,
        "evidence_synthesis": synthesis,
        "input_sha256": _digest({"hypothesis": hypothesis, "evidence": raw_evidence, "numeric_tests": tests}),
        "algorithm_version": ALGORITHM_VERSION,
        "limitations": [
            "Numeric tests compare caller-supplied observed and predicted values; the engine does not derive predictions.",
            "Tolerance must be chosen and justified by the caller, including measurement uncertainty and units.",
            "A passed test does not prove a hypothesis; tests may be dependent or unrepresentative.",
            "Evidence scores are transparent weights, not probabilities; observational evidence does not establish causation.",
            "This assessment never promotes a hypothesis to verified knowledge.",
        ],
    }
