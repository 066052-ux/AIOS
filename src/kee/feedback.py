"""Verified execution feedback and incremental knowledge review planning (M039)."""
from __future__ import annotations

from hashlib import sha256
import json
from typing import Any

from .impact_analysis import propagate_revalidation_impact

ALGORITHM_VERSION = "0.39.0"


def _canonical(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":"), allow_nan=False)


def _digest(value: Any) -> str:
    return sha256(_canonical(value).encode("utf-8")).hexdigest()


def validate_task_outcome(*, task: dict[str, Any], result: Any,
                          verification: dict[str, Any]) -> dict[str, Any]:
    """Bind an independently supplied verification report to the exact task/result.

    This validates report structure and fingerprints; it cannot prove that the
    verifier performed a sound experiment or that an external claim is true.
    """
    if not isinstance(task, dict) or not isinstance(task.get("task_id"), str):
        raise ValueError("task must include task_id")
    if not isinstance(task.get("task_sha256"), str) or len(task["task_sha256"]) != 64:
        raise ValueError("task must include its stored SHA-256 fingerprint")
    if not isinstance(verification, dict):
        raise ValueError("verification must be an object")
    required = ("status", "verifier_id", "verified_at", "method", "result_sha256")
    for key in required:
        if not isinstance(verification.get(key), str) or not verification[key].strip():
            raise ValueError(f"verification requires non-empty {key}")
    if verification["status"] not in {"passed", "failed", "review_required"}:
        raise ValueError("verification status must be passed, failed or review_required")
    if verification["result_sha256"] != _digest(result):
        raise ValueError("verification result_sha256 does not match supplied result")
    if verification.get("task_sha256") != task["task_sha256"]:
        raise ValueError("verification task_sha256 does not match stored task fingerprint")
    if verification.get("task_id") != task["task_id"]:
        raise ValueError("verification task_id does not match task")
    evidence_ids = verification.get("evidence_ids", [])
    knowledge_ids = verification.get("affected_knowledge_ids", [])
    for name, values in (("evidence_ids", evidence_ids), ("affected_knowledge_ids", knowledge_ids)):
        if not isinstance(values, list) or any(not isinstance(x, str) or not x.strip() for x in values):
            raise ValueError(f"verification {name} must be a list of non-empty strings")
        if len(set(values)) != len(values):
            raise ValueError(f"verification {name} must contain unique IDs")
    return {
        "status": verification["status"],
        "task_id": task["task_id"],
        "task_sha256": task["task_sha256"],
        "result_sha256": _digest(result),
        "verifier_id": verification["verifier_id"],
        "verified_at": verification["verified_at"],
        "method": verification["method"],
        "evidence_ids": sorted(evidence_ids),
        "affected_knowledge_ids": sorted(knowledge_ids),
        "verification_sha256": _digest(verification),
        "limitations": [
            "Fingerprint matching proves artifact binding, not verifier competence or scientific validity.",
            "The caller is responsible for independent verification and authenticated verifier identity.",
            "Evidence IDs are references supplied by the caller; evidence content is not fetched or independently authenticated.",
        ],
    }


def record_task_feedback(store: Any, *, task_id: str, result: Any,
                         verification: dict[str, Any],
                         knowledge_records: list[dict[str, Any]] | None = None,
                         actor: str, occurred_at: str) -> dict[str, Any]:
    """Persist a verified outcome on the running task and emit a review-only impact plan."""
    if not isinstance(actor, str) or not actor.strip() or not isinstance(occurred_at, str) or not occurred_at.strip():
        raise ValueError("actor and occurred_at are required")
    item = store.get_task(task_id)
    if item is None:
        raise KeyError(task_id)
    if item["state"] != "running":
        raise ValueError("only running tasks can receive execution feedback")
    bound_task = {"task_id": item["task_id"], "task_sha256": item["task_sha256"]}
    checked = validate_task_outcome(task=bound_task, result=result, verification=verification)
    new_state = {"passed": "completed", "failed": "failed",
                 "review_required": "interrupted"}[checked["status"]]
    transition = store.transition_task(
        task_id, expected_state="running", new_state=new_state,
        expected_version=item["version"], actor=actor, occurred_at=occurred_at,
        payload={"result": result, "result_sha256": checked["result_sha256"],
                 "verification": checked, "feedback_algorithm_version": ALGORITHM_VERSION},
    )
    impact = None
    if checked["status"] == "passed" and checked["affected_knowledge_ids"]:
        if knowledge_records is None:
            impact = {"status": "not_run", "reason": "knowledge_records_not_provided"}
        else:
            impact = propagate_revalidation_impact(
                knowledge_records, checked["affected_knowledge_ids"])
    elif checked["status"] == "passed":
        impact = {"status": "no_explicit_knowledge_impact_seeds"}
    else:
        impact = {"status": "deferred_until_verification_passes"}
    return {
        "status": "feedback_recorded",
        "task_transition": transition,
        "verification": checked,
        "knowledge_impact": impact,
        "next_action": (
            "review_revalidation_plan" if isinstance(impact, dict) and impact.get("status") == "revalidation_impact_found"
            else "human_review_required" if checked["status"] != "passed"
            else "collect_explicit_knowledge_dependencies" if impact.get("status") == "not_run"
            else "no_knowledge_revalidation_seed"
        ),
        "algorithm_version": ALGORITHM_VERSION,
        "limitations": [
            "Only the task lifecycle event is persisted; knowledge records and evidence snapshots are not modified.",
            "A passed execution result does not automatically validate or promote any knowledge record.",
            "Impact propagation uses only explicit depends_on edges and emits a review order, not a causal graph.",
            "The host must independently authenticate actors and reviewers and protect the SQLite database.",
        ],
    }
