"""Read-only retention health diagnostics and recovery guidance.

Health checks never run cleanup, mutate stores, retry failed work, or schedule jobs.
The embedding host remains responsible for invoking checks and approving recovery.
"""
from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from .retention_policy import RetentionPolicy


class RetentionHealthError(ValueError):
    """Raised when health-check inputs are malformed."""


_REQUIRED_METHODS = {
    "replay_store": (
        ("delete_received_before", "pending cleanup interface"),
        ("delete_expired_pending_requests", "pending-request cleanup interface"),
    ),
    "request_store": (
        ("delete_processed_before", "processed-request cleanup interface"),
    ),
}
_OPTIONAL_OBSERVATIONS = {"audit_store", "metrics", "last_run"}
_RUN_STATUSES = {"completed", "completed_with_backlog", "failed"}


def _check(name: str, status: str, detail: str) -> dict[str, str]:
    return {"name": name, "status": status, "detail": detail}


def _recovery_guidance(
    checks: list[dict[str, str]], *, strict_observability: bool = False,
) -> list[dict[str, str]]:
    guidance: list[dict[str, str]] = []
    for item in checks:
        status = item["status"]
        if status in {"unhealthy", "degraded"} or (
            strict_observability and item["name"] in _OPTIONAL_OBSERVATIONS
            and status in {"not_configured", "unknown"}
        ):
            if status in {"not_configured", "unknown"}:
                action = {
                    "audit_store": "Configure an audit store and verify a read-only event query before declaring strict observability ready.",
                    "metrics": "Configure a metrics collector and verify its snapshot before declaring strict observability ready.",
                    "last_run": "Supply an authoritative last-run summary from the host's persisted run state.",
                }.get(item["name"])
            else:
                action = {
                    "policy": "Review the deployed retention policy and its versioned configuration; do not weaken retention windows without approval.",
                    "replay_store": "Verify the replay-store connection, schema, permissions, and SQLite availability before a separately approved retry.",
                    "request_store": "Verify the request-store connection, schema, permissions, and SQLite availability before a separately approved retry.",
                    "audit_store": "Restore audit-store readability and capacity; preserve existing audit records and investigate write failures.",
                    "metrics": "Inspect the in-process metrics collector and host instrumentation; metrics degradation does not justify repeating cleanup.",
                    "last_run": "Inspect the associated audit events and store state, then decide whether a bounded maintenance rerun is safe.",
                }.get(item["name"])
            guidance.append({
                "check": item["name"],
                "action": action or "Investigate the reported condition before taking an explicitly approved recovery action.",
                "automatic": "false",
            })
    return guidance


def check_retention_liveness() -> dict[str, Any]:
    """Return process-level liveness only; this performs no dependency I/O."""
    return {
        "status": "alive",
        "checks": [_check("process", "healthy", "The health-check function is executing.")],
        "limitations": ["This is not a dependency or readiness check."],
    }


def check_retention_readiness(
    *,
    policy: RetentionPolicy,
    replay_store: object,
    request_store: object,
    audit_store: object | None = None,
    metrics: object | None = None,
    last_run: Mapping[str, object] | None = None,
    strict_observability: bool = False,
) -> dict[str, Any]:
    """Inspect configuration and read-only interfaces; never execute cleanup.

    Core mode preserves the original readiness contract. Strict observability
    additionally requires healthy audit, metrics, and last-run observations.
    """
    if not isinstance(strict_observability, bool):
        raise RetentionHealthError("strict_observability must be a boolean")

    profile = "strict_observability" if strict_observability else "core"
    checks: list[dict[str, str]] = []

    if isinstance(policy, RetentionPolicy):
        try:
            policy.to_dict()
        except Exception:
            checks.append(_check("policy", "unhealthy", "Policy serialization/validation failed."))
        else:
            checks.append(_check("policy", "healthy", f"Policy {policy.version} is structurally valid."))
    else:
        checks.append(_check("policy", "unhealthy", "A RetentionPolicy instance is required."))

    for store_name, requirements in _REQUIRED_METHODS.items():
        store = replay_store if store_name == "replay_store" else request_store
        missing = [method for method, _ in requirements if not callable(getattr(store, method, None))]
        if missing:
            checks.append(_check(store_name, "unhealthy", "Missing required methods: " + ", ".join(missing)))
        else:
            checks.append(_check(
                store_name, "healthy",
                "Required cleanup interfaces are present; underlying database reachability was not probed.",
            ))

    if audit_store is None:
        checks.append(_check("audit_store", "not_configured", "No audit store was supplied; audit health is unknown."))
    elif not callable(getattr(audit_store, "list_events", None)):
        checks.append(_check("audit_store", "unhealthy", "Audit store does not expose the read-only list_events interface."))
    else:
        try:
            audit_store.list_events(limit=1)
        except Exception as exc:
            checks.append(_check("audit_store", "unhealthy", f"Read-only audit query failed ({type(exc).__name__})."))
        else:
            checks.append(_check("audit_store", "healthy", "Read-only audit query succeeded."))

    if metrics is None:
        checks.append(_check("metrics", "not_configured", "No metrics collector was supplied; metrics health is unknown."))
    elif not callable(getattr(metrics, "snapshot", None)):
        checks.append(_check("metrics", "unhealthy", "Metrics collector does not expose snapshot()."))
    else:
        try:
            snapshot = metrics.snapshot()
            if not isinstance(snapshot, Mapping):
                raise TypeError("snapshot must be a mapping")
        except Exception as exc:
            checks.append(_check("metrics", "unhealthy", f"Metrics snapshot failed ({type(exc).__name__})."))
        else:
            checks.append(_check("metrics", "healthy", "In-process metrics snapshot succeeded."))

    if last_run is None:
        checks.append(_check("last_run", "not_configured", "No last-run summary was supplied; recent maintenance outcome is unknown."))
    elif not isinstance(last_run, Mapping):
        checks.append(_check("last_run", "unhealthy", "Last-run summary must be a mapping."))
    else:
        status = last_run.get("status")
        if status == "completed":
            checks.append(_check("last_run", "healthy", "Most recently supplied maintenance run completed."))
        elif status == "completed_with_backlog":
            checks.append(_check("last_run", "degraded", "The last run reached its bounded batch limit; exact remaining backlog is not implied."))
        elif status == "failed":
            checks.append(_check("last_run", "unhealthy", "The last supplied maintenance run failed."))
        else:
            checks.append(_check("last_run", "unknown", "Last-run status is absent or unsupported."))

    required_failures = [
        item for item in checks
        if item["name"] in {"policy", "replay_store", "request_store"}
        and item["status"] != "healthy"
    ]
    optional_degradation = [
        item for item in checks
        if item["name"] in _OPTIONAL_OBSERVATIONS
        and item["status"] in {"unhealthy", "degraded"}
    ]
    strict_observation_gaps = [
        item for item in checks
        if strict_observability
        and item["name"] in _OPTIONAL_OBSERVATIONS
        and item["status"] in {"not_configured", "unknown"}
    ]
    if required_failures:
        readiness = "not_ready"
    elif optional_degradation or strict_observation_gaps:
        readiness = "degraded"
    else:
        readiness = "ready"

    return {
        "status": readiness,
        "profile": profile,
        "checks": checks,
        "recovery_guidance": _recovery_guidance(
            checks, strict_observability=strict_observability,
        ),
        "limitations": [
            "Readiness validates policy structure and required method presence, not live database connectivity.",
            "Optional components marked not_configured or unknown have not been verified.",
            "No cleanup, retry, schema migration, repair, or state mutation is performed.",
            "A ready result is not proof that a future cleanup operation will succeed.",
        ],
    }


__all__ = ["RetentionHealthError", "check_retention_liveness", "check_retention_readiness"]
