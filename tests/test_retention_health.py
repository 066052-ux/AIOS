from datetime import datetime, timezone

import pytest

from kee.retention_health import check_retention_liveness, check_retention_readiness
from kee.retention_metrics import RetentionMetrics
from kee.retention_policy import RetentionPolicy


def make_policy():
    return RetentionPolicy(
        version="health-test-v1", max_accepted_age_seconds=300,
        max_future_skew_seconds=30, clock_error_bound_seconds=5,
        retry_recovery_seconds=600, safety_margin_seconds=20,
    )


class Replay:
    def delete_received_before(self, cutoff, *, batch_size):
        raise AssertionError("health check must not execute cleanup")

    def delete_expired_pending_requests(self, now, *, grace_seconds, batch_size):
        raise AssertionError("health check must not execute cleanup")


class Requests:
    def delete_processed_before(self, cutoff, *, batch_size):
        raise AssertionError("health check must not execute cleanup")


def test_liveness_is_process_only_and_does_not_claim_readiness():
    result = check_retention_liveness()
    assert result["status"] == "alive"
    assert result["checks"][0]["name"] == "process"
    assert "readiness" in result["limitations"][0]


def test_readiness_reports_required_interfaces_and_optional_unknowns():
    result = check_retention_readiness(
        policy=make_policy(), replay_store=Replay(), request_store=Requests(),
    )
    assert result["status"] == "ready"
    statuses = {item["name"]: item["status"] for item in result["checks"]}
    assert statuses["policy"] == "healthy"
    assert statuses["replay_store"] == "healthy"
    assert statuses["request_store"] == "healthy"
    assert statuses["audit_store"] == "not_configured"
    assert statuses["metrics"] == "not_configured"
    assert statuses["last_run"] == "not_configured"


def test_missing_required_store_method_makes_readiness_not_ready():
    class BrokenReplay:
        def delete_received_before(self, cutoff, *, batch_size):
            pass

    result = check_retention_readiness(
        policy=make_policy(), replay_store=BrokenReplay(), request_store=Requests(),
    )
    assert result["status"] == "not_ready"
    assert any(item["name"] == "replay_store" and item["status"] == "unhealthy"
               for item in result["checks"])
    assert result["recovery_guidance"]
    assert all(item["automatic"] == "false" for item in result["recovery_guidance"])


def test_optional_component_degradation_is_visible_without_cleanup():
    class BrokenAudit:
        def list_events(self, *, limit):
            raise OSError("private error text must not leak")

    result = check_retention_readiness(
        policy=make_policy(), replay_store=Replay(), request_store=Requests(),
        audit_store=BrokenAudit(), metrics=RetentionMetrics(),
        last_run={"status": "completed_with_backlog"},
    )
    assert result["status"] == "degraded"
    audit = next(item for item in result["checks"] if item["name"] == "audit_store")
    assert audit["status"] == "unhealthy"
    assert "private error text" not in audit["detail"]
    last_run = next(item for item in result["checks"] if item["name"] == "last_run")
    assert last_run["status"] == "degraded"


@pytest.mark.parametrize("last_run_status,expected", [
    ("completed", "healthy"),
    ("completed_with_backlog", "degraded"),
    ("failed", "unhealthy"),
    ("unknown-status", "unknown"),
])
def test_last_run_status_is_not_inferred(last_run_status, expected):
    result = check_retention_readiness(
        policy=make_policy(), replay_store=Replay(), request_store=Requests(),
        last_run={"status": last_run_status},
    )
    check = next(item for item in result["checks"] if item["name"] == "last_run")
    assert check["status"] == expected


def test_health_does_not_claim_database_connectivity():
    result = check_retention_readiness(
        policy=make_policy(), replay_store=Replay(), request_store=Requests(),
    )
    replay = next(item for item in result["checks"] if item["name"] == "replay_store")
    assert "not probed" in replay["detail"]
    assert "not proof" in result["limitations"][-1]
