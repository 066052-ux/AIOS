from dataclasses import FrozenInstanceError

import pytest

from aios_harness.audit_outbox import AuditOutboxHealth
from aios_harness.audit_health import (
    AuditHealthThresholds,
    evaluate_audit_outbox_health,
)


def snapshot(**changes):
    values = {
        "pending_total": 12,
        "pending_due": 5,
        "delivering": 2,
        "expired_leases": 0,
        "dead_letter": 0,
        "oldest_pending_age_seconds": 30.0,
        "oldest_delivery_lease_remaining_seconds": 8.0,
    }
    values.update(changes)
    return AuditOutboxHealth(**values)


def test_health_alerts_are_empty_at_exact_threshold_boundaries():
    thresholds = AuditHealthThresholds(
        pending_due_warning=5,
        oldest_pending_age_warning_seconds=30,
        expired_leases_critical=0,
        dead_letter_critical=0,
    )
    assert evaluate_audit_outbox_health(snapshot(), thresholds) == ()


def test_health_alerts_emit_deterministic_codes_and_severities():
    health = snapshot(
        pending_due=8,
        expired_leases=1,
        dead_letter=2,
        oldest_pending_age_seconds=45.5,
    )
    alerts = evaluate_audit_outbox_health(
        health,
        AuditHealthThresholds(
            pending_due_warning=5,
            oldest_pending_age_warning_seconds=30,
            expired_leases_critical=0,
            dead_letter_critical=1,
        ),
    )
    assert [(a.code, a.severity, a.observed, a.threshold, a.unit) for a in alerts] == [
        ("pending_due", "warning", 8, 5, "events"),
        ("oldest_pending_age", "warning", 45.5, 30, "seconds"),
        ("expired_leases", "critical", 1, 0, "leases"),
        ("dead_letter", "critical", 2, 1, "events"),
    ]
    assert all(not hasattr(alert, "event_id") and not hasattr(alert, "payload") for alert in alerts)


def test_zero_thresholds_disable_only_when_metric_is_zero():
    thresholds = AuditHealthThresholds(
        pending_due_warning=0,
        oldest_pending_age_warning_seconds=0,
        expired_leases_critical=0,
        dead_letter_critical=0,
    )
    alerts = evaluate_audit_outbox_health(snapshot(), thresholds)
    assert [alert.code for alert in alerts] == [
        "pending_due", "oldest_pending_age"
    ]


@pytest.mark.parametrize(
    "kwargs",
    [
        {"pending_due_warning": -1},
        {"pending_due_warning": True},
        {"expired_leases_critical": 1.5},
        {"dead_letter_critical": -1},
        {"oldest_pending_age_warning_seconds": float("nan")},
        {"oldest_pending_age_warning_seconds": float("inf")},
        {"oldest_pending_age_warning_seconds": True},
    ],
)
def test_thresholds_reject_invalid_values(kwargs):
    with pytest.raises(ValueError):
        AuditHealthThresholds(**kwargs)


def test_health_evaluator_rejects_untyped_inputs():
    with pytest.raises(TypeError, match="AuditOutboxHealth"):
        evaluate_audit_outbox_health(object())
    with pytest.raises(TypeError, match="AuditHealthThresholds"):
        evaluate_audit_outbox_health(snapshot(), object())
