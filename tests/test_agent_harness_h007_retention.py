from datetime import datetime, timedelta, timezone

import pytest

from aios_harness.audit_retention import (
    AuditRetentionPolicy,
    evaluate_audit_retention,
)


T0 = datetime(2026, 12, 1, tzinfo=timezone.utc)


def decide(**overrides):
    args = {
        "policy": AuditRetentionPolicy(3600),
        "status": "delivered",
        "delivered_at": T0,
        "now": T0 + timedelta(seconds=3600),
        "legal_hold": False,
        "hold_state_verified": True,
    }
    args.update(overrides)
    return evaluate_audit_retention(**args)


def test_retention_is_eligible_at_exact_expiry_boundary():
    result = decide()
    assert result.eligible is True
    assert result.reason == "eligible"
    assert result.retain_until == T0 + timedelta(seconds=3600)


def test_retention_is_not_eligible_before_expiry():
    result = decide(now=T0 + timedelta(seconds=3599))
    assert result.eligible is False
    assert result.reason == "within_retention"


@pytest.mark.parametrize("status", ["pending", "delivering", "dead", "unknown"])
def test_non_delivered_records_are_never_retention_eligible(status):
    result = decide(status=status)
    assert result.eligible is False
    assert result.reason == "not_delivered"


def test_active_legal_hold_blocks_retention():
    result = decide(legal_hold=True)
    assert result.eligible is False
    assert result.reason == "legal_hold"


@pytest.mark.parametrize(
    "legal_hold,verified",
    [(None, True), (False, False), (True, False)],
)
def test_unknown_or_unverified_hold_state_fails_closed(legal_hold, verified):
    result = decide(legal_hold=legal_hold, hold_state_verified=verified)
    assert result.eligible is False
    assert result.reason == "hold_state_unknown"


def test_missing_delivery_timestamp_blocks_retention():
    result = decide(delivered_at=None)
    assert result.eligible is False
    assert result.reason == "missing_delivery_time"


def test_timezone_offsets_are_normalized_to_utc():
    delivered = datetime(2026, 12, 1, 8, tzinfo=timezone(timedelta(hours=8)))
    result = decide(
        delivered_at=delivered,
        now=datetime(2026, 12, 1, 9, tzinfo=timezone(timedelta(hours=8))),
    )
    assert result.eligible is True
    assert result.retain_until == datetime(2026, 12, 1, 1, tzinfo=timezone.utc)


@pytest.mark.parametrize("value", [0, -1, True, float("inf"), float("nan"), "3600"])
def test_retention_policy_rejects_invalid_duration(value):
    with pytest.raises(ValueError):
        AuditRetentionPolicy(value)


def test_retention_rejects_naive_timestamps():
    with pytest.raises(ValueError, match="timezone-aware"):
        decide(now=datetime(2026, 12, 1, 1))


def test_retention_rejects_non_boolean_hold_verification():
    with pytest.raises(ValueError, match="must be bool"):
        decide(hold_state_verified=1)
