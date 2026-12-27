from datetime import datetime, timedelta, timezone

import pytest

from kee.retention_policy import RetentionPolicy, RetentionPolicyError


def policy(**overrides):
    values = {
        "version": "prod-2026-01",
        "max_accepted_age_seconds": 300,
        "max_future_skew_seconds": 30,
        "clock_error_bound_seconds": 5,
        "retry_recovery_seconds": 600,
        "safety_margin_seconds": 60,
    }
    values.update(overrides)
    return RetentionPolicy.from_mapping(values)


def test_inbox_horizon_uses_maximum_of_acceptance_and_recovery_windows():
    configured = policy()
    assert configured.inbox_horizon_seconds == max(300 + 30 + 5 + 60, 600 + 60)
    assert configured.inbox_horizon_seconds == 660
    assert configured.pending_grace_seconds == 660


def test_acceptance_window_can_dominate_recovery_window():
    configured = policy(
        max_accepted_age_seconds=3600,
        max_future_skew_seconds=120,
        clock_error_bound_seconds=30,
        retry_recovery_seconds=60,
        safety_margin_seconds=10,
    )
    assert configured.inbox_horizon_seconds == 3760
    assert configured.pending_grace_seconds == 70


def test_cutoffs_are_utc_fixed_and_microsecond_precise():
    configured = policy()
    now = datetime(2026, 12, 27, 12, 0, 0, 123456, tzinfo=timezone.utc)
    cutoffs = configured.calculate_cutoffs(now)
    assert cutoffs.calculated_at == "2026-12-27T12:00:00.123456Z"
    assert cutoffs.inbox_received_before == "2026-12-27T11:49:00.123456Z"
    assert cutoffs.pending_expired_before == "2026-12-27T11:49:00.123456Z"
    assert cutoffs.inbox_horizon_seconds == 660
    assert cutoffs.pending_grace_seconds == 660


def test_cutoffs_reject_naive_and_non_utc_datetimes():
    configured = policy()
    with pytest.raises(RetentionPolicyError, match="timezone-aware"):
        configured.calculate_cutoffs(datetime(2026, 1, 1))
    with pytest.raises(RetentionPolicyError, match="UTC"):
        configured.calculate_cutoffs(
            datetime(2026, 1, 1, tzinfo=timezone(timedelta(hours=8)))
        )


@pytest.mark.parametrize("field", [
    "max_accepted_age_seconds",
    "max_future_skew_seconds",
    "clock_error_bound_seconds",
    "retry_recovery_seconds",
    "safety_margin_seconds",
])
@pytest.mark.parametrize("value", [-1, True, 1.5, "30", None])
def test_policy_rejects_invalid_duration_values(field, value):
    with pytest.raises(RetentionPolicyError):
        policy(**{field: value})


def test_policy_requires_complete_explicit_configuration():
    with pytest.raises(RetentionPolicyError, match="missing fields"):
        RetentionPolicy.from_mapping({"version": "v1"})
    with pytest.raises(RetentionPolicyError, match="unknown fields"):
        policy(unreviewed_default=300)


@pytest.mark.parametrize("version", ["", "  ", "x" * 65, "bad\nversion"])
def test_policy_rejects_invalid_version(version):
    with pytest.raises(RetentionPolicyError, match="version"):
        policy(version=version)


def test_zero_durations_are_explicitly_allowed_without_hidden_defaults():
    configured = policy(
        max_accepted_age_seconds=0,
        max_future_skew_seconds=0,
        clock_error_bound_seconds=0,
        retry_recovery_seconds=0,
        safety_margin_seconds=0,
    )
    assert configured.inbox_horizon_seconds == 0
    assert configured.pending_grace_seconds == 0


def test_policy_round_trip_mapping_is_stable():
    configured = policy()
    assert RetentionPolicy.from_mapping(configured.to_dict()) == configured
