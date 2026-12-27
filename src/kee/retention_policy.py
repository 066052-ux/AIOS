"""Versioned, explicit retention policy calculations for witness sync stores."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Mapping


class RetentionPolicyError(ValueError):
    """Raised when a retention policy or calculation input is invalid."""


_POLICY_FIELDS = {
    "version",
    "max_accepted_age_seconds",
    "max_future_skew_seconds",
    "clock_error_bound_seconds",
    "retry_recovery_seconds",
    "safety_margin_seconds",
}


def _seconds(value: object, field: str, *, allow_zero: bool = True) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise RetentionPolicyError(f"{field} must be an integer number of seconds")
    if value < 0 or (not allow_zero and value == 0):
        qualifier = "positive" if not allow_zero else "non-negative"
        raise RetentionPolicyError(f"{field} must be a {qualifier} integer")
    return value


def _utc_datetime(value: datetime, field: str) -> datetime:
    if not isinstance(value, datetime):
        raise RetentionPolicyError(f"{field} must be a datetime")
    if value.tzinfo is None or value.utcoffset() is None:
        raise RetentionPolicyError(f"{field} must be timezone-aware")
    if value.utcoffset() != timedelta(0):
        raise RetentionPolicyError(f"{field} must use UTC")
    return value.astimezone(timezone.utc)


def _format_utc(value: datetime) -> str:
    return value.isoformat(timespec="microseconds").replace("+00:00", "Z")


@dataclass(frozen=True, slots=True)
class RetentionCutoffs:
    """One immutable UTC snapshot shared by all batches in a maintenance run."""

    calculated_at: str
    inbox_received_before: str
    pending_expired_before: str
    inbox_horizon_seconds: int
    pending_grace_seconds: int


@dataclass(frozen=True, slots=True)
class RetentionPolicy:
    """Deployment-supplied inputs; no production retention defaults are implied."""

    version: str
    max_accepted_age_seconds: int
    max_future_skew_seconds: int
    clock_error_bound_seconds: int
    retry_recovery_seconds: int
    safety_margin_seconds: int

    def __post_init__(self) -> None:
        if (not isinstance(self.version, str) or not self.version.strip()
                or len(self.version) > 64
                or any(ord(char) < 32 or ord(char) == 127 for char in self.version)):
            raise RetentionPolicyError("version must be a non-empty printable string of at most 64 characters")
        for field in (
            "max_accepted_age_seconds",
            "max_future_skew_seconds",
            "clock_error_bound_seconds",
            "retry_recovery_seconds",
            "safety_margin_seconds",
        ):
            _seconds(getattr(self, field), field)

    @classmethod
    def from_mapping(cls, values: Mapping[str, object]) -> "RetentionPolicy":
        """Load a complete policy mapping and reject missing or unknown fields."""
        if not isinstance(values, Mapping):
            raise RetentionPolicyError("policy must be a mapping")
        keys = set(values)
        missing = _POLICY_FIELDS - keys
        unknown = keys - _POLICY_FIELDS
        if missing:
            raise RetentionPolicyError(f"policy is missing fields: {', '.join(sorted(missing))}")
        if unknown:
            raise RetentionPolicyError(f"policy has unknown fields: {', '.join(sorted(unknown))}")
        return cls(**{key: values[key] for key in _POLICY_FIELDS})  # type: ignore[arg-type]

    @property
    def inbox_horizon_seconds(self) -> int:
        """H = max(A + F + C + M, R + M), in whole seconds."""
        acceptance_horizon = (
            self.max_accepted_age_seconds
            + self.max_future_skew_seconds
            + self.clock_error_bound_seconds
            + self.safety_margin_seconds
        )
        recovery_horizon = self.retry_recovery_seconds + self.safety_margin_seconds
        return max(acceptance_horizon, recovery_horizon)

    @property
    def pending_grace_seconds(self) -> int:
        """G = retry/recovery window plus safety margin."""
        return self.retry_recovery_seconds + self.safety_margin_seconds

    def calculate_cutoffs(self, now: datetime) -> RetentionCutoffs:
        """Calculate fixed UTC cutoffs once; callers reuse them across all batches."""
        current = _utc_datetime(now, "now")
        inbox_cutoff = current - timedelta(seconds=self.inbox_horizon_seconds)
        pending_cutoff = current - timedelta(seconds=self.pending_grace_seconds)
        return RetentionCutoffs(
            calculated_at=_format_utc(current),
            inbox_received_before=_format_utc(inbox_cutoff),
            pending_expired_before=_format_utc(pending_cutoff),
            inbox_horizon_seconds=self.inbox_horizon_seconds,
            pending_grace_seconds=self.pending_grace_seconds,
        )

    def to_dict(self) -> dict[str, str | int]:
        return {
            "version": self.version,
            "max_accepted_age_seconds": self.max_accepted_age_seconds,
            "max_future_skew_seconds": self.max_future_skew_seconds,
            "clock_error_bound_seconds": self.clock_error_bound_seconds,
            "retry_recovery_seconds": self.retry_recovery_seconds,
            "safety_margin_seconds": self.safety_margin_seconds,
        }
