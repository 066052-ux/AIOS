"""Fail-closed retention decisions for H007 audit records.

This module deliberately performs no deletion and no persistence I/O.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import math
from typing import Literal


RetentionReason = Literal[
    "eligible", "not_delivered", "missing_delivery_time",
    "within_retention", "legal_hold", "hold_state_unknown",
]


@dataclass(frozen=True)
class AuditRetentionPolicy:
    retention_seconds: float

    def __post_init__(self) -> None:
        value = self.retention_seconds
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise ValueError("retention_seconds must be a finite positive number")
        if not math.isfinite(float(value)) or value <= 0:
            raise ValueError("retention_seconds must be a finite positive number")


@dataclass(frozen=True)
class AuditRetentionDecision:
    eligible: bool
    reason: RetentionReason
    retain_until: datetime | None


def _utc(value: datetime, name: str) -> datetime:
    if not isinstance(value, datetime) or value.tzinfo is None or value.utcoffset() is None:
        raise ValueError(f"{name} must be timezone-aware")
    return value.astimezone(timezone.utc)


def evaluate_audit_retention(
    *,
    policy: AuditRetentionPolicy,
    status: str,
    delivered_at: datetime | None,
    now: datetime,
    legal_hold: bool | None,
    hold_state_verified: bool,
) -> AuditRetentionDecision:
    """Evaluate one record; unknown/unverified hold state always fails closed."""
    if not isinstance(policy, AuditRetentionPolicy):
        raise ValueError("policy must be AuditRetentionPolicy")
    current = _utc(now, "now")
    if not isinstance(hold_state_verified, bool):
        raise ValueError("hold_state_verified must be bool")
    if legal_hold is not None and not isinstance(legal_hold, bool):
        raise ValueError("legal_hold must be bool or None")

    if not hold_state_verified or legal_hold is None:
        return AuditRetentionDecision(False, "hold_state_unknown", None)
    if legal_hold:
        return AuditRetentionDecision(False, "legal_hold", None)
    if status != "delivered":
        return AuditRetentionDecision(False, "not_delivered", None)
    if delivered_at is None:
        return AuditRetentionDecision(False, "missing_delivery_time", None)

    delivered = _utc(delivered_at, "delivered_at")
    retain_until = delivered + timedelta(seconds=float(policy.retention_seconds))
    if current < retain_until:
        return AuditRetentionDecision(False, "within_retention", retain_until)
    return AuditRetentionDecision(True, "eligible", retain_until)
