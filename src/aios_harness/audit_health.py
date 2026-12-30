"""Pure, aggregate-only alert evaluation for H007 audit outbox health."""
from __future__ import annotations

from dataclasses import dataclass
import math

from .audit_outbox import AuditOutboxHealth


@dataclass(frozen=True)
class AuditHealthThresholds:
    """Deployment-tunable thresholds; values are counts or seconds."""

    pending_due_warning: int = 100
    oldest_pending_age_warning_seconds: float = 300.0
    expired_leases_critical: int = 0
    dead_letter_critical: int = 0

    def __post_init__(self) -> None:
        for name in ("pending_due_warning", "expired_leases_critical", "dead_letter_critical"):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                raise ValueError(f"{name} must be a non-negative integer")
        age = self.oldest_pending_age_warning_seconds
        if isinstance(age, bool) or not isinstance(age, (int, float)) or not math.isfinite(age) or age < 0:
            raise ValueError("oldest_pending_age_warning_seconds must be finite and non-negative")


@dataclass(frozen=True)
class AuditHealthAlert:
    """A bounded alert signal with no event IDs, payloads, or exception text."""

    code: str
    severity: str
    observed: int | float
    threshold: int | float
    unit: str


def evaluate_audit_outbox_health(
    health: AuditOutboxHealth,
    thresholds: AuditHealthThresholds = AuditHealthThresholds(),
) -> tuple[AuditHealthAlert, ...]:
    """Evaluate a health snapshot deterministically; this function performs no I/O."""
    if not isinstance(health, AuditOutboxHealth):
        raise TypeError("health must be AuditOutboxHealth")
    if not isinstance(thresholds, AuditHealthThresholds):
        raise TypeError("thresholds must be AuditHealthThresholds")

    alerts: list[AuditHealthAlert] = []
    checks = (
        ("pending_due", "warning", health.pending_due, thresholds.pending_due_warning, "events"),
        (
            "oldest_pending_age",
            "warning",
            health.oldest_pending_age_seconds,
            thresholds.oldest_pending_age_warning_seconds,
            "seconds",
        ),
        ("expired_leases", "critical", health.expired_leases, thresholds.expired_leases_critical, "leases"),
        ("dead_letter", "critical", health.dead_letter, thresholds.dead_letter_critical, "events"),
    )
    for code, severity, observed, threshold, unit in checks:
        if observed > threshold:
            alerts.append(AuditHealthAlert(code, severity, observed, threshold, unit))
    return tuple(alerts)
