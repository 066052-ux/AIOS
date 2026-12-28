"""Operational metrics, readiness, retention assessment, audit review, and failure acceptance."""
from __future__ import annotations

import math
import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from enum import Enum
from threading import RLock
from types import MappingProxyType
from typing import Callable, ClassVar, Mapping, Protocol

from .approval import ApprovalEvent, ApprovalEventType


class OperationalError(RuntimeError):
    pass


class HealthStatus(str, Enum):
    HEALTHY = "healthy"
    DEGRADED = "degraded"
    UNHEALTHY = "unhealthy"


class ReadinessStatus(str, Enum):
    READY = "ready"
    DEGRADED = "degraded"
    NOT_READY = "not_ready"


class RetentionDisposition(str, Enum):
    KEEP = "keep"
    EXPIRED = "expired"
    LEGAL_HOLD = "legal_hold"


class AuditVerdict(str, Enum):
    PASS = "pass"
    REVIEW = "review"
    FAIL = "fail"


class AuditSeverity(str, Enum):
    WARNING = "warning"
    FAILURE = "failure"


class AcceptanceStatus(str, Enum):
    PASSED = "passed"
    FAILED = "failed"


def _aware(value: datetime, name: str) -> None:
    if not isinstance(value, datetime) or value.tzinfo is None or value.utcoffset() is None:
        raise ValueError(f"{name} must be timezone-aware")


@dataclass(frozen=True)
class MetricEvent:
    name: str
    value: float
    at: datetime
    labels: Mapping[str, str]

    ALLOWED_NAMES: ClassVar[frozenset[str]] = frozenset({
        "run.started", "run.completed", "run.failed", "step.completed",
        "tool.outcome", "approval.created", "approval.consumed",
        "context.items", "evaluation.verdict", "recovery.action",
    })
    ALLOWED_LABELS: ClassVar[frozenset[str]] = frozenset({
        "component", "task_class", "risk_tier", "outcome", "status", "action",
    })
    ALLOWED_LABEL_VALUES: ClassVar[Mapping[str, frozenset[str]]] = MappingProxyType({
        "component": frozenset({
            "aios", "harness", "kee", "tool_gateway", "approval",
            "context", "evaluator", "recovery", "operations", "storage",
        }),
        "task_class": frozenset({
            "ANSWER", "RESEARCH", "ANALYSIS", "DECISION",
            "EXECUTION", "LEARNING", "EVOLUTION",
        }),
        "risk_tier": frozenset({"low", "moderate", "high", "critical"}),
        "outcome": frozenset({
            "succeeded", "rejected", "failed", "unknown", "partial",
            "accept", "review", "reject", "passed",
        }),
        "status": frozenset({
            "healthy", "degraded", "unhealthy", "ready", "not_ready",
            "pending", "approved", "rejected", "revoked", "expired",
            "consumed", "succeeded", "failed", "paused", "cancelled",
            "unknown", "accept", "review", "reject",
        }),
        "action": frozenset({
            "no_action", "retry_read_only", "reconcile_side_effect",
            "resume_paused_run", "request_human_review", "created",
            "approved", "consumed", "rejected", "revoked", "expired",
        }),
    })

    def __post_init__(self) -> None:
        if self.name not in self.ALLOWED_NAMES:
            raise ValueError("metric name is not in the bounded allowlist")
        if isinstance(self.value, bool) or not isinstance(self.value, (int, float)) or not math.isfinite(self.value):
            raise ValueError("metric value must be finite")
        _aware(self.at, "at")
        labels = dict(self.labels)
        if set(labels) - self.ALLOWED_LABELS:
            raise ValueError("metric labels contain high-cardinality or disallowed keys")
        for key, value in labels.items():
            if not isinstance(value, str) or not value or len(value) > 64:
                raise ValueError("metric label values must be non-empty strings of at most 64 characters")
            if value not in self.ALLOWED_LABEL_VALUES[key]:
                raise ValueError(f"metric label value for {key} is not in the low-cardinality allowlist")
        object.__setattr__(self, "labels", MappingProxyType(labels))


class MetricRecorder(Protocol):
    def record(self, event: MetricEvent) -> None: ...


class InMemoryMetricRecorder:
    """Bounded process-local metrics sink; no external telemetry transport."""

    def __init__(self, max_events: int = 10000) -> None:
        if isinstance(max_events, bool) or not isinstance(max_events, int) or max_events < 1:
            raise ValueError("max_events must be a positive integer")
        self._max_events = max_events
        self._events: list[MetricEvent] = []
        self._lock = RLock()

    def record(self, event: MetricEvent) -> None:
        if not isinstance(event, MetricEvent):
            raise ValueError("event must be a MetricEvent")
        with self._lock:
            if len(self._events) >= self._max_events:
                raise OperationalError("metrics buffer capacity reached")
            self._events.append(event)

    def snapshot(self) -> tuple[MetricEvent, ...]:
        with self._lock:
            return tuple(self._events)


class OperationalTelemetry:
    def __init__(self, recorder: MetricRecorder) -> None:
        if not callable(getattr(recorder, "record", None)):
            raise ValueError("recorder must implement record")
        self._recorder = recorder

    def emit(
        self, name: str, value: float = 1.0,
        labels: Mapping[str, str] | None = None,
        *, at: datetime | None = None,
    ) -> MetricEvent:
        event = MetricEvent(
            name=name, value=value, at=at or datetime.now(timezone.utc),
            labels=labels or {},
        )
        self._recorder.record(event)
        return event


@dataclass(frozen=True)
class HealthCheck:
    component: str
    status: HealthStatus
    reason_code: str
    checked_at: datetime

    def __post_init__(self) -> None:
        for name in ("component", "reason_code"):
            value = getattr(self, name)
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"{name} must be a non-empty string")
        if not isinstance(self.status, HealthStatus):
            raise ValueError("status must be a HealthStatus")
        _aware(self.checked_at, "checked_at")


@dataclass(frozen=True)
class ReadinessReport:
    status: ReadinessStatus
    ready: bool
    checks: tuple[HealthCheck, ...]
    evaluated_at: datetime

    def __post_init__(self) -> None:
        if not isinstance(self.status, ReadinessStatus) or not isinstance(self.ready, bool):
            raise ValueError("invalid readiness report status")
        checks = tuple(self.checks)
        if any(not isinstance(x, HealthCheck) for x in checks):
            raise ValueError("checks must contain HealthCheck objects")
        _aware(self.evaluated_at, "evaluated_at")
        object.__setattr__(self, "checks", checks)


class ReadinessGate:
    """Evaluates injected probes; it does not start or repair dependencies."""

    def __init__(
        self,
        probes: Mapping[str, Callable[[], HealthCheck]],
        *,
        required_components: tuple[str, ...],
    ) -> None:
        self._probes = dict(probes)
        if any(not isinstance(name, str) or not name.strip() for name in self._probes):
            raise ValueError("probe component names must be non-empty strings")
        self._required = tuple(required_components)
        if not self._required or len(set(self._required)) != len(self._required):
            raise ValueError("required_components must be non-empty and unique")
        if any(not isinstance(x, str) or not x.strip() for x in self._required):
            raise ValueError("required component names must be non-empty strings")
        if any(not callable(probe) for probe in self._probes.values()):
            raise ValueError("all probes must be callable")

    def evaluate(self, *, at: datetime | None = None) -> ReadinessReport:
        now = at or datetime.now(timezone.utc)
        _aware(now, "at")
        checks: list[HealthCheck] = []
        for component in sorted(set(self._probes) | set(self._required)):
            probe = self._probes.get(component)
            if probe is None:
                checks.append(HealthCheck(component, HealthStatus.UNHEALTHY, "required_probe_missing", now))
                continue
            try:
                result = probe()
                if not isinstance(result, HealthCheck) or result.component != component:
                    raise ValueError("probe returned an invalid component result")
                checks.append(result)
            except Exception:
                checks.append(HealthCheck(component, HealthStatus.UNHEALTHY, "probe_failed", now))
        required = [check for check in checks if check.component in self._required]
        if all(check.status is HealthStatus.HEALTHY for check in required):
            return ReadinessReport(ReadinessStatus.READY, True, tuple(checks), now)
        if any(check.status is HealthStatus.UNHEALTHY for check in required):
            return ReadinessReport(ReadinessStatus.NOT_READY, False, tuple(checks), now)
        return ReadinessReport(ReadinessStatus.DEGRADED, False, tuple(checks), now)


@dataclass(frozen=True)
class RetentionRecord:
    record_ref: str
    category: str
    created_at: datetime
    legal_hold: bool = False

    def __post_init__(self) -> None:
        for name in ("record_ref", "category"):
            value = getattr(self, name)
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"{name} must be a non-empty string")
        _aware(self.created_at, "created_at")
        if not isinstance(self.legal_hold, bool):
            raise ValueError("legal_hold must be a boolean")


@dataclass(frozen=True)
class RetentionPolicy:
    retention_seconds_by_category: Mapping[str, int]
    default_retention_seconds: int

    def __post_init__(self) -> None:
        if isinstance(self.default_retention_seconds, bool) or not isinstance(self.default_retention_seconds, int) or self.default_retention_seconds < 1:
            raise ValueError("default_retention_seconds must be a positive integer")
        values = dict(self.retention_seconds_by_category)
        for category, seconds in values.items():
            if not isinstance(category, str) or not category.strip():
                raise ValueError("retention category must be a non-empty string")
            if isinstance(seconds, bool) or not isinstance(seconds, int) or seconds < 1:
                raise ValueError("category retention must be a positive integer")
        object.__setattr__(self, "retention_seconds_by_category", MappingProxyType(values))


@dataclass(frozen=True)
class RetentionAssessment:
    record_ref: str
    disposition: RetentionDisposition
    expires_at: datetime | None
    reason_code: str


class RetentionPlanner:
    """Classifies retention state only; never deletes or archives records."""

    def assess(
        self, records: tuple[RetentionRecord, ...], policy: RetentionPolicy,
        *, at: datetime | None = None,
    ) -> tuple[RetentionAssessment, ...]:
        now = at or datetime.now(timezone.utc)
        _aware(now, "at")
        if not isinstance(policy, RetentionPolicy):
            raise ValueError("policy must be a RetentionPolicy")
        output: list[RetentionAssessment] = []
        seen: set[str] = set()
        for record in records:
            if not isinstance(record, RetentionRecord):
                raise ValueError("records must contain RetentionRecord objects")
            if record.record_ref in seen:
                raise ValueError("retention record references must be unique")
            seen.add(record.record_ref)
            ttl = policy.retention_seconds_by_category.get(
                record.category, policy.default_retention_seconds
            )
            expires_at = record.created_at + timedelta(seconds=ttl)
            if record.legal_hold:
                disposition, reason = RetentionDisposition.LEGAL_HOLD, "LEGAL_HOLD_ACTIVE"
            elif now >= expires_at:
                disposition, reason = RetentionDisposition.EXPIRED, "RETENTION_PERIOD_ELAPSED"
            else:
                disposition, reason = RetentionDisposition.KEEP, "WITHIN_RETENTION_PERIOD"
            output.append(RetentionAssessment(record.record_ref, disposition, expires_at, reason))
        return tuple(output)


@dataclass(frozen=True)
class AuditFinding:
    severity: AuditSeverity
    code: str
    message: str
    event_ref: str | None = None


@dataclass(frozen=True)
class AuditReviewReport:
    approval_ref: str
    verdict: AuditVerdict
    findings: tuple[AuditFinding, ...]
    reviewed_at: datetime

    def __post_init__(self) -> None:
        if not isinstance(self.approval_ref, str) or not self.approval_ref.strip():
            raise ValueError("approval_ref must be a non-empty string")
        if not isinstance(self.verdict, AuditVerdict):
            raise ValueError("verdict must be an AuditVerdict")
        findings = tuple(self.findings)
        if any(not isinstance(x, AuditFinding) for x in findings):
            raise ValueError("findings must contain AuditFinding objects")
        _aware(self.reviewed_at, "reviewed_at")
        object.__setattr__(self, "findings", findings)


class AuditReviewer:
    """Reviews an ordered approval event stream for state/version/binding integrity."""

    _MUTATING = frozenset({
        ApprovalEventType.APPROVED, ApprovalEventType.REJECTED,
        ApprovalEventType.REVOKED, ApprovalEventType.EXPIRED,
        ApprovalEventType.CONSUMED,
    })

    def review(
        self, events: tuple[ApprovalEvent, ...], *,
        approval_ref: str | None = None, at: datetime | None = None,
    ) -> AuditReviewReport:
        now = at or datetime.now(timezone.utc)
        _aware(now, "at")
        events = tuple(events)
        if not events:
            return AuditReviewReport(
                approval_ref or "unknown", AuditVerdict.FAIL,
                (AuditFinding(AuditSeverity.FAILURE, "AUDIT_EMPTY", "approval audit stream is empty"),),
                now,
            )
        if not isinstance(events[0], ApprovalEvent):
            return AuditReviewReport(
                approval_ref or "unknown", AuditVerdict.FAIL,
                (AuditFinding(AuditSeverity.FAILURE, "INVALID_EVENT", "first audit entry is not an ApprovalEvent"),),
                now,
            )
        ref = approval_ref or events[0].approval_ref
        findings: list[AuditFinding] = []
        seen_ids: set[str] = set()
        previous_version = -1
        previous_at: datetime | None = None
        binding_digest: str | None = None
        status = "missing"
        for index, event in enumerate(events):
            if not isinstance(event, ApprovalEvent):
                findings.append(AuditFinding(AuditSeverity.FAILURE, "INVALID_EVENT", "audit stream contains an invalid event"))
                continue
            if event.approval_ref != ref:
                findings.append(AuditFinding(AuditSeverity.FAILURE, "APPROVAL_REF_MISMATCH", "event belongs to another approval", event.event_id))
            if event.event_id in seen_ids:
                findings.append(AuditFinding(AuditSeverity.FAILURE, "DUPLICATE_EVENT_ID", "audit event ID is duplicated", event.event_id))
            seen_ids.add(event.event_id)
            if binding_digest is None:
                binding_digest = event.binding_digest
            elif event.binding_digest != binding_digest:
                findings.append(AuditFinding(AuditSeverity.FAILURE, "BINDING_DIGEST_CHANGED", "approval binding digest changed", event.event_id))
            if previous_at is not None and event.at < previous_at:
                findings.append(AuditFinding(AuditSeverity.FAILURE, "EVENT_TIME_REGRESSION", "audit event time moved backwards", event.event_id))
            previous_at = event.at
            if event.record_version < previous_version:
                findings.append(AuditFinding(AuditSeverity.FAILURE, "VERSION_REGRESSION", "approval record version moved backwards", event.event_id))
            if index == 0:
                if event.event_type is not ApprovalEventType.CREATED or event.record_version != 0:
                    findings.append(AuditFinding(AuditSeverity.FAILURE, "CREATION_EVENT_MISSING", "first event must be CREATED at version 0", event.event_id))
                else:
                    status = "pending"
            else:
                if event.event_type in self._MUTATING:
                    if event.record_version != previous_version + 1:
                        findings.append(AuditFinding(AuditSeverity.FAILURE, "VERSION_STEP_INVALID", "mutating event must increment version exactly once", event.event_id))
                elif event.record_version != previous_version:
                    findings.append(AuditFinding(AuditSeverity.FAILURE, "NONMUTATING_VERSION_CHANGED", "non-mutating event cannot change record version", event.event_id)
                    )
                if event.event_type is ApprovalEventType.CREATED:
                    findings.append(AuditFinding(AuditSeverity.FAILURE, "DUPLICATE_CREATED_EVENT", "CREATED may appear only once", event.event_id))
                elif event.event_type is ApprovalEventType.APPROVED:
                    if status != "pending":
                        findings.append(AuditFinding(AuditSeverity.FAILURE, "INVALID_APPROVAL_TRANSITION", "APPROVED must follow PENDING", event.event_id))
                    status = "approved"
                elif event.event_type is ApprovalEventType.REJECTED:
                    if status != "pending":
                        findings.append(AuditFinding(AuditSeverity.FAILURE, "INVALID_REJECTION_TRANSITION", "REJECTED must follow PENDING", event.event_id))
                    status = "rejected"
                elif event.event_type is ApprovalEventType.REVOKED:
                    if status not in {"pending", "approved"}:
                        findings.append(AuditFinding(AuditSeverity.FAILURE, "INVALID_REVOCATION_TRANSITION", "REVOKED must follow PENDING or APPROVED", event.event_id))
                    status = "revoked"
                elif event.event_type is ApprovalEventType.EXPIRED:
                    if status not in {"pending", "approved"}:
                        findings.append(AuditFinding(AuditSeverity.FAILURE, "INVALID_EXPIRY_TRANSITION", "EXPIRED must follow PENDING or APPROVED", event.event_id))
                    status = "expired"
                elif event.event_type is ApprovalEventType.CONSUMED:
                    if status != "approved":
                        findings.append(AuditFinding(AuditSeverity.FAILURE, "INVALID_CONSUME_TRANSITION", "CONSUMED must follow APPROVED", event.event_id))
                    status = "consumed"
            previous_version = event.record_version
        if events and events[0].approval_ref != ref:
            findings.append(AuditFinding(AuditSeverity.FAILURE, "APPROVAL_REF_MISMATCH", "first event does not match requested approval"))
        if any(f.severity is AuditSeverity.FAILURE for f in findings):
            verdict = AuditVerdict.FAIL
        elif findings:
            verdict = AuditVerdict.REVIEW
        else:
            verdict = AuditVerdict.PASS
            findings.append(AuditFinding(AuditSeverity.WARNING, "AUDIT_CHAIN_VALID", "approval audit sequence and binding are internally consistent"))
        return AuditReviewReport(ref, verdict, tuple(findings), now)


@dataclass(frozen=True)
class AcceptanceCase:
    case_id: str
    runner: Callable[[], bool]
    critical: bool = True

    def __post_init__(self) -> None:
        if not isinstance(self.case_id, str) or not self.case_id.strip():
            raise ValueError("case_id must be a non-empty string")
        if not callable(self.runner):
            raise ValueError("runner must be callable")
        if not isinstance(self.critical, bool):
            raise ValueError("critical must be a boolean")


@dataclass(frozen=True)
class AcceptanceResult:
    case_id: str
    status: AcceptanceStatus
    reason_code: str
    duration_ms: float
    critical: bool

    def __post_init__(self) -> None:
        if not isinstance(self.case_id, str) or not self.case_id.strip():
            raise ValueError("case_id must be a non-empty string")
        if not isinstance(self.status, AcceptanceStatus):
            raise ValueError("status must be an AcceptanceStatus")
        if not isinstance(self.reason_code, str) or not self.reason_code.strip():
            raise ValueError("reason_code must be a non-empty string")
        if isinstance(self.duration_ms, bool) or not isinstance(self.duration_ms, (int, float)) or not math.isfinite(self.duration_ms) or self.duration_ms < 0:
            raise ValueError("duration_ms must be finite and non-negative")
        if not isinstance(self.critical, bool):
            raise ValueError("critical must be a boolean")


@dataclass(frozen=True)
class AcceptanceReport:
    results: tuple[AcceptanceResult, ...]
    passed: bool
    completed_at: datetime

    def __post_init__(self) -> None:
        results = tuple(self.results)
        if any(not isinstance(result, AcceptanceResult) for result in results):
            raise ValueError("results must contain AcceptanceResult objects")
        if not isinstance(self.passed, bool):
            raise ValueError("passed must be a boolean")
        _aware(self.completed_at, "completed_at")
        expected = all(
            result.status is AcceptanceStatus.PASSED or not result.critical
            for result in results
        )
        if self.passed is not expected:
            raise ValueError("passed must match critical acceptance case outcomes")
        object.__setattr__(self, "results", results)


class OperationalAcceptanceSuite:
    """Runs injected, isolated failure-injection cases sequentially."""

    def __init__(
        self, *, max_cases: int = 100, max_case_duration_seconds: float = 30.0
    ) -> None:
        if isinstance(max_cases, bool) or not isinstance(max_cases, int) or max_cases < 1:
            raise ValueError("max_cases must be a positive integer")
        if isinstance(max_case_duration_seconds, bool) or not isinstance(
            max_case_duration_seconds, (int, float)
        ) or not math.isfinite(max_case_duration_seconds) or max_case_duration_seconds <= 0:
            raise ValueError("max_case_duration_seconds must be finite and positive")
        self._max_cases = max_cases
        self._max_case_duration_seconds = float(max_case_duration_seconds)

    def run(
        self, cases: tuple[AcceptanceCase, ...], *,
        at: datetime | None = None,
    ) -> AcceptanceReport:
        cases = tuple(cases)
        if any(not isinstance(case, AcceptanceCase) for case in cases):
            raise ValueError("cases must contain AcceptanceCase objects")
        if len(cases) > self._max_cases:
            raise OperationalError("acceptance case budget exceeded")
        if len({case.case_id for case in cases}) != len(cases):
            raise ValueError("acceptance case IDs must be unique")
        results: list[AcceptanceResult] = []
        for case in cases:
            started = time.monotonic()
            try:
                passed = case.runner() is True
                reason = "CASE_PASSED" if passed else "ASSERTION_RETURNED_FALSE"
            except Exception:
                passed = False
                reason = "CASE_RAISED_EXCEPTION"
            duration = max(0.0, (time.monotonic() - started) * 1000.0)
            if duration > self._max_case_duration_seconds * 1000.0:
                passed = False
                reason = "CASE_TIME_BUDGET_EXCEEDED"
            results.append(AcceptanceResult(
                case.case_id,
                AcceptanceStatus.PASSED if passed else AcceptanceStatus.FAILED,
                reason, duration, case.critical,
            ))
        now = at or datetime.now(timezone.utc)
        _aware(now, "at")
        passed = all(
            result.status is AcceptanceStatus.PASSED or not result.critical
            for result in results
        )
        return AcceptanceReport(tuple(results), passed, now)
