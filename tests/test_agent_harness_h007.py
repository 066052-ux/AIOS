from datetime import datetime, timedelta, timezone
from time import sleep

import pytest

from aios_harness.approval import ApprovalEvent, ApprovalEventType
from aios_harness.ops import (
    AcceptanceCase, AcceptanceStatus, AuditReviewer, AuditSeverity,
    AuditVerdict, HealthCheck, HealthStatus, InMemoryMetricRecorder,
    MetricEvent, OperationalAcceptanceSuite, OperationalError,
    OperationalTelemetry, ReadinessGate, ReadinessStatus, RetentionDisposition,
    RetentionPlanner, RetentionPolicy, RetentionRecord,
)


NOW = datetime(2026, 12, 28, 5, 0, tzinfo=timezone.utc)


def check(component, status=HealthStatus.HEALTHY, reason="ok"):
    return HealthCheck(component, status, reason, NOW)


def test_readiness_is_ready_when_all_required_probes_are_healthy():
    gate = ReadinessGate(
        {"harness": lambda: check("harness"), "kee": lambda: check("kee")},
        required_components=("harness", "kee"),
    )
    report = gate.evaluate(at=NOW)
    assert report.ready is True
    assert report.status is ReadinessStatus.READY


def test_missing_required_probe_makes_system_not_ready():
    gate = ReadinessGate({"harness": lambda: check("harness")}, required_components=("harness", "kee"))
    report = gate.evaluate(at=NOW)
    assert report.ready is False
    assert report.status is ReadinessStatus.NOT_READY
    assert any(x.reason_code == "required_probe_missing" for x in report.checks)


def test_degraded_required_component_is_not_ready():
    gate = ReadinessGate(
        {"harness": lambda: check("harness", HealthStatus.DEGRADED, "dependency_slow")},
        required_components=("harness",),
    )
    report = gate.evaluate(at=NOW)
    assert report.status is ReadinessStatus.DEGRADED
    assert report.ready is False


def test_probe_exception_fails_closed():
    def broken():
        raise RuntimeError("private health detail")
    report = ReadinessGate({"db": broken}, required_components=("db",)).evaluate(at=NOW)
    assert report.status is ReadinessStatus.NOT_READY
    assert report.checks[0].reason_code == "probe_failed"


def test_metrics_allow_bounded_names_and_low_cardinality_labels():
    recorder = InMemoryMetricRecorder(max_events=2)
    telemetry = OperationalTelemetry(recorder)
    event = telemetry.emit("run.completed", labels={"task_class": "RESEARCH", "outcome": "succeeded"}, at=NOW)
    assert event.name == "run.completed"
    assert len(recorder.snapshot()) == 1


def test_metrics_reject_user_identifiers_and_unknown_metric_names():
    with pytest.raises(ValueError, match="disallowed keys"):
        MetricEvent("run.completed", 1, NOW, {"user_id": "user:123"})
    with pytest.raises(ValueError, match="allowlist"):
        MetricEvent("secret.metric", 1, NOW, {})


def test_metrics_buffer_is_bounded():
    recorder = InMemoryMetricRecorder(max_events=1)
    recorder.record(MetricEvent("run.started", 1, NOW, {}))
    with pytest.raises(OperationalError):
        recorder.record(MetricEvent("run.completed", 1, NOW, {}))


def test_retention_planner_classifies_keep_expired_and_legal_hold_without_deleting():
    records = (
        RetentionRecord("r-keep", "run", NOW - timedelta(seconds=10)),
        RetentionRecord("r-expired", "run", NOW - timedelta(seconds=1000)),
        RetentionRecord("r-hold", "run", NOW - timedelta(seconds=1000), legal_hold=True),
    )
    policy = RetentionPolicy({"run": 300}, default_retention_seconds=600)
    results = RetentionPlanner().assess(records, policy, at=NOW)
    assert [x.disposition for x in results] == [
        RetentionDisposition.KEEP, RetentionDisposition.EXPIRED,
        RetentionDisposition.LEGAL_HOLD,
    ]
    assert len(results) == 3


def test_retention_references_must_be_unique():
    record = RetentionRecord("same", "run", NOW)
    with pytest.raises(ValueError, match="unique"):
        RetentionPlanner().assess((record, record), RetentionPolicy({}, 60), at=NOW)


def event(ref, event_type, version, at, event_id, digest="a" * 64):
    return ApprovalEvent(
        event_id=event_id, approval_ref=ref, event_type=event_type,
        actor_ref="actor:1", at=at, record_version=version,
        reason_code=event_type.value, binding_digest=digest,
    )


def valid_events():
    return (
        event("approval:1", ApprovalEventType.CREATED, 0, NOW, "e0"),
        event("approval:1", ApprovalEventType.APPROVED, 1, NOW + timedelta(seconds=1), "e1"),
        event("approval:1", ApprovalEventType.CONSUMED, 2, NOW + timedelta(seconds=2), "e2"),
        event("approval:1", ApprovalEventType.VERIFICATION_DENIED, 2, NOW + timedelta(seconds=3), "e3"),
    )


def test_audit_reviewer_accepts_valid_single_use_approval_chain():
    report = AuditReviewer().review(valid_events(), at=NOW + timedelta(seconds=4))
    assert report.verdict is AuditVerdict.PASS
    assert report.approval_ref == "approval:1"


def test_audit_reviewer_detects_version_regression():
    events = valid_events()
    corrupted = events[:2] + (replace_event(events[2], record_version=0),)
    report = AuditReviewer().review(corrupted, at=NOW + timedelta(seconds=4))
    assert report.verdict is AuditVerdict.FAIL
    assert any(f.code == "VERSION_REGRESSION" for f in report.findings)


def replace_event(original, **changes):
    from dataclasses import replace
    return replace(original, **changes)


def test_audit_reviewer_detects_binding_digest_change():
    events = valid_events()
    corrupted = events[:2] + (replace_event(events[2], binding_digest="b" * 64),)
    report = AuditReviewer().review(corrupted, at=NOW + timedelta(seconds=4))
    assert report.verdict is AuditVerdict.FAIL
    assert any(f.code == "BINDING_DIGEST_CHANGED" for f in report.findings)


def test_audit_reviewer_detects_invalid_state_transition():
    events = (
        event("approval:2", ApprovalEventType.CREATED, 0, NOW, "a0"),
        event("approval:2", ApprovalEventType.CONSUMED, 1, NOW + timedelta(seconds=1), "a1"),
    )
    report = AuditReviewer().review(events, at=NOW + timedelta(seconds=2))
    assert report.verdict is AuditVerdict.FAIL
    assert any(f.code == "INVALID_CONSUME_TRANSITION" for f in report.findings)


def test_audit_reviewer_rejects_empty_stream():
    report = AuditReviewer().review((), approval_ref="approval:missing", at=NOW)
    assert report.verdict is AuditVerdict.FAIL
    assert report.findings[0].code == "AUDIT_EMPTY"


def test_audit_reviewer_detects_duplicate_event_ids():
    events = valid_events()
    corrupted = events[:2] + (replace_event(events[2], event_id="e1"),)
    report = AuditReviewer().review(corrupted, at=NOW + timedelta(seconds=4))
    assert report.verdict is AuditVerdict.FAIL
    assert any(f.code == "DUPLICATE_EVENT_ID" for f in report.findings)


def test_failure_injection_suite_collects_pass_fail_and_sanitizes_exceptions():
    cases = (
        AcceptanceCase("permission-deny", lambda: True),
        AcceptanceCase("unknown-side-effect", lambda: False),
        AcceptanceCase("adapter-crash", lambda: (_ for _ in ()).throw(RuntimeError("private detail"))),
    )
    report = OperationalAcceptanceSuite().run(cases, at=NOW)
    assert report.passed is False
    assert [x.status for x in report.results] == [
        AcceptanceStatus.PASSED, AcceptanceStatus.FAILED, AcceptanceStatus.FAILED
    ]
    assert report.results[-1].reason_code == "CASE_RAISED_EXCEPTION"


def test_noncritical_failure_does_not_fail_acceptance_suite():
    report = OperationalAcceptanceSuite().run(
        (AcceptanceCase("optional-telemetry", lambda: False, critical=False),),
        at=NOW,
    )
    assert report.passed is True
    assert report.results[0].status is AcceptanceStatus.FAILED


def test_acceptance_case_ids_must_be_unique():
    case = AcceptanceCase("same", lambda: True)
    with pytest.raises(ValueError, match="unique"):
        OperationalAcceptanceSuite().run((case, case), at=NOW)

def test_audit_reviewer_rejects_non_event_first_entry():
    report = AuditReviewer().review(("not-an-event",), approval_ref="approval:bad", at=NOW)
    assert report.verdict is AuditVerdict.FAIL
    assert report.findings[0].code == "INVALID_EVENT"


def test_audit_reviewer_detects_duplicate_created_event():
    events = valid_events()
    duplicate = replace_event(events[1], event_type=ApprovalEventType.CREATED, record_version=0)
    report = AuditReviewer().review((events[0], duplicate), at=NOW + timedelta(seconds=2))
    assert report.verdict is AuditVerdict.FAIL
    assert any(f.code == "DUPLICATE_CREATED_EVENT" for f in report.findings)


def test_metric_label_values_must_be_from_finite_low_cardinality_sets():
    with pytest.raises(ValueError, match="low-cardinality allowlist"):
        MetricEvent("run.completed", 1, NOW, {"component": "customer:123"})
    accepted = MetricEvent(
        "run.completed", 1, NOW,
        {"component": "harness", "status": "accept"},
    )
    assert accepted.labels["component"] == "harness"


def test_acceptance_suite_enforces_maximum_case_count():
    suite = OperationalAcceptanceSuite(max_cases=1)
    cases = (AcceptanceCase("one", lambda: True), AcceptanceCase("two", lambda: True))
    with pytest.raises(OperationalError, match="case budget"):
        suite.run(cases, at=NOW)


def test_acceptance_suite_marks_over_budget_case_failed_after_callback_returns():
    suite = OperationalAcceptanceSuite(max_case_duration_seconds=0.001)
    report = suite.run(
        (AcceptanceCase("slow", lambda: (sleep(0.01) or True)),),
        at=NOW,
    )
    assert report.passed is False
    assert report.results[0].status is AcceptanceStatus.FAILED
    assert report.results[0].reason_code == "CASE_TIME_BUDGET_EXCEEDED"
