import json
from datetime import datetime, timedelta, timezone

import pytest

from aios_harness.audit_outbox import AuditDispatcher, AuditEnvelope, SQLiteAuditOutbox
from aios_harness.audit_sink import (
    AuditHttpResponse,
    AuditSinkDeliveryError,
    HttpAuditSink,
)


def envelope(event_id="audit:http:1"):
    return AuditEnvelope(
        event_id,
        "tool.completed",
        datetime(2026, 12, 30, tzinfo=timezone.utc),
        {"component": "tool_gateway", "outcome": "succeeded"},
    )


class FakeTransport:
    def __init__(self, response=None, error=None):
        self.response = response or AuditHttpResponse(202)
        self.error = error
        self.requests = []

    def __call__(self, request):
        self.requests.append(request)
        if self.error:
            raise self.error
        return self.response


def test_http_sink_sends_json_and_stable_idempotency_key():
    transport = FakeTransport()
    sink = HttpAuditSink(
        "https://audit.example.test/events",
        transport,
        timeout_seconds=2.5,
        auth_headers=lambda: {"Authorization": "Bearer injected"},
    )
    sink.deliver(envelope())
    request = transport.requests[0]
    assert request.method == "POST"
    assert request.timeout_seconds == 2.5
    assert request.headers["Idempotency-Key"] == "audit:http:1"
    assert request.headers["Content-Type"] == "application/json"
    assert request.headers["Authorization"] == "Bearer injected"
    body = json.loads(request.body)
    assert body["event_id"] == "audit:http:1"
    assert body["event_type"] == "tool.completed"


@pytest.mark.parametrize("status", [200, 201, 202, 204])
def test_http_sink_accepts_success_statuses(status):
    HttpAuditSink(
        "https://audit.example.test/events",
        FakeTransport(AuditHttpResponse(status)),
    ).deliver(envelope())


@pytest.mark.parametrize("status", [408, 425, 429, 500, 502, 503])
def test_http_sink_maps_retryable_status_to_bounded_code(status):
    sink = HttpAuditSink(
        "https://audit.example.test/events",
        FakeTransport(AuditHttpResponse(status)),
    )
    with pytest.raises(AuditSinkDeliveryError) as error:
        sink.deliver(envelope())
    assert error.value.error_code == "sink_http_retryable"


@pytest.mark.parametrize("status", [400, 401, 403, 404, 422])
def test_http_sink_maps_rejected_status_without_response_body_leak(status):
    sink = HttpAuditSink(
        "https://audit.example.test/events",
        FakeTransport(AuditHttpResponse(status)),
    )
    with pytest.raises(AuditSinkDeliveryError) as error:
        sink.deliver(envelope())
    assert error.value.error_code == "sink_http_rejected"


def test_transport_exception_is_sanitized():
    sink = HttpAuditSink(
        "https://audit.example.test/events",
        FakeTransport(error=RuntimeError("private token must not leak")),
    )
    with pytest.raises(AuditSinkDeliveryError) as error:
        sink.deliver(envelope())
    assert str(error.value) == "sink_transport_failed"


def test_auth_provider_exception_is_sanitized():
    def broken_auth():
        raise RuntimeError("secret value")

    sink = HttpAuditSink(
        "https://audit.example.test/events",
        FakeTransport(),
        auth_headers=broken_auth,
    )
    with pytest.raises(AuditSinkDeliveryError) as error:
        sink.deliver(envelope())
    assert str(error.value) == "sink_auth_provider_failed"


def test_auth_provider_cannot_override_idempotency_headers():
    sink = HttpAuditSink(
        "https://audit.example.test/events",
        FakeTransport(),
        auth_headers=lambda: {"idempotency-key": "changed"},
    )
    with pytest.raises(AuditSinkDeliveryError) as error:
        sink.deliver(envelope())
    assert str(error.value) == "sink_auth_header_conflict"


@pytest.mark.parametrize(
    "endpoint",
    [
        "http://audit.example.test/events",
        "https://user:pass@audit.example.test/events",
        "https:///missing-host",
        "https://audit.example.test/events#fragment",
    ],
)
def test_http_sink_rejects_unsafe_endpoint(endpoint):
    with pytest.raises(ValueError):
        HttpAuditSink(endpoint, FakeTransport())


@pytest.mark.parametrize("timeout", [0, -1, True, float("inf"), float("nan")])
def test_http_sink_rejects_invalid_timeout(timeout):
    with pytest.raises(ValueError):
        HttpAuditSink("https://audit.example.test/events", FakeTransport(), timeout_seconds=timeout)


def test_http_sink_rejects_invalid_response_shape():
    sink = HttpAuditSink(
        "https://audit.example.test/events",
        FakeTransport(response=object()),
    )
    with pytest.raises(AuditSinkDeliveryError) as error:
        sink.deliver(envelope())
    assert str(error.value) == "sink_response_invalid"


def test_dispatcher_persists_adapter_error_code_without_exception_details(tmp_path):
    outbox = SQLiteAuditOutbox(str(tmp_path / "audit-sink.db"))
    outbox.enqueue(envelope())
    now = datetime.now(timezone.utc) + timedelta(seconds=1)
    sink = HttpAuditSink(
        "https://audit.example.test/events",
        FakeTransport(AuditHttpResponse(429)),
    )
    result = AuditDispatcher(
        outbox,
        sink,
        worker_id="sink-dispatcher",
        base_retry_seconds=1,
        max_retry_seconds=1,
        clock=lambda: now,
    ).dispatch_once()
    assert result.outcome == "pending"
    with outbox._db() as db:
        stored = db.execute(
            "SELECT last_error_code FROM aios_audit_outbox WHERE event_id = ?",
            ("audit:http:1",),
        ).fetchone()[0]
    assert stored == "sink_http_retryable"


def test_http_sink_rejects_invalid_auth_header_name():
    sink = HttpAuditSink(
        "https://audit.example.test/events",
        FakeTransport(),
        auth_headers=lambda: {"Bad Header": "value"},
    )
    with pytest.raises(AuditSinkDeliveryError) as error:
        sink.deliver(envelope())
    assert str(error.value) == "sink_auth_headers_invalid"


def test_http_sink_redelivers_identical_request_after_sender_crash_before_ack(tmp_path):
    outbox = SQLiteAuditOutbox(str(tmp_path / "audit-crash.db"))
    outbox.enqueue(envelope("audit:http:crash"))
    current = [datetime.now(timezone.utc) + timedelta(seconds=1)]
    transport = FakeTransport(AuditHttpResponse(202))
    sink = HttpAuditSink("https://audit.example.test/events", transport)

    original_acknowledge = outbox.acknowledge
    crashed = [False]

    def crash_before_ack(delivery, *, now):
        if not crashed[0]:
            crashed[0] = True
            raise SystemExit("simulated sender crash before local acknowledgement")
        return original_acknowledge(delivery, now=now)

    outbox.acknowledge = crash_before_ack
    first = AuditDispatcher(
        outbox, sink, worker_id="http-sender-first",
        lease_seconds=5, clock=lambda: current[0],
    )
    with pytest.raises(SystemExit):
        first.dispatch_once()

    assert outbox.status().delivering == 1
    assert len(transport.requests) == 1

    current[0] += timedelta(seconds=6)
    restarted = AuditDispatcher(
        outbox, sink, worker_id="http-sender-restarted",
        lease_seconds=5, clock=lambda: current[0],
    )
    result = restarted.dispatch_once()

    assert result.outcome == "delivered"
    assert len(transport.requests) == 2
    assert transport.requests[0].headers["Idempotency-Key"] == "audit:http:crash"
    assert transport.requests[1].headers["Idempotency-Key"] == "audit:http:crash"
    assert transport.requests[0].body == transport.requests[1].body
    assert outbox.status().delivered == 1