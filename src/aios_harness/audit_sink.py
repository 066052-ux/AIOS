"""Injected-transport HTTP adapter for H007 audit delivery.

No network client, credentials, or endpoint discovery is bundled here.
"""
from __future__ import annotations

from dataclasses import dataclass
import json
import math
from typing import Callable, Mapping, Protocol
from urllib.parse import urlsplit

from .audit_outbox import AuditEnvelope


@dataclass(frozen=True)
class AuditHttpRequest:
    method: str
    url: str
    headers: Mapping[str, str]
    body: bytes
    timeout_seconds: float


@dataclass(frozen=True)
class AuditHttpResponse:
    status_code: int


class AuditHttpTransport(Protocol):
    def __call__(self, request: AuditHttpRequest) -> AuditHttpResponse: ...


class AuditSinkDeliveryError(RuntimeError):
    """Safe, bounded failure code; never contains transport exception text."""

    def __init__(self, error_code: str) -> None:
        self.error_code = error_code
        super().__init__(error_code)


class HttpAuditSink:
    """Deliver envelopes over an injected HTTP transport.

    Receiver-side atomic idempotency by Idempotency-Key is mandatory for
    duplicate-effect prevention. This adapter itself makes no exactly-once claim.
    """

    def __init__(
        self,
        endpoint: str,
        transport: AuditHttpTransport,
        *,
        timeout_seconds: float = 5.0,
        auth_headers: Callable[[], Mapping[str, str]] | None = None,
    ) -> None:
        if not isinstance(endpoint, str):
            raise ValueError("endpoint must be an HTTPS URL")
        parsed = urlsplit(endpoint)
        if parsed.scheme != "https" or not parsed.netloc or parsed.username or parsed.password or parsed.fragment:
            raise ValueError("endpoint must be an absolute HTTPS URL without userinfo or fragment")
        if not callable(transport):
            raise ValueError("transport must be callable")
        if isinstance(timeout_seconds, bool) or not isinstance(timeout_seconds, (int, float)):
            raise ValueError("timeout_seconds must be finite and positive")
        if not math.isfinite(float(timeout_seconds)) or timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be finite and positive")
        if auth_headers is not None and not callable(auth_headers):
            raise ValueError("auth_headers must be callable")
        self.endpoint = endpoint
        self.transport = transport
        self.timeout_seconds = float(timeout_seconds)
        self.auth_headers = auth_headers

    def deliver(self, envelope: AuditEnvelope) -> None:
        if not isinstance(envelope, AuditEnvelope):
            raise ValueError("envelope must be AuditEnvelope")
        headers: dict[str, str] = {}
        if self.auth_headers is not None:
            try:
                supplied = self.auth_headers()
            except Exception:
                raise AuditSinkDeliveryError("sink_auth_provider_failed") from None
            if not isinstance(supplied, Mapping):
                raise AuditSinkDeliveryError("sink_auth_headers_invalid")
            for key, value in supplied.items():
                if not isinstance(key, str) or not isinstance(value, str) or not key or not key.replace("-", "").replace("_", "").isalnum() or "\r" in key or "\n" in key or "\r" in value or "\n" in value:
                    raise AuditSinkDeliveryError("sink_auth_headers_invalid")
                if key.lower() in {"content-type", "idempotency-key"}:
                    raise AuditSinkDeliveryError("sink_auth_header_conflict")
                headers[key] = value

        payload = json.dumps(
            {
                "event_id": envelope.event_id,
                "event_type": envelope.event_type,
                "occurred_at": envelope.occurred_at.isoformat(),
                "metadata": dict(envelope.metadata),
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        headers["Content-Type"] = "application/json"
        headers["Idempotency-Key"] = envelope.event_id
        request = AuditHttpRequest("POST", self.endpoint, headers, payload, self.timeout_seconds)
        try:
            response = self.transport(request)
        except Exception:
            raise AuditSinkDeliveryError("sink_transport_failed") from None
        status = getattr(response, "status_code", None)
        if isinstance(status, bool) or not isinstance(status, int) or not 100 <= status <= 599:
            raise AuditSinkDeliveryError("sink_response_invalid")
        if 200 <= status < 300:
            return
        if status in {408, 425, 429} or status >= 500:
            raise AuditSinkDeliveryError("sink_http_retryable")
        raise AuditSinkDeliveryError("sink_http_rejected")
