"""Authenticated HTTP API for an independently operated M052 anchor process.

This module provides a standard-library HTTP adapter around injected
authentication, tenant authorization, and anchor-store interfaces. It does not
provide an identity provider, KMS/HSM custody, TLS certificate provisioning,
or production deployment hardening.

The server should be run in a trust domain independently administered from
the KEE database writer. Use a hardened TLS reverse proxy or a separately
reviewed TLS deployment configuration for network exposure.
"""
from __future__ import annotations

from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import re
from typing import Any, Mapping, Protocol
from urllib.parse import unquote, urlsplit

from kee.anchor_protocol import (
    AnchorProtocolError,
    canonical_json,
    strict_json_loads,
    validate_checkpoint_envelope,
)
from kee.anchor_store import (
    AnchorAuthenticationError,
    AnchorConflictError,
)

MAX_REQUEST_BYTES = 64 * 1024
MAX_RESPONSE_BYTES = 64 * 1024
_BEARER_RE = re.compile(r"Bearer ([A-Za-z0-9._~+/-]+=*)\Z")
_SIGNATURE_RE = re.compile(r"[0-9a-f]{128}\Z")
_SEQUENCE_RE = re.compile(r"[1-9][0-9]{0,17}\Z")


@dataclass(frozen=True, slots=True)
class AnchorPrincipal:
    """Authenticated identity mapped to exactly one tenant by the host."""

    subject: str
    tenant_id: str


class BearerAuthenticator(Protocol):
    """Host-supplied bearer-token verifier; must validate expiry and revocation."""

    def authenticate(self, token: str) -> AnchorPrincipal:
        """Return a trusted principal or raise an exception."""


class TenantAuthorizer(Protocol):
    """Host-supplied authorization policy; exceptions are treated as denial."""

    def authorize(
        self, principal: AnchorPrincipal, tenant_id: str, action: str
    ) -> bool:
        """Return whether the principal may perform action for tenant_id."""


class AnchorStore(Protocol):
    """Minimal store interface implemented by the M052 reference service."""

    def submit_checkpoint(
        self, envelope: Mapping[str, Any], producer_signature: bytes
    ) -> Mapping[str, Any]: ...

    def get_head(self, tenant_id: str, stream_id: str) -> Mapping[str, Any] | None: ...

    def get_receipt(
        self, tenant_id: str, stream_id: str, sequence: int
    ) -> Mapping[str, Any] | None: ...


class _RequestError(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status
        self.message = message


def _json_object(raw: bytes) -> Mapping[str, Any]:
    try:
        value = strict_json_loads(raw)
    except AnchorProtocolError:
        raise _RequestError(400, "request JSON is invalid") from None
    if not isinstance(value, Mapping):
        raise _RequestError(400, "request body must be a JSON object")
    return value


def _safe_segment(value: str) -> str:
    try:
        decoded = unquote(value, errors="strict")
    except (UnicodeDecodeError, ValueError) as exc:
        raise _RequestError(400, "invalid path encoding") from exc
    if (
        not decoded
        or decoded in {".", ".."}
        or "/" in decoded
        or "\\" in decoded
        or any(ord(char) < 32 or ord(char) == 127 for char in decoded)
    ):
        raise _RequestError(400, "invalid path segment")
    return decoded


def make_anchor_request_handler(
    *,
    store: AnchorStore,
    authenticator: BearerAuthenticator,
    authorizer: TenantAuthorizer,
) -> type[BaseHTTPRequestHandler]:
    """Build a handler bound to host-injected trust and storage dependencies."""

    class AnchorRequestHandler(BaseHTTPRequestHandler):
        server_version = "KEE-Anchor"
        sys_version = ""

        def log_message(self, _format: str, *args: Any) -> None:
            # Do not log request headers, credentials, bodies, or tenant payloads.
            return

        def _send(self, status: int, payload: Mapping[str, Any] | None = None) -> None:
            body = canonical_json(payload or {}) if payload is not None else b""
            if len(body) > MAX_RESPONSE_BYTES:
                status = 500
                body = b'{"error":"response exceeds configured limit"}'
            self.send_response(status)
            if body:
                self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if body:
                self.wfile.write(body)

        def _error(self, error: _RequestError) -> None:
            self._send(error.status, {"error": error.message})

        def _authenticate(self) -> AnchorPrincipal:
            values = self.headers.get_all("Authorization", [])
            if len(values) != 1:
                raise _RequestError(401, "bearer authentication required")
            match = _BEARER_RE.fullmatch(values[0])
            if match is None:
                raise _RequestError(401, "bearer authentication required")
            try:
                principal = authenticator.authenticate(match.group(1))
            except Exception:
                raise _RequestError(401, "authentication failed") from None
            if (
                not isinstance(principal, AnchorPrincipal)
                or not isinstance(principal.subject, str)
                or not principal.subject
                or not isinstance(principal.tenant_id, str)
                or not principal.tenant_id
            ):
                raise _RequestError(401, "authentication failed")
            return principal

        def _authorize(
            self, principal: AnchorPrincipal, tenant_id: str, action: str
        ) -> None:
            try:
                allowed = authorizer.authorize(principal, tenant_id, action)
            except Exception:
                allowed = False
            if not allowed or tenant_id != principal.tenant_id:
                raise _RequestError(403, "tenant access denied")

        def _read_body(self) -> bytes:
            if self.headers.get("Transfer-Encoding") is not None:
                raise _RequestError(400, "transfer encoding is not supported")
            lengths = self.headers.get_all("Content-Length", [])
            if len(lengths) != 1:
                raise _RequestError(411, "a valid Content-Length is required")
            if re.fullmatch(r"[0-9]{1,10}", lengths[0]) is None:
                raise _RequestError(400, "Content-Length is invalid")
            length = int(lengths[0])
            if length > MAX_REQUEST_BYTES:
                raise _RequestError(413, "request body exceeds 64 KiB")
            content_types = self.headers.get_all("Content-Type", [])
            if len(content_types) != 1 or self.headers.get_content_type() != "application/json":
                raise _RequestError(415, "application/json is required")
            raw = self.rfile.read(length)
            if len(raw) != length:
                raise _RequestError(400, "request body length mismatch")
            return raw

        def _route(self) -> tuple[str, list[str]]:
            parsed = urlsplit(self.path)
            if parsed.query or parsed.fragment:
                raise _RequestError(400, "query strings and fragments are not supported")
            if not parsed.path.startswith("/") or parsed.path.startswith("//"):
                raise _RequestError(400, "invalid request path")
            return parsed.path, parsed.path.split("/")[1:]

        def do_POST(self) -> None:  # noqa: N802
            try:
                principal = self._authenticate()
                path, _parts = self._route()
                if path != "/v1/checkpoints":
                    raise _RequestError(404, "resource not found")
                request = _json_object(self._read_body())
                if set(request) != {"envelope", "producer_signature_hex"}:
                    raise _RequestError(400, "request fields mismatch")
                try:
                    envelope = validate_checkpoint_envelope(request["envelope"])
                except (AnchorProtocolError, TypeError):
                    raise _RequestError(400, "checkpoint envelope is invalid") from None
                tenant_id = envelope["tenant_id"]
                self._authorize(principal, tenant_id, "checkpoint:write")
                signature_hex = request["producer_signature_hex"]
                if not isinstance(signature_hex, str) or _SIGNATURE_RE.fullmatch(signature_hex) is None:
                    raise _RequestError(400, "producer signature encoding is invalid")
                try:
                    result = store.submit_checkpoint(envelope, bytes.fromhex(signature_hex))
                except AnchorConflictError:
                    raise _RequestError(409, "checkpoint conflicts with anchored stream head") from None
                except AnchorAuthenticationError:
                    raise _RequestError(403, "producer identity or signature is not authorized") from None
                except AnchorProtocolError:
                    raise _RequestError(400, "checkpoint is invalid") from None
                except Exception:
                    raise _RequestError(503, "anchor service is temporarily unavailable") from None
                status = 200 if result.get("status") == "already_anchored" else 201
                self._send(status, result)
            except _RequestError as error:
                self._error(error)
            except Exception:
                self._send(500, {"error": "internal server error"})

        def do_GET(self) -> None:  # noqa: N802
            try:
                principal = self._authenticate()
                path, parts = self._route()
                if len(parts) == 4 and parts[:2] == ["v1", "streams"] and parts[3] == "head":
                    stream_id = _safe_segment(parts[2])
                    self._authorize(principal, principal.tenant_id, "stream:read")
                    head = store.get_head(principal.tenant_id, stream_id)
                    if head is None:
                        raise _RequestError(404, "resource not found")
                    self._send(200, head)
                    return
                if (
                    len(parts) == 5
                    and parts[:2] == ["v1", "streams"]
                    and parts[3] == "receipts"
                    and _SEQUENCE_RE.fullmatch(parts[4]) is not None
                ):
                    stream_id = _safe_segment(parts[2])
                    sequence = int(parts[4])
                    self._authorize(principal, principal.tenant_id, "receipt:read")
                    receipt = store.get_receipt(principal.tenant_id, stream_id, sequence)
                    if receipt is None:
                        raise _RequestError(404, "resource not found")
                    self._send(200, receipt)
                    return
                raise _RequestError(404, "resource not found")
            except _RequestError as error:
                self._error(error)
            except Exception:
                self._send(500, {"error": "internal server error"})

        def do_PUT(self) -> None:  # noqa: N802
            self._send(405, {"error": "method not allowed"})

        def do_DELETE(self) -> None:  # noqa: N802
            self._send(405, {"error": "method not allowed"})

    return AnchorRequestHandler


def create_anchor_http_server(
    address: tuple[str, int],
    *,
    store: AnchorStore,
    authenticator: BearerAuthenticator,
    authorizer: TenantAuthorizer,
) -> ThreadingHTTPServer:
    """Create a threaded HTTP server; TLS termination is deployment-owned."""
    handler = make_anchor_request_handler(
        store=store, authenticator=authenticator, authorizer=authorizer
    )
    server = ThreadingHTTPServer(address, handler)
    server.daemon_threads = True
    server.request_queue_size = 64
    return server


__all__ = [
    "MAX_REQUEST_BYTES",
    "MAX_RESPONSE_BYTES",
    "AnchorPrincipal",
    "BearerAuthenticator",
    "TenantAuthorizer",
    "AnchorStore",
    "make_anchor_request_handler",
    "create_anchor_http_server",
]
