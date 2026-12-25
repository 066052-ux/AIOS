"""HTTPS transport adapter for the M052 anchor submitter contract.

This client does not implement the remote trust-anchor server. It enforces
HTTPS, bounded JSON messages, bearer-token injection, and no redirect
following. Authentication and service deployment remain host responsibilities.
"""
from __future__ import annotations

from collections.abc import Callable, Mapping
import http.client
import math
import ssl
from typing import Any
from urllib.parse import unquote, urlsplit

from kee.anchor_protocol import (
    AnchorProtocolError,
    canonical_json,
    strict_json_loads,
    validate_checkpoint_envelope,
)
from kee.anchor_store import AnchorConflictError


MAX_REQUEST_BYTES = 64 * 1024
MAX_RESPONSE_BYTES = 64 * 1024


class AnchorRemoteAuthenticationError(ConnectionError):
    """The remote anchor rejected the configured client identity."""


class AnchorTransportError(ConnectionError):
    """The remote anchor is unavailable or returned a retryable status."""


class HTTPSAnchorSubmitter:
    """Submit signed checkpoints to a fixed HTTPS endpoint.

    A token provider is called for every request so short-lived credentials can
    be rotated by the embedding host. Tokens are never persisted or included in
    exception messages. Redirects are rejected to avoid credential forwarding.
    """

    def __init__(
        self,
        endpoint: str,
        *,
        token_provider: Callable[[], str],
        timeout_seconds: float = 10.0,
        ssl_context: ssl.SSLContext | None = None,
        connection_factory: Callable[..., http.client.HTTPSConnection] | None = None,
    ) -> None:
        parsed = urlsplit(endpoint)
        if parsed.scheme != "https" or not parsed.hostname:
            raise ValueError("anchor endpoint must be an absolute HTTPS URL")
        if parsed.username is not None or parsed.password is not None:
            raise ValueError("anchor endpoint must not contain user information")
        if parsed.query or parsed.fragment:
            raise ValueError("anchor endpoint must not contain query or fragment")
        decoded_path = unquote(parsed.path)
        if (
            not parsed.path.startswith("/")
            or "\\" in decoded_path
            or any(ord(char) < 32 or ord(char) == 127 for char in decoded_path)
            or any(segment in {".", ".."} for segment in decoded_path.split("/"))
        ):
            raise ValueError("anchor endpoint path is invalid")
        try:
            port = parsed.port or 443
        except ValueError as exc:
            raise ValueError("anchor endpoint port is invalid") from exc
        if not 1 <= port <= 65535:
            raise ValueError("anchor endpoint port is invalid")
        if not callable(token_provider):
            raise ValueError("token_provider must be callable")
        if (
            isinstance(timeout_seconds, bool)
            or not isinstance(timeout_seconds, (int, float))
            or not math.isfinite(timeout_seconds)
            or not 0.1 <= timeout_seconds <= 120
        ):
            raise ValueError("timeout_seconds must be between 0.1 and 120")
        self.host = parsed.hostname
        self.port = port
        self.path = parsed.path
        self.token_provider = token_provider
        self.timeout_seconds = float(timeout_seconds)
        self.ssl_context = ssl_context or ssl.create_default_context()
        self.connection_factory = connection_factory or http.client.HTTPSConnection

    def submit_checkpoint(
        self,
        envelope: Mapping[str, Any],
        producer_signature: bytes,
    ) -> Mapping[str, Any]:
        checkpoint = validate_checkpoint_envelope(envelope)
        if not isinstance(producer_signature, bytes) or len(producer_signature) != 64:
            raise AnchorProtocolError("producer signature must be 64 bytes")
        try:
            token = self.token_provider()
        except Exception as exc:
            raise AnchorRemoteAuthenticationError(
                "anchor client credential provider failed"
            ) from exc
        if (
            not isinstance(token, str)
            or not token
            or any(ord(char) < 33 or ord(char) > 126 for char in token)
        ):
            raise AnchorRemoteAuthenticationError(
                "anchor client credential provider returned an invalid token"
            )

        body = canonical_json({
            "envelope": checkpoint,
            "producer_signature_hex": producer_signature.hex(),
        })
        if len(body) > MAX_REQUEST_BYTES:
            raise AnchorProtocolError("anchor request exceeds 64 KiB limit")

        connection = self.connection_factory(
            self.host,
            self.port,
            context=self.ssl_context,
            timeout=self.timeout_seconds,
        )
        try:
            connection.request(
                "POST",
                self.path,
                body=body,
                headers={
                    "Accept": "application/json",
                    "Content-Type": "application/json",
                    "Authorization": f"Bearer {token}",
                },
            )
            response = connection.getresponse()
            status = response.status
            if status in {408, 425, 429} or 500 <= status <= 599:
                response.read(MAX_RESPONSE_BYTES + 1)
                raise AnchorTransportError(
                    f"anchor service returned retryable HTTP status {status}"
                )
            if status == 409:
                response.read(MAX_RESPONSE_BYTES + 1)
                raise AnchorConflictError("anchor service rejected checkpoint conflict")
            if status in {401, 403}:
                response.read(MAX_RESPONSE_BYTES + 1)
                raise AnchorRemoteAuthenticationError(
                    f"anchor service rejected client authentication ({status})"
                )
            if status in {301, 302, 303, 307, 308}:
                response.read(MAX_RESPONSE_BYTES + 1)
                raise AnchorProtocolError("anchor redirects are not permitted")
            if status not in {200, 201}:
                response.read(MAX_RESPONSE_BYTES + 1)
                raise AnchorProtocolError(
                    f"anchor service returned unexpected HTTP status {status}"
                )
            length = response.getheader("Content-Length")
            if length is not None:
                try:
                    if int(length) > MAX_RESPONSE_BYTES:
                        raise AnchorProtocolError("anchor response exceeds 64 KiB limit")
                except ValueError as exc:
                    raise AnchorProtocolError("anchor response Content-Length is invalid") from exc
            raw = response.read(MAX_RESPONSE_BYTES + 1)
            if len(raw) > MAX_RESPONSE_BYTES:
                raise AnchorProtocolError("anchor response exceeds 64 KiB limit")
            payload = strict_json_loads(raw)
            if not isinstance(payload, Mapping):
                raise AnchorProtocolError("anchor response must be a JSON object")
            return payload
        finally:
            connection.close()


__all__ = [
    "MAX_REQUEST_BYTES",
    "MAX_RESPONSE_BYTES",
    "AnchorRemoteAuthenticationError",
    "AnchorTransportError",
    "HTTPSAnchorSubmitter",
]
