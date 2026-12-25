import json

import pytest

from kee.anchor_protocol import PROTOCOL, AnchorProtocolError
from kee.anchor_store import AnchorConflictError
from kee.anchor_http import (
    AnchorRemoteAuthenticationError,
    AnchorTransportError,
    HTTPSAnchorSubmitter,
)


def envelope():
    return {
        "protocol": PROTOCOL,
        "tenant_id": "tenant-a",
        "stream_id": "audit-main",
        "sequence": 1,
        "previous_checkpoint_sha256": None,
        "local_head_sha256": "a" * 64,
        "event_count": 1,
        "digest_version": 1,
        "schema_version": 1,
        "created_at": "2026-12-25T12:00:00Z",
        "producer_id": "kee-host",
        "key_id": "producer-key-1",
        "signature_algorithm": "Ed25519",
    }


class FakeResponse:
    def __init__(self, status=201, body=b'{"receipt":{},"signature_hex":"00"}', headers=None):
        self.status = status
        self.body = body
        self.headers = headers or {}

    def getheader(self, name):
        return self.headers.get(name)

    def read(self, amount=-1):
        return self.body[:amount] if amount >= 0 else self.body


class FakeConnection:
    def __init__(self, response):
        self.response = response
        self.request_args = None
        self.closed = False

    def request(self, method, path, *, body, headers):
        self.request_args = (method, path, body, headers)

    def getresponse(self):
        return self.response

    def close(self):
        self.closed = True


def make_submitter(response, captured, *, token="short-lived-token"):
    def factory(host, port, **kwargs):
        captured["endpoint"] = (host, port)
        captured["connection_options"] = kwargs
        connection = FakeConnection(response)
        captured["connection"] = connection
        return connection

    return HTTPSAnchorSubmitter(
        "https://anchor.example.test:9443/v1/checkpoints",
        token_provider=lambda: token,
        connection_factory=factory,
    )


def test_https_adapter_sends_bounded_canonical_request_and_bearer_token():
    captured = {}
    submitter = make_submitter(
        FakeResponse(body=b'{"receipt":{"ok":true},"signature_hex":"abcd"}'),
        captured,
    )
    response = submitter.submit_checkpoint(envelope(), b"s" * 64)

    assert response["receipt"]["ok"] is True
    assert captured["endpoint"] == ("anchor.example.test", 9443)
    method, path, body, headers = captured["connection"].request_args
    assert method == "POST"
    assert path == "/v1/checkpoints"
    payload = json.loads(body)
    assert payload["envelope"] == envelope()
    assert payload["producer_signature_hex"] == (b"s" * 64).hex()
    assert headers["Authorization"] == "Bearer short-lived-token"
    assert captured["connection"].closed is True


@pytest.mark.parametrize(
    "endpoint",
    [
        "http://anchor.example.test/v1/checkpoints",
        "https://user:secret@anchor.example.test/v1/checkpoints",
        "https://anchor.example.test/v1/checkpoints?tenant=unsafe",
        "https://anchor.example.test/v1/../checkpoints",
        "https://anchor.example.test/v1/%2e%2e/checkpoints",
        "https://anchor.example.test/v1/%5c..%5ccheckpoints",
    ],
)
def test_https_adapter_rejects_unsafe_endpoint(endpoint):
    with pytest.raises(ValueError):
        HTTPSAnchorSubmitter(endpoint, token_provider=lambda: "token")


def test_redirect_is_rejected_without_following_it():
    captured = {}
    submitter = make_submitter(
        FakeResponse(status=307, headers={"Location": "https://attacker.invalid/"}),
        captured,
    )
    with pytest.raises(AnchorProtocolError, match="redirects"):
        submitter.submit_checkpoint(envelope(), b"s" * 64)
    assert captured["connection"].closed is True


def test_http_conflict_is_terminal_and_server_outage_is_retryable():
    conflict = make_submitter(FakeResponse(status=409), {})
    with pytest.raises(AnchorConflictError):
        conflict.submit_checkpoint(envelope(), b"s" * 64)

    unavailable = make_submitter(FakeResponse(status=503), {})
    with pytest.raises(AnchorTransportError):
        unavailable.submit_checkpoint(envelope(), b"s" * 64)


def test_authentication_rejection_is_retryable_not_a_checkpoint_conflict():
    submitter = make_submitter(FakeResponse(status=401), {})
    with pytest.raises(AnchorRemoteAuthenticationError):
        submitter.submit_checkpoint(envelope(), b"s" * 64)


def test_response_size_limit_and_invalid_token_fail_closed():
    oversized = make_submitter(
        FakeResponse(body=b"x" * (64 * 1024 + 1)), {}
    )
    with pytest.raises(AnchorProtocolError, match="64 KiB"):
        oversized.submit_checkpoint(envelope(), b"s" * 64)

    invalid_token = make_submitter(FakeResponse(), {}, token="bad\ntoken")
    with pytest.raises(AnchorRemoteAuthenticationError):
        invalid_token.submit_checkpoint(envelope(), b"s" * 64)
