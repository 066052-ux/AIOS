import http.client
import json
import threading

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from kee.anchor_protocol import sign_checkpoint, verify_receipt_signature
from kee.anchor_store import SQLiteAnchorService
from kee.anchor_server import (
    AnchorPrincipal,
    create_anchor_http_server,
)
from kee.anchor_protocol import PROTOCOL


class FakeAuthenticator:
    def authenticate(self, token):
        if token != "valid-token":
            raise ValueError("invalid token")
        return AnchorPrincipal(subject="host-1", tenant_id="tenant-a")


class FakeAuthorizer:
    def authorize(self, principal, tenant_id, action):
        return principal.tenant_id == tenant_id and action in {
            "checkpoint:write", "stream:read", "receipt:read"
        }


class FakeStore:
    def __init__(self):
        self.submissions = []
        self.heads = {}
        self.receipts = {}

    def submit_checkpoint(self, envelope, producer_signature):
        self.submissions.append((envelope, producer_signature))
        key = (envelope["tenant_id"], envelope["stream_id"])
        result = {
            "status": "anchored",
            "receipt": {
                "tenant_id": key[0],
                "stream_id": key[1],
                "sequence": envelope["sequence"],
            },
            "signature_hex": "ab" * 64,
        }
        self.heads[key] = {
            "tenant_id": key[0],
            "stream_id": key[1],
            "last_sequence": envelope["sequence"],
        }
        self.receipts[(key[0], key[1], envelope["sequence"])] = result
        return result

    def get_head(self, tenant_id, stream_id):
        return self.heads.get((tenant_id, stream_id))

    def get_receipt(self, tenant_id, stream_id, sequence):
        return self.receipts.get((tenant_id, stream_id, sequence))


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


class RunningServer:
    def __enter__(self):
        self.store = FakeStore()
        self.server = create_anchor_http_server(
            ("127.0.0.1", 0),
            store=self.store,
            authenticator=FakeAuthenticator(),
            authorizer=FakeAuthorizer(),
        )
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.port = self.server.server_address[1]
        return self

    def __exit__(self, *_exc):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=3)


def request(server, method, path, *, token="valid-token", body=None, headers=None):
    connection = http.client.HTTPConnection("127.0.0.1", server.port, timeout=3)
    request_headers = {"Authorization": f"Bearer {token}"}
    if body is not None:
        request_headers["Content-Type"] = "application/json"
        request_headers["Content-Length"] = str(len(body))
    request_headers.update(headers or {})
    connection.request(method, path, body=body, headers=request_headers)
    response = connection.getresponse()
    raw = response.read()
    status = response.status
    connection.close()
    return status, raw


def test_server_accepts_checkpoint_and_serves_head_and_receipt():
    with RunningServer() as server:
        payload = json.dumps({
            "envelope": envelope(),
            "producer_signature_hex": "11" * 64,
        }).encode()
        status, raw = request(server, "POST", "/v1/checkpoints", body=payload)
        assert status == 201
        assert json.loads(raw)["status"] == "anchored"
        assert server.store.submissions[0][1] == bytes.fromhex("11" * 64)

        status, raw = request(server, "GET", "/v1/streams/audit-main/head")
        assert status == 200
        assert json.loads(raw)["last_sequence"] == 1

        status, raw = request(
            server, "GET", "/v1/streams/audit-main/receipts/1"
        )
        assert status == 200
        assert json.loads(raw)["receipt"]["sequence"] == 1


def test_server_rejects_missing_or_invalid_bearer_token():
    with RunningServer() as server:
        status, _ = request(server, "GET", "/v1/streams/audit-main/head", token="")
        assert status == 401


def test_server_binds_tenant_to_authenticated_principal():
    with RunningServer() as server:
        altered = envelope()
        altered["tenant_id"] = "tenant-b"
        payload = json.dumps({
            "envelope": altered,
            "producer_signature_hex": "11" * 64,
        }).encode()
        status, _ = request(server, "POST", "/v1/checkpoints", body=payload)
        assert status == 403
        assert server.store.submissions == []


def test_server_rejects_duplicate_json_keys_and_bad_signature_encoding():
    with RunningServer() as server:
        duplicate = (
            b'{"envelope":{},"producer_signature_hex":"' +
            b'11' * 64 +
            b'","producer_signature_hex":"' + b'22' * 64 + b'"}'
        )
        status, _ = request(server, "POST", "/v1/checkpoints", body=duplicate)
        assert status == 400

        malformed = json.dumps({
            "envelope": envelope(),
            "producer_signature_hex": "not-hex",
        }).encode()
        status, _ = request(server, "POST", "/v1/checkpoints", body=malformed)
        assert status == 400


def test_server_enforces_request_size_content_type_and_route():
    with RunningServer() as server:
        status, _ = request(
            server, "POST", "/v1/checkpoints",
            body=b"x" * (64 * 1024 + 1),
        )
        assert status == 413

        status, _ = request(
            server, "POST", "/v1/checkpoints",
            body=b"{}",
            headers={"Content-Type": "text/plain"},
        )
        assert status == 415

        status, _ = request(server, "GET", "/unknown")
        assert status == 404


def test_server_rejects_unsupported_methods():
    with RunningServer() as server:
        status, _ = request(server, "DELETE", "/v1/checkpoints")
        assert status == 405

PRODUCER_SEED = bytes(range(32))
ANCHOR_SEED = bytes(reversed(range(32)))
PRODUCER_PRIVATE = Ed25519PrivateKey.from_private_bytes(PRODUCER_SEED)
PRODUCER_PUBLIC = PRODUCER_PRIVATE.public_key().public_bytes(
    encoding=serialization.Encoding.Raw,
    format=serialization.PublicFormat.Raw,
)
ANCHOR_PUBLIC = Ed25519PrivateKey.from_private_bytes(ANCHOR_SEED).public_key().public_bytes(
    encoding=serialization.Encoding.Raw,
    format=serialization.PublicFormat.Raw,
)


def test_server_integrates_with_sqlite_anchor_and_preserves_idempotent_receipt(tmp_path):
    store = SQLiteAnchorService(
        tmp_path / "remote-anchor.db",
        producer_keys={"producer-key-1": PRODUCER_PUBLIC},
        anchor_key_id="anchor-key-1",
        anchor_private_key=ANCHOR_SEED,
        clock=lambda: "2026-12-25T12:00:01Z",
    )
    server = create_anchor_http_server(
        ("127.0.0.1", 0),
        store=store,
        authenticator=FakeAuthenticator(),
        authorizer=FakeAuthorizer(),
    )
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    running = type("ServerHandle", (), {"port": server.server_address[1]})()
    item = envelope()
    signature = sign_checkpoint(item, PRODUCER_SEED)
    payload = json.dumps({
        "envelope": item,
        "producer_signature_hex": signature.hex(),
    }).encode()
    try:
        status, raw = request(running, "POST", "/v1/checkpoints", body=payload)
        assert status == 201
        first = json.loads(raw)
        assert first["status"] == "anchored"
        assert verify_receipt_signature(
            first["receipt"], item, bytes.fromhex(first["signature_hex"]), ANCHOR_PUBLIC
        )

        status, raw = request(running, "POST", "/v1/checkpoints", body=payload)
        assert status == 200
        retry = json.loads(raw)
        assert retry["status"] == "already_anchored"
        assert retry["receipt"] == first["receipt"]
        assert retry["signature_hex"] == first["signature_hex"]

        status, raw = request(running, "GET", "/v1/streams/audit-main/head")
        assert status == 200
        assert json.loads(raw)["last_sequence"] == 1
        status, raw = request(running, "GET", "/v1/streams/audit-main/receipts/1")
        assert status == 200
        assert json.loads(raw)["signature_hex"] == first["signature_hex"]
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)


def test_server_rejects_dot_segments_in_stream_routes():
    with RunningServer() as server:
        status, _ = request(server, "GET", "/v1/streams/%2e%2e/head")
        assert status == 400


def test_server_fails_closed_when_tenant_authorizer_raises():
    class RaisingAuthorizer:
        def authorize(self, *_args):
            raise RuntimeError("policy backend unavailable")

    server = create_anchor_http_server(
        ("127.0.0.1", 0),
        store=FakeStore(),
        authenticator=FakeAuthenticator(),
        authorizer=RaisingAuthorizer(),
    )
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    running = type("ServerHandle", (), {"port": server.server_address[1]})()
    try:
        status, _ = request(running, "GET", "/v1/streams/audit-main/head")
        assert status == 403
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)


def test_server_rejects_encoded_slash_and_backslash_stream_ids():
    with RunningServer() as server:
        for path in (
            "/v1/streams/audit%2fmain/head",
            "/v1/streams/audit%5cmain/head",
        ):
            status, _ = request(server, "GET", path)
            assert status == 400
