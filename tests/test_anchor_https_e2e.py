"""Separate-process TLS end-to-end tests for the M052 HTTPS anchor path."""
from __future__ import annotations

import multiprocessing
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from datetime import datetime, timedelta, timezone
import queue
import ssl

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.x509.oid import NameOID

from kee.anchor_http import AnchorTransportError, HTTPSAnchorSubmitter
from kee.anchor_keys import ProducerKeyRecord
from kee.anchor_protocol import (
    PROTOCOL,
    checkpoint_digest,
    sign_checkpoint,
    verify_receipt_signature,
)
from kee.anchor_server import AnchorPrincipal, create_anchor_http_server
from kee.anchor_signer import CallbackAnchorSigner, Ed25519SeedSigner
from kee.anchor_store import AnchorConflictError, SQLiteAnchorService
from kee.producer_registry import SQLiteProducerKeyRegistry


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


class ProcessAuthenticator:
    def authenticate(self, token: str) -> AnchorPrincipal:
        if token != "integration-test-token":
            raise ValueError("invalid test credential")
        return AnchorPrincipal(subject="integration-test", tenant_id="tenant-a")


class ProcessAuthorizer:
    def authorize(self, principal: AnchorPrincipal, tenant_id: str, action: str) -> bool:
        return principal.tenant_id == tenant_id and action in {
            "checkpoint:write", "stream:read", "receipt:read"
        }


def _unavailable_signing_callback(_digest: bytes) -> bytes:
    raise RuntimeError("simulated signer outage")


def _serve(
    database: str, cert_file: str, key_file: str, ready,
    signer_unavailable: bool = False,
) -> None:
    registry = SQLiteProducerKeyRegistry(database + ".producer-keys.db")
    registry.register(ProducerKeyRecord(
        tenant_id="tenant-a",
        producer_id="kee-host",
        key_id="producer-key-1",
        public_key=PRODUCER_PUBLIC,
        not_before="2026-01-01T00:00:00Z",
    ))
    signer = (
        CallbackAnchorSigner(
            key_id="anchor-key-1",
            sign_digest_callback=_unavailable_signing_callback,
        )
        if signer_unavailable
        else Ed25519SeedSigner(key_id="anchor-key-1", private_key=ANCHOR_SEED)
    )
    store = SQLiteAnchorService(
        database,
        producer_keys=registry,
        anchor_key_id="anchor-key-1",
        anchor_signer=signer,
        clock=lambda: "2026-12-26T00:00:01Z",
    )
    server = create_anchor_http_server(
        ("127.0.0.1", 0),
        store=store,
        authenticator=ProcessAuthenticator(),
        authorizer=ProcessAuthorizer(),
    )
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(certfile=cert_file, keyfile=key_file)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    ready.put(server.server_address[1])
    try:
        server.serve_forever()
    finally:
        server.server_close()


def _make_certificate(tmp_path: Path) -> tuple[Path, Path]:
    private_key = Ed25519PrivateKey.generate()
    subject = issuer = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, "localhost"),
    ])
    now = datetime.now(timezone.utc)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName("localhost")]),
            critical=False,
        )
        .sign(private_key, algorithm=None)
    )
    key_path = tmp_path / "anchor-test-key.pem"
    cert_path = tmp_path / "anchor-test-cert.pem"
    key_path.write_bytes(private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ))
    cert_path.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    return cert_path, key_path


def _envelope(**changes) -> dict:
    value = {
        "protocol": PROTOCOL,
        "tenant_id": "tenant-a",
        "stream_id": "process-e2e",
        "sequence": 1,
        "previous_checkpoint_sha256": None,
        "local_head_sha256": "a" * 64,
        "event_count": 1,
        "digest_version": 1,
        "schema_version": 1,
        "created_at": "2026-12-26T00:00:00Z",
        "producer_id": "kee-host",
        "key_id": "producer-key-1",
        "signature_algorithm": "Ed25519",
    }
    value.update(changes)
    return value


class RunningAnchorProcess:
    def __init__(
        self, database: Path, cert: Path, key: Path, *, signer_unavailable: bool = False
    ):
        context = multiprocessing.get_context("spawn")
        self.ready = context.Queue()
        self.process = context.Process(
            target=_serve,
            args=(str(database), str(cert), str(key), self.ready, signer_unavailable),
        )
        self.process.start()
        try:
            self.port = self.ready.get(timeout=15)
        except queue.Empty:
            self.close()
            raise AssertionError("separate anchor process did not become ready")
        self.endpoint = f"https://localhost:{self.port}/v1/checkpoints"

    def close(self) -> None:
        if self.process.is_alive():
            # The child owns the listening socket; terminate only after test traffic ends.
            self.process.terminate()
        self.process.join(timeout=5)
        self.ready.close()


@pytest.fixture
def tls_material(tmp_path):
    return _make_certificate(tmp_path)


def _submitter(endpoint: str, cert: Path) -> HTTPSAnchorSubmitter:
    trust = ssl.create_default_context(cafile=str(cert))
    return HTTPSAnchorSubmitter(
        endpoint,
        token_provider=lambda: "integration-test-token",
        timeout_seconds=5,
        ssl_context=trust,
    )


def test_separate_process_https_submit_retry_and_restart(tmp_path, tls_material):
    cert, key = tls_material
    database = tmp_path / "remote-anchor.db"
    item = _envelope()
    signature = sign_checkpoint(item, PRODUCER_SEED)

    first_process = RunningAnchorProcess(database, cert, key)
    try:
        submitter = _submitter(first_process.endpoint, cert)
        first = submitter.submit_checkpoint(item, signature)
        assert first["status"] == "anchored"
        assert verify_receipt_signature(
            first["receipt"], item, bytes.fromhex(first["signature_hex"]), ANCHOR_PUBLIC
        )
        retry = submitter.submit_checkpoint(item, signature)
        assert retry["status"] == "already_anchored"
        assert retry["receipt"] == first["receipt"]
        assert retry["signature_hex"] == first["signature_hex"]
    finally:
        first_process.close()

    restarted = RunningAnchorProcess(database, cert, key)
    try:
        after_restart = _submitter(restarted.endpoint, cert).submit_checkpoint(item, signature)
        assert after_restart["status"] == "already_anchored"
        assert after_restart["receipt"] == first["receipt"]
        assert after_restart["signature_hex"] == first["signature_hex"]
    finally:
        restarted.close()


def test_https_client_rejects_certificate_hostname_mismatch(tmp_path, tls_material):
    cert, key = tls_material
    process = RunningAnchorProcess(tmp_path / "hostname-test.db", cert, key)
    try:
        submitter = _submitter(
            f"https://127.0.0.1:{process.port}/v1/checkpoints", cert
        )
        with pytest.raises(ssl.SSLCertVerificationError):
            submitter.submit_checkpoint(_envelope(), sign_checkpoint(_envelope(), PRODUCER_SEED))
    finally:
        process.close()


def test_concurrent_conflicting_checkpoints_have_one_remote_winner(tmp_path, tls_material):
    cert, key = tls_material
    database = tmp_path / "concurrent-anchor.db"
    process = RunningAnchorProcess(database, cert, key)
    submitter = _submitter(process.endpoint, cert)
    candidates = [
        _envelope(local_head_sha256="b" * 64),
        _envelope(local_head_sha256="c" * 64),
    ]

    def submit(item):
        try:
            return submitter.submit_checkpoint(item, sign_checkpoint(item, PRODUCER_SEED))
        except AnchorConflictError:
            return "conflict"

    try:
        with ThreadPoolExecutor(max_workers=2) as pool:
            outcomes = list(pool.map(submit, candidates))
        assert sum(item == "conflict" for item in outcomes) == 1
        accepted = [item for item in outcomes if item != "conflict"]
        assert len(accepted) == 1
        assert accepted[0]["status"] == "anchored"
        winning_envelope = next(
            item for item in candidates
            if checkpoint_digest(item) == accepted[0]["receipt"]["checkpoint_sha256"]
        )
        assert verify_receipt_signature(
            accepted[0]["receipt"],
            winning_envelope,
            bytes.fromhex(accepted[0]["signature_hex"]),
            ANCHOR_PUBLIC,
        )
    finally:
        process.close()

    registry = SQLiteProducerKeyRegistry(str(database) + ".producer-keys.db")
    reopened = SQLiteAnchorService(
        database,
        producer_keys=registry,
        anchor_key_id="anchor-key-1",
        anchor_signer=Ed25519SeedSigner(key_id="anchor-key-1", private_key=ANCHOR_SEED),
        clock=lambda: "2026-12-26T00:00:01Z",
    )
    assert reopened.get_head("tenant-a", "process-e2e")["last_sequence"] == 1


def test_signer_failure_returns_503_without_advancing_remote_head(tmp_path, tls_material):
    cert, key = tls_material
    database = tmp_path / "signer-failure-anchor.db"
    process = RunningAnchorProcess(database, cert, key, signer_unavailable=True)
    item = _envelope()
    try:
        with pytest.raises(AnchorTransportError, match="503"):
            _submitter(process.endpoint, cert).submit_checkpoint(
                item, sign_checkpoint(item, PRODUCER_SEED)
            )
    finally:
        process.close()

    registry = SQLiteProducerKeyRegistry(str(database) + ".producer-keys.db")
    reopened = SQLiteAnchorService(
        database,
        producer_keys=registry,
        anchor_key_id="anchor-key-1",
        anchor_signer=Ed25519SeedSigner(key_id="anchor-key-1", private_key=ANCHOR_SEED),
        clock=lambda: "2026-12-26T00:00:01Z",
    )
    assert reopened.get_head("tenant-a", "process-e2e") is None
    assert reopened.get_receipt("tenant-a", "process-e2e", 1) is None
