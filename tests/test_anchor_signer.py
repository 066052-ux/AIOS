from __future__ import annotations

import sqlite3

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from kee.anchor_protocol import sign_checkpoint, verify_receipt_signature
from kee.anchor_signer import AnchorSigner, Ed25519SeedSigner
from kee.anchor_store import SQLiteAnchorService


PRODUCER_SEED = bytes.fromhex("11" * 32)
ANCHOR_SEED = bytes.fromhex("22" * 32)
PRODUCER_PUBLIC = Ed25519PrivateKey.from_private_bytes(PRODUCER_SEED).public_key().public_bytes(
    encoding=serialization.Encoding.Raw,
    format=serialization.PublicFormat.Raw,
)
ANCHOR_PUBLIC = Ed25519PrivateKey.from_private_bytes(ANCHOR_SEED).public_key().public_bytes(
    encoding=serialization.Encoding.Raw,
    format=serialization.PublicFormat.Raw,
)


def envelope():
    return {
        "protocol": "kee.anchor.checkpoint.v1",
        "tenant_id": "tenant-a",
        "stream_id": "audit-main",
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


class RecordingSigner:
    key_id = "anchor-key-1"

    def __init__(self):
        self.digests = []

    def sign_digest(self, digest: bytes) -> bytes:
        self.digests.append(digest)
        return Ed25519PrivateKey.from_private_bytes(ANCHOR_SEED).sign(digest)


class FailingSigner:
    key_id = "anchor-key-1"

    def sign_digest(self, digest: bytes) -> bytes:
        raise RuntimeError("simulated KMS outage")


def service(path, signer):
    return SQLiteAnchorService(
        path,
        producer_keys={"producer-key-1": PRODUCER_PUBLIC},
        anchor_key_id="anchor-key-1",
        anchor_signer=signer,
        clock=lambda: "2026-12-26T00:00:01Z",
    )


def test_ed25519_seed_signer_signs_only_32_byte_digests():
    signer = Ed25519SeedSigner(key_id="anchor-key-1", private_key=ANCHOR_SEED)
    signature = signer.sign_digest(b"\x01" * 32)
    assert len(signature) == 64
    with pytest.raises(ValueError, match="32 bytes"):
        signer.sign_digest(b"short")


def test_store_uses_injected_signer_and_receipt_verifies(tmp_path):
    signer = RecordingSigner()
    item = envelope()
    result = service(tmp_path / "anchor.db", signer).submit_checkpoint(
        item, sign_checkpoint(item, PRODUCER_SEED)
    )
    assert len(signer.digests) == 1
    assert len(signer.digests[0]) == 32
    assert verify_receipt_signature(
        result["receipt"], item, bytes.fromhex(result["signature_hex"]), ANCHOR_PUBLIC
    )


def test_signer_failure_does_not_persist_stream_head_or_receipt(tmp_path):
    path = tmp_path / "anchor.db"
    store = service(path, FailingSigner())
    item = envelope()
    with pytest.raises(RuntimeError, match="KMS outage"):
        store.submit_checkpoint(item, sign_checkpoint(item, PRODUCER_SEED))
    assert store.get_head("tenant-a", "audit-main") is None
    assert store.get_receipt("tenant-a", "audit-main", 1) is None


def test_signer_key_id_must_match_receipt_key_id(tmp_path):
    class WrongKeySigner:
        key_id = "different-key"

        def sign_digest(self, digest: bytes) -> bytes:
            return b"\x00" * 64

    with pytest.raises(ValueError, match="configured key_id"):
        service(tmp_path / "anchor.db", WrongKeySigner())


def test_private_seed_is_not_written_to_anchor_database(tmp_path):
    path = tmp_path / "anchor.db"
    store = service(path, Ed25519SeedSigner(key_id="anchor-key-1", private_key=ANCHOR_SEED))
    item = envelope()
    store.submit_checkpoint(item, sign_checkpoint(item, PRODUCER_SEED))
    with sqlite3.connect(path) as db:
        columns = {
            row[1]
            for row in db.execute("PRAGMA table_info(kee_anchor_receipts)").fetchall()
        }
    assert "signature" in columns
    assert "private_key" not in columns
    assert "private_seed" not in columns
    assert ANCHOR_SEED not in path.read_bytes()


def test_constructor_requires_exactly_one_signing_configuration(tmp_path):
    with pytest.raises(ValueError, match="exactly one"):
        SQLiteAnchorService(
            tmp_path / "anchor.db",
            producer_keys={"producer-key-1": PRODUCER_PUBLIC},
            anchor_key_id="anchor-key-1",
        )
    with pytest.raises(ValueError, match="exactly one"):
        SQLiteAnchorService(
            tmp_path / "anchor.db",
            producer_keys={"producer-key-1": PRODUCER_PUBLIC},
            anchor_key_id="anchor-key-1",
            anchor_private_key=ANCHOR_SEED,
            anchor_signer=RecordingSigner(),
        )
