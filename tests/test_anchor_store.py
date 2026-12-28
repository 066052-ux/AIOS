from concurrent.futures import ThreadPoolExecutor
import sqlite3
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from kee.anchor_keys import ProducerKeyRecord, StaticProducerKeyRegistry
from kee.anchor_protocol import (
    AnchorProtocolError,
    PROTOCOL,
    verify_receipt_signature,
    sign_checkpoint,
)
from kee.anchor_store import (
    AnchorAuthenticationError,
    AnchorConflictError,
    SQLiteAnchorService,
)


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


def make_envelope(**changes):
    value = {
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
    value.update(changes)
    return value


def signed(envelope):
    return sign_checkpoint(envelope, PRODUCER_SEED)


def service(path, clock=None):
    return SQLiteAnchorService(
        path,
        producer_keys={"producer-key-1": PRODUCER_PUBLIC},
        anchor_key_id="anchor-key-1",
        anchor_private_key=ANCHOR_SEED,
        clock=clock or (lambda: "2026-12-25T12:00:01Z"),
    )


def assert_valid_receipt(result, envelope):
    assert verify_receipt_signature(
        result["receipt"], envelope,
        bytes.fromhex(result["signature_hex"]), ANCHOR_PUBLIC,
    )


def test_accepts_genesis_and_monotonic_successor(tmp_path):
    store = service(tmp_path / "anchor.db")
    first = make_envelope()
    first_result = store.submit_checkpoint(first, signed(first))
    assert first_result["status"] == "anchored"
    assert_valid_receipt(first_result, first)

    second = make_envelope(
        sequence=2,
        previous_checkpoint_sha256=first_result["receipt"]["checkpoint_sha256"],
        local_head_sha256="b" * 64,
        event_count=2,
        created_at="2026-12-25T12:01:00Z",
    )
    second_result = store.submit_checkpoint(second, signed(second))
    assert second_result["receipt"]["sequence"] == 2
    assert_valid_receipt(second_result, second)
    head = store.get_head("tenant-a", "audit-main")
    assert head["last_sequence"] == 2
    assert head["last_checkpoint_sha256"] == second_result["receipt"]["checkpoint_sha256"]


def test_same_checkpoint_retry_returns_original_durable_receipt(tmp_path):
    path = tmp_path / "anchor.db"
    store = service(path, clock=lambda: "2026-12-25T12:00:01Z")
    item = make_envelope()
    first = store.submit_checkpoint(item, signed(item))
    retry_store = service(path, clock=lambda: "2026-12-25T13:00:00Z")
    retried = retry_store.submit_checkpoint(item, signed(item))
    assert retried["status"] == "already_anchored"
    assert retried["receipt"] == first["receipt"]
    assert retried["signature_hex"] == first["signature_hex"]


def test_same_sequence_different_digest_fails_closed(tmp_path):
    store = service(tmp_path / "anchor.db")
    first = make_envelope()
    store.submit_checkpoint(first, signed(first))
    conflict = make_envelope(local_head_sha256="c" * 64)
    with pytest.raises(AnchorConflictError, match="different checkpoint digest"):
        store.submit_checkpoint(conflict, signed(conflict))
    assert store.get_head("tenant-a", "audit-main")["last_sequence"] == 1


def test_protocol_rejects_invalid_genesis_and_sequence_predecessor_pair(tmp_path):
    store = service(tmp_path / "anchor.db")
    invalid = make_envelope(sequence=2, previous_checkpoint_sha256=None)
    with pytest.raises(AnchorProtocolError, match="previous_checkpoint"):
        store.submit_checkpoint(invalid, signed(invalid))
    invalid_genesis = make_envelope(previous_checkpoint_sha256="f" * 64)
    with pytest.raises(AnchorProtocolError, match="genesis predecessor"):
        store.submit_checkpoint(invalid_genesis, signed(invalid_genesis))


def test_anchor_rejects_sequence_gap_and_wrong_current_predecessor(tmp_path):
    store = service(tmp_path / "anchor.db")
    first = make_envelope()
    first_result = store.submit_checkpoint(first, signed(first))
    first_digest = first_result["receipt"]["checkpoint_sha256"]

    gap = make_envelope(
        sequence=3,
        previous_checkpoint_sha256=first_digest,
        local_head_sha256="c" * 64,
    )
    with pytest.raises(AnchorConflictError, match="expected sequence 2"):
        store.submit_checkpoint(gap, signed(gap))

    wrong_predecessor = make_envelope(
        sequence=2,
        previous_checkpoint_sha256="f" * 64,
        local_head_sha256="d" * 64,
    )
    with pytest.raises(AnchorConflictError, match="predecessor"):
        store.submit_checkpoint(wrong_predecessor, signed(wrong_predecessor))


def test_tenant_and_stream_heads_are_isolated(tmp_path):
    store = service(tmp_path / "anchor.db")
    for tenant, stream in (
        ("tenant-a", "audit-main"),
        ("tenant-a", "audit-secondary"),
        ("tenant-b", "audit-main"),
    ):
        item = make_envelope(tenant_id=tenant, stream_id=stream)
        store.submit_checkpoint(item, signed(item))
    assert store.get_head("tenant-a", "audit-main")["last_sequence"] == 1
    assert store.get_head("tenant-a", "audit-secondary")["last_sequence"] == 1
    assert store.get_head("tenant-b", "audit-main")["last_sequence"] == 1
    assert store.get_head("tenant-b", "missing") is None


def test_unknown_producer_key_and_bad_signature_are_rejected(tmp_path):
    store = service(tmp_path / "anchor.db")
    unknown = make_envelope(key_id="untrusted-key")
    with pytest.raises(AnchorAuthenticationError, match="unknown"):
        store.submit_checkpoint(unknown, signed(unknown))
    item = make_envelope()
    with pytest.raises(AnchorAuthenticationError, match="signature"):
        store.submit_checkpoint(item, b"\x00" * 64)
    assert store.get_head("tenant-a", "audit-main") is None


def test_receipt_survives_service_reconstruction(tmp_path):
    path = tmp_path / "anchor.db"
    item = make_envelope()
    first = service(path).submit_checkpoint(item, signed(item))
    reopened = service(path)
    stored = reopened.get_receipt("tenant-a", "audit-main", 1)
    assert stored["receipt"] == first["receipt"]
    assert stored["signature_hex"] == first["signature_hex"]
    assert_valid_receipt(stored, item)


def test_concurrent_conflicting_genesis_has_exactly_one_winner(tmp_path):
    store = service(tmp_path / "anchor.db")
    candidates = [
        make_envelope(local_head_sha256="1" * 64),
        make_envelope(local_head_sha256="2" * 64),
    ]

    def submit(item):
        try:
            return store.submit_checkpoint(item, signed(item))["status"]
        except AnchorConflictError:
            return "conflict"

    with ThreadPoolExecutor(max_workers=2) as pool:
        outcomes = list(pool.map(submit, candidates))
    assert sorted(outcomes) == ["anchored", "conflict"]
    assert store.get_head("tenant-a", "audit-main")["last_sequence"] == 1


def test_receipt_insert_failure_rolls_back_preceding_head_write(tmp_path):
    path = tmp_path / "anchor.db"
    store = service(path)
    item = make_envelope()
    with sqlite3.connect(path) as db:
        db.execute(
            """CREATE TRIGGER reject_receipt_insert
               BEFORE INSERT ON kee_anchor_receipts
               BEGIN SELECT RAISE(ABORT, 'simulated receipt persistence failure'); END"""
        )

    with pytest.raises(sqlite3.IntegrityError, match="simulated receipt persistence failure"):
        store.submit_checkpoint(item, signed(item))
    assert store.get_head("tenant-a", "audit-main") is None
    assert store.get_receipt("tenant-a", "audit-main", 1) is None


def test_invalid_anchor_private_key_is_rejected(tmp_path):
    with pytest.raises(ValueError, match="32-byte"):
        SQLiteAnchorService(
            tmp_path / "bad.db",
            producer_keys={"producer-key-1": PRODUCER_PUBLIC},
            anchor_key_id="anchor-key-1",
            anchor_private_key=b"short",
        )



def test_anchor_enforces_tenant_scoped_producer_key_registry(tmp_path):
    registry = StaticProducerKeyRegistry({
        ("tenant-a", "kee-host", "producer-key-1"): ProducerKeyRecord(
            tenant_id="tenant-a",
            producer_id="kee-host",
            key_id="producer-key-1",
            public_key=PRODUCER_PUBLIC,
            not_before="2026-01-01T00:00:00Z",
        )
    })
    store = SQLiteAnchorService(
        tmp_path / "anchor.db",
        producer_keys=registry,
        anchor_key_id="anchor-key-1",
        anchor_private_key=ANCHOR_SEED,
        clock=lambda: "2026-12-25T12:00:01Z",
    )
    allowed = make_envelope(tenant_id="tenant-a")
    store.submit_checkpoint(allowed, signed(allowed))

    cross_tenant = make_envelope(tenant_id="tenant-b")
    with pytest.raises(AnchorAuthenticationError, match="not authorized"):
        store.submit_checkpoint(cross_tenant, signed(cross_tenant))


def test_anchor_rejects_revoked_producer_key(tmp_path):
    registry = StaticProducerKeyRegistry({
        ("tenant-a", "kee-host", "producer-key-1"): ProducerKeyRecord(
            tenant_id="tenant-a",
            producer_id="kee-host",
            key_id="producer-key-1",
            public_key=PRODUCER_PUBLIC,
            not_before="2026-01-01T00:00:00Z",
            revoked_at="2026-12-01T00:00:00Z",
        )
    })
    store = SQLiteAnchorService(
        tmp_path / "anchor.db",
        producer_keys=registry,
        anchor_key_id="anchor-key-1",
        anchor_private_key=ANCHOR_SEED,
        clock=lambda: "2026-12-25T12:00:01Z",
    )
    item = make_envelope()
    with pytest.raises(AnchorAuthenticationError, match="not authorized"):
        store.submit_checkpoint(item, signed(item))



def test_plain_in_memory_anchor_database_is_rejected():
    with pytest.raises(ValueError, match="file-backed database"):
        SQLiteAnchorService(
            ":memory:",
            producer_keys={"producer-key-1": PRODUCER_PUBLIC},
            anchor_key_id="anchor-key-1",
            anchor_private_key=ANCHOR_SEED,
        )
